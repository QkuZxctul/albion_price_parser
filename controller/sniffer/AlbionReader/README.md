# AlbionReader

Kernel driver providing a **strictly read-only** memory-access primitive for the
Albion Online client (BattlEye strips `PROCESS_VM_READ` from user-mode callers;
the kernel is not subject to that restriction). Three commands, nothing else:

| Command | Input | Output |
|---|---|---|
| `READ_MEMORY` | `pid, addr, size` | bytes (max 64 KB/call) |
| `GET_MODULE` | `pid, module name` | `base, size` |
| `ENUM_REGIONS` | `pid` | `[{base, size, protect, type}]` |

No AES/Photon/packet logic, no writes to any process, no DLL injection — all of
that lives in usermode on top of the driver (`sdk/albion_key.py`).

```
AlbionReader/
├── include/reader.h      — IOCTL/protocol definitions, shared structs
├── src/driver.c          — entry point, device/IOCTL dispatch (service mode)
├── src/memory.c          — READ_MEMORY (PsLookupProcessByProcessId → MmCopyVirtualMemory)
├── src/modules.c         — GET_MODULE  (attach + PEB->Ldr walk)
├── src/regions.c         — ENUM_REGIONS (attach + ZwQueryVirtualMemory, pool intermediate)
├── src/shm.c             — shared-memory transport for manual-mapped loading
├── sdk/albion_key.py     — Python SDK: get_key(pid) -> bytes | None
└── AlbionReader.vcxproj  — VS/WDK project (also buildable with plain cl/link)
```

## Guarantees

- read-only: no code path writes to a target process
- 64 KB hard cap per READ_MEMORY call
- user-mode VA range enforced (`0x10000..0x7FFFFFFEFFFF`)
- PASSIVE_LEVEL only
- unreadable pages/bad pids → NTSTATUS error, never a crash
- hypervisor-neutral (no VMX/CR/MSR access)

## Build

VS/WDK: `MSBuild.exe AlbionReader.vcxproj /p:Configuration=Release /p:Platform=x64`
(requires the `WindowsKernelModeDriver10.0` toolset, i.e. WDK-VS integration).

Or plain cl/link (see `C:\Temp\albion_build.cmd` pattern):
kernel headers from WDK `km`, `shared`+`ucrt` from the paired SDK version, then
link `ntoskrnl.lib hal.lib bufferoverflowfastfailk.lib` with `/NODEFAULTLIB`,
`/SUBSYSTEM:NATIVE`, `/ENTRY:DriverEntry`. Sign with a test cert
(`signtool sign /fd SHA256 ...`).

## Loading — mode 1: service (test-signed)

```bat
sc create AlbionReader type= kernel binPath= "C:\path\AlbionReader.sys"
sc start AlbionReader
```

Requires test signing (`bcdedit /set testsigning on`). Usermode talks to
`\\.\AlbionReader` via METHOD_BUFFERED IOCTLs `0x9E1/0x9E2/0x9E3`.

## Loading — mode 2: kdmapper (manual map)

```bat
kdmapper.exe AlbionReader.sys
```

Do **not** pass `--free` (the shm worker thread must stay alive).
Manual-mapped drivers get `DriverObject == NULL` (kdmapper passes the image
base only with `--PassAllocationPtr`, detected via the leading `'MZ'`), so the
driver runs the shared-memory transport instead of the device/IOCTL one:

- creates a named section `Global\AlbionReaderSHM`
  (`[header 64B][data 64KB][region table 768KB]` = `0xD0040` bytes), mapped
  into the **System process** address space via `ZwMapViewOfSection`
  (note: `MmMapViewInSystemSpace` deadlocks when called from a
  manually-mapped context — verified on Win10 19041);
- spawns a kernel worker thread (System process) that polls `ReqSeq` in the
  shared header and executes the same three handlers with the same validation;
- usermode (`Global\AlbionReaderSHM`) writes a request, bumps `ReqSeq`, spins
  on `ResSeq` (x64 TSO makes the plain stores/loads ordered).
- The SDK sends `SHUTDOWN` (`cmd 4`) to stop the worker.

SDK transport selection: try `\\.\AlbionReader`, fall back to the shm section.

## SDK

```python
from albion_key import get_key

key = get_key(pid)   # -> 96-byte DH secret, or None
```


What it does (all reads through the driver):

1. find `"g80\0"` in read-only `MEM_MAPPED` regions (IL2CPP metadata blob);
2. a qword in writable `MEM_PRIVATE` memory equal to that string address is
   `klass->name` (`name` at +0x10 in `Il2CppClass`) → `klass = qaddr - 0x10`,
   verified by re-reading `[klass + 0x10] == string_addr`;
3. scan writable private memory for qwords equal to `klass` → live `g80`
   instances (monitor at +0x08 must be 0);
4. `obj+0x40` must be a readable pointer (the Rijndael/AES object, sanity
   check), `obj+0x48` → IL2CPP `byte[]` (`+0x18` uint32 length, `+0x20` data)
   holding the 96-byte secret.

The klass search is slow (tens of MB metadata + hundreds of MB heap) and is
cached per `(pid, module_base)`.

## Testing (VirtualBox VM, Win10 19041)

Both transports verified end-to-end inside a VM against Windows APIs
(`VirtualQueryEx`, `EnumProcessModulesEx`):

- **Kernel unit tests** via the drvut framework (`driver-tester-main`): test
  driver links `memory.c/modules.c/regions.c` directly, 17/17 tests passed
  (limits, negative cases, unreadable pages, region-map sanity).
- **Usermode e2e**: `sdk/test_driver.py <device|shm>` — READ_MEMORY exact/
  unaligned/negatives, GET_MODULE (incl. case-insensitive + full path +
  not-found), ENUM_REGIONS exact match (202 regions), `get_key() -> None`
  for non-game processes. **ALL PASSED** for both `device` and `shm`.

Bugs found and fixed during VM testing:

1. `MmMapViewInSystemSpace` deadlocks in manually-mapped context → replaced
   with `ZwMapViewOfSection` into the System process (pid 4).
2. Writing the System-process view from `DriverEntry` (kdmapper process
   context) → access violation; view zeroing moved into the worker.
3. `ENUM_REGIONS` wrote its output while attached to the target address
   space → the System/process-shared view isn't addressable there; results
   now go through a non-paged pool intermediate and are copied out after
   detach.
4. SDK `get_module_base` request layout mismatch (`<QQII>` vs `<QII>`).

## Disclaimer

For learning/testing in your own lab. Runs on Windows 10 x64 (tested in VM on
19041/22H2, host Win10 22H2). Test-signed build + test certificate required
for the service mode.
