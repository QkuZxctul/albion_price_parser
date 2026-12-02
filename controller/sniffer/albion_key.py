"""
albion_key.py — minimal SDK over the AlbionReader kernel driver.

One public entry point:

    get_key(pid) -> bytes | None

Given the PID of the running Albion Online client, returns the 96-byte
Rijndael/AES packet key (the DH secret stored in the IL2CPP ``g80`` network
peer object), or ``None`` when the process has no such key yet.

All process memory access goes through the kernel driver — never through
OpenProcess/ReadProcessMemory (BattlEye strips PROCESS_VM_READ). Nothing is
written to the game process and no DLLs are injected — the driver is a
strictly read-only primitive.

Driver transports (auto-detected in this order):

  1. Device/IOCTL  — ``\\\\.\\AlbionReader`` for a service-loaded driver
     (``sc create AlbionReader ...``): READ_MEMORY / GET_MODULE /
     ENUM_REGIONS via METHOD_BUFFERED IOCTLs.
  2. Shared memory — ``Global\\AlbionReaderSHM`` for a driver mapped with
     kdmapper (manual map: no DriverObject, so the driver exposes the same
     three commands over a named section + kernel worker thread).

How the key is located (usermode logic, the driver knows nothing about it):

  1. The IL2CPP metadata blob lives in read-only ``MEM_MAPPED`` regions;
     the class-name string ``"g80\\0"`` is located there.
  2. A qword in writable private memory whose value equals that string
     address is ``klass->name`` (``name`` sits at +0x10 in ``Il2CppClass``),
     so ``klass = qword_addr - 0x10``. Verified by re-reading
     ``[klass + 0x10] == string_addr``.
  3. Writable private memory is scanned for qwords equal to ``klass`` —
     live ``g80`` instances. A live object has monitor (+0x08) == 0.
  4. ``obj + 0x40`` must be a readable pointer (the Rijndael/AES object,
     sanity check), ``obj + 0x48`` points at an IL2CPP ``byte[]``
     (``+0x18`` uint32 length, ``+0x20`` data) holding the 96-byte secret.

The klass search is slow (tens of MB of metadata + hundreds of MB of
heap), so it is cached per ``(pid, module base)``; subsequent calls are
cheap until the process restarts.
"""

import ctypes
import hashlib
import os
import struct
import sys
import time
from collections import namedtuple
from typing import Iterator, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# constants (must mirror include/reader.h)
# ---------------------------------------------------------------------------

DEVICE_PATH = "\\\\.\\AlbionReader"

FILE_DEVICE_UNKNOWN = 0x22
METHOD_BUFFERED = 0
METHOD_OUT_DIRECT = 2
METHOD_IN_DIRECT = 1
METHOD_NEITHER = 3
FILE_ANY_ACCESS = 0

_IOCTL_BASE = 0x9E0
IOCTL_READ_MEMORY = (FILE_DEVICE_UNKNOWN << 16) | (FILE_ANY_ACCESS << 14) | ((_IOCTL_BASE + 1) << 2) | METHOD_BUFFERED
IOCTL_GET_MODULE = (FILE_DEVICE_UNKNOWN << 16) | (FILE_ANY_ACCESS << 14) | ((_IOCTL_BASE + 2) << 2) | METHOD_BUFFERED
IOCTL_ENUM_REGIONS = (FILE_DEVICE_UNKNOWN << 16) | (FILE_ANY_ACCESS << 14) | ((_IOCTL_BASE + 3) << 2) | METHOD_BUFFERED
IOCTL_SCAN_MEMORY = (FILE_DEVICE_UNKNOWN << 16) | (FILE_ANY_ACCESS << 14) | ((_IOCTL_BASE + 4) << 2) | METHOD_BUFFERED

# ALB_SCAN_FILTER_* / ALB_SCAN_FLAG_* (include/reader.h)
SCAN_FILTER_ALL = 0
SCAN_FILTER_PRIV_RW = 1
SCAN_FILTER_MAPPED_RO = 2
SCAN_FLAG_ALIGN8 = 0x1
SCAN_MAX_PATTERN = 64
SCAN_MAX_RESULTS = 65536

MAX_READ = 0x10000          # 64 KB driver cap per call
MAX_REGIONS = 32768
REGION_SIZE = 24            # ALB_REGION_INFO, packed
PAGE_SIZE = 0x1000

CHUNK = MAX_READ

PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40

MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000

USER_MAX = 0x00007FFFFFFEFFFF

GAME_MODULE = "GameAssembly.dll"
KEY_SIZE = 96

# shared-memory transport (kdmapper manual map), must mirror ALB_SHM_* in reader.h
SHM_NAME = "Global\\AlbionReaderSHM"
SHM_HEADER_SIZE = 64
SHM_DATA_SIZE = MAX_READ
SHM_REGIONS_SIZE = MAX_REGIONS * REGION_SIZE   # 0xC0000
SHM_TOTAL = SHM_HEADER_SIZE + SHM_DATA_SIZE + SHM_REGIONS_SIZE

SHM_CMD_READ = 1
SHM_CMD_MODULE = 2
SHM_CMD_REGIONS = 3
SHM_CMD_SHUTDOWN = 4

# ALB_SHM_HEADER field offsets (packed, 64 bytes)
SHM_OFF_REQSEQ = 0
SHM_OFF_RESSEQ = 8
SHM_OFF_COMMAND = 16
SHM_OFF_STATUS = 20
SHM_OFF_PID = 24
SHM_OFF_ADDRESS = 32
SHM_OFF_SIZE = 40
SHM_OFF_OUTLEN = 44
SHM_OFF_MODULEBASE = 48
SHM_OFF_MODULESIZE = 56

FILE_MAP_ALL_ACCESS = 0xF001F

Region = namedtuple("Region", "base size protect type")


class DriverNotLoaded(OSError):
    """Neither the device nor the shm section could be opened."""


class DriverError(OSError):
    """A driver request failed (bad pid, unreadable page, timeout, ...)."""


# ---------------------------------------------------------------------------
# kernel32 bindings
# ---------------------------------------------------------------------------

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateFileW.restype = ctypes.c_void_p
_kernel32.CreateFileW.argtypes = [
    ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
]
# NtCreateFile: used to open the device directly via the NT namespace
# ("\\??\\AlbionReader"). On this machine CreateFileW("\\\\.\\AlbionReader")
# spuriously fails with ERROR_FILE_NOT_FOUND even though the device and the
# \DosDevices symlink exist, while NtCreateFile on the same object succeeds.
_ntdll = ctypes.WinDLL("ntdll")
_ntdll.NtCreateFile.restype = ctypes.c_int32
_ntdll.NtCreateFile.argtypes = [
    ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32, ctypes.c_void_p,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
]

class _OBJECT_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_uint32), ("RootDirectory", ctypes.c_void_p),
        ("ObjectName", ctypes.c_void_p), ("Attributes", ctypes.c_uint32),
        ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQoS", ctypes.c_void_p),
    ]

class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_uint16), ("MaximumLength", ctypes.c_uint16),
        ("Buffer", ctypes.c_wchar_p),
    ]

def _nt_open_device(nt_path: str):
    """Open an NT-namespace object with read/write access; return handle or None."""
    us = _UNICODE_STRING(len(nt_path) * 2, (len(nt_path) + 1) * 2, nt_path)
    oa = _OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(_OBJECT_ATTRIBUTES)
    oa.ObjectName = ctypes.addressof(us)
    oa.Attributes = 0x40  # OBJ_CASE_INSENSITIVE
    iosb = (ctypes.c_uint8 * 24)()
    handle = ctypes.c_void_p()
    # GENERIC_READ | GENERIC_WRITE, FILE_OPEN (1), no sharing
    status = _ntdll.NtCreateFile(
        ctypes.byref(handle), 0xC0000000, ctypes.byref(oa), ctypes.byref(iosb),
        None, 0, 0, 1, 0, None, 0)
    if status == 0 and handle.value:
        return handle.value
    return None
_kernel32.DeviceIoControl.restype = ctypes.c_int
_kernel32.DeviceIoControl.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
    ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
]
_kernel32.OpenFileMappingW.restype = ctypes.c_void_p
_kernel32.OpenFileMappingW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
_kernel32.MapViewOfFile.restype = ctypes.c_void_p
_kernel32.MapViewOfFile.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_size_t,
]
_kernel32.QueryFullProcessImageNameW.restype = ctypes.c_int
_kernel32.UnmapViewOfFile.restype = ctypes.c_int
_kernel32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


# ---------------------------------------------------------------------------
# transports — common scanning helpers on top of read_memory
# ---------------------------------------------------------------------------

class _TransportBase:
    """Common helpers; subclasses implement read_memory/get_module_base/enum_regions."""

    def try_read(self, pid: int, addr: int, size: int) -> Optional[bytes]:
        try:
            return self.read_memory(pid, addr, size)
        except (DriverError, ValueError):
            return None

    def try_read_qword(self, pid: int, addr: int) -> Optional[int]:
        b = self.try_read(pid, addr, 8)
        return None if b is None else struct.unpack("<Q", b)[0]

    def try_read_u32(self, pid: int, addr: int) -> Optional[int]:
        b = self.try_read(pid, addr, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def read_span(
        self, pid: int, addr: int, size: int,
        chunk: int = CHUNK, overlap: int = 0) -> Iterator[Tuple[int, bytes]]:
        """
        Iterate a VA range in <=64KB chunks, skipping unreadable parts
        (failed 64KB chunks are retried page-wise). Yields (addr, bytes).
        With overlap=7 consecutive chunks share 7 bytes so 8-byte values
        straddling a chunk boundary are seen by at least one chunk.
        """
        off = 0
        while off < size:
            n = min(chunk, size - off)
            data = self.try_read(pid, addr + off, n)
            if data is not None:
                yield addr + off, data
            else:
                p = 0
                while p < n:
                    pn = min(PAGE_SIZE, n - p)
                    pd = self.try_read(pid, addr + off + p, pn)
                    if pd is not None:
                        yield addr + off + p, pd
                    p += pn
            off += chunk - overlap

    def read_qword_checked(self, pid: int, addr: int) -> Optional[int]:
        """qword that must also be a sane user pointer, else None"""
        v = self.try_read_qword(pid, addr)
        if v is None or v <= 0x10000 or v > USER_MAX:
            return None
        return v


class _DeviceTransport(_TransportBase):
    """IOCTL transport for a service-loaded driver (\\\\.\\AlbionReader)."""

    def __init__(self) -> None:
        self._handle = _nt_open_device("\\??\\AlbionReader")
        if self._handle is None:
            # fall back to the classic Win32 device path
            self._handle = _kernel32.CreateFileW(
                DEVICE_PATH, 0xC0000000, 0, None, 3, 0, None)  # 3 = OPEN_EXISTING
        if self._handle == INVALID_HANDLE_VALUE or not self._handle:
            raise DriverNotLoaded(
                "cannot open %s (win32 error %d)" % (DEVICE_PATH, ctypes.get_last_error()))
        self._region_buf = ctypes.create_string_buffer(MAX_REGIONS * REGION_SIZE)
        self._read_buf = ctypes.create_string_buffer(MAX_READ)

    def close(self) -> None:
        '''Закрыть дескриптор устройства.'''
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None

    def _ioctl(self, code: int, in_bytes: bytes, out_len: int, buf=None):
        returned = ctypes.c_uint32(0)
        if buf is None:
            buf = ctypes.create_string_buffer(out_len) if out_len else None
        ok = _kernel32.DeviceIoControl(
            self._handle, code, in_bytes, len(in_bytes),
            buf, out_len, ctypes.byref(returned), None)
        if not ok:
            return None, ctypes.get_last_error()
        return buf.raw[:returned.value], 0

    def read_memory(self, pid: int, addr: int, size: int) -> bytes:
        if size <= 0 or size > MAX_READ:
            raise ValueError("size must be 1..%d" % MAX_READ)
        data, err = self._ioctl(
            IOCTL_READ_MEMORY, struct.pack("<QQII", pid, addr, size, 0), size,
            buf=self._read_buf)
        if data is None:
            raise DriverError("read %#x (%d bytes) failed, win32 error %d" % (addr, size, err))
        return data[:size]

    def get_module_base(self, pid: int, name: str) -> Optional[Tuple[int, int]]:
        name_b = name.encode("utf-16-le")
        in_bytes = struct.pack("<QII", pid, len(name_b) // 2, 0) + name_b
        data, _err = self._ioctl(IOCTL_GET_MODULE, in_bytes, 16)
        if data is None or len(data) < 16:
            return None
        base, size = struct.unpack("<QI", data[:12])
        return (base, size) if base else None

    def enum_regions(self, pid: int) -> List[Region]:
        data, err = self._ioctl(
            IOCTL_ENUM_REGIONS, struct.pack("<Q", pid),
            MAX_REGIONS * REGION_SIZE, buf=self._region_buf)
        if data is None:
            raise DriverError("enum regions failed for pid %d, win32 error %d" % (pid, err))
        return _parse_regions(data, 0)

    def scan_memory(self, pattern: bytes, pid: int, filter_code: int = SCAN_FILTER_ALL,
                    align8: bool = False, max_results: int = SCAN_MAX_RESULTS) -> List[int]:
        """Кернел-скан: драйвер сам обходит память процесса и возвращает
        адреса, где встречается pattern. Один IOCTL вместо десятков тысяч
        READ_MEMORY. При старом драйвере (без IOCTL +4) бросает DriverError."""
        if not pattern or len(pattern) > SCAN_MAX_PATTERN:
            raise ValueError("pattern length must be 1..%d" % SCAN_MAX_PATTERN)
        flags = SCAN_FLAG_ALIGN8 if align8 else 0
        in_bytes = struct.pack("<QIIIII", pid, len(pattern), filter_code,
                               flags, max_results, 0) + pattern
        out_buf = ctypes.create_string_buffer(max_results * 8)
        data, err = self._ioctl(IOCTL_SCAN_MEMORY, in_bytes, max_results * 8,
                                buf=out_buf)
        if data is None:
            raise DriverError("scan failed, win32 error %d" % err)
        n = len(data) // 8
        return list(struct.unpack_from("<%dQ" % n, data, 0))


class _ShmTransport(_TransportBase):
    """
    Shared-memory transport for a kdmapper-mapped driver.

    Layout mirrors ALB_SHM_* in reader.h:
    [header 64B][data 64KB][region table 768KB]. One request slot; the
    driver's kernel worker polls ReqSeq and answers with ResSeq (x64 TSO
    makes the plain stores/loads ordered).
    """

    POLL_TIMEOUT_READ = 10.0
    POLL_TIMEOUT_REGIONS = 60.0

    def __init__(self) -> None:
        self._map = _kernel32.OpenFileMappingW(FILE_MAP_ALL_ACCESS, False, SHM_NAME)
        if not self._map:
            raise DriverNotLoaded(
                "cannot open %s (win32 error %d) — load the driver with kdmapper"
                % (SHM_NAME, ctypes.get_last_error()))
        self._view = _kernel32.MapViewOfFile(self._map, FILE_MAP_ALL_ACCESS, 0, 0, 0)
        if not self._view:
            raise DriverNotLoaded("MapViewOfFile failed (win32 error %d)" % ctypes.get_last_error())
        self._seq = self._read_u64(SHM_OFF_RESSEQ)  # continue after last answered request

    def close(self) -> None:
        '''Отмонтировать и закрыть секцию.'''
        if self._view:
            _kernel32.UnmapViewOfFile(self._view)
            self._view = None
        if self._map:
            _kernel32.CloseHandle(self._map)
            self._map = None

    # -- header accessors ---------------------------------------------------

    def _read_u64(self, off: int) -> int:
        return ctypes.c_uint64.from_address(self._view + off).value

    def _read_u32(self, off: int) -> int:
        return ctypes.c_uint32.from_address(self._view + off).value

    def _write_u64(self, off: int, val: int) -> None:
        ctypes.c_uint64.from_address(self._view + off).value = val

    def _write_u32(self, off: int, val: int) -> None:
        ctypes.c_uint32.from_address(self._view + off).value = val

    def _data(self) -> int:
        return self._view + SHM_HEADER_SIZE

    def _regions(self) -> int:
        return self._view + SHM_HEADER_SIZE + SHM_DATA_SIZE

    # -- request/response ---------------------------------------------------

    def _call(self, cmd: int, pid: int, address: int = 0, size: int = 0,
              name_b: bytes = b"", timeout: float = POLL_TIMEOUT_READ) -> int:
        """Submit one request; returns OutLen or raises DriverError."""
        v = self._view
        if name_b:
            ctypes.memmove(v + SHM_HEADER_SIZE, name_b, len(name_b))
        self._write_u32(SHM_OFF_COMMAND, cmd)
        self._write_u32(SHM_OFF_STATUS, 0)
        self._write_u64(SHM_OFF_PID, pid)
        self._write_u64(SHM_OFF_ADDRESS, address)
        self._write_u32(SHM_OFF_SIZE, size)
        self._write_u32(SHM_OFF_OUTLEN, 0)

        self._seq += 1
        self._write_u64(SHM_OFF_REQSEQ, self._seq)

        deadline = time.perf_counter() + timeout
        while ctypes.c_uint64.from_address(v + SHM_OFF_RESSEQ).value != self._seq:
            if time.perf_counter() > deadline:
                raise DriverError("shm: driver did not answer request seq=%d" % self._seq)
            time.sleep(0.0002)

        # let callers interpret driver-level statuses (e.g. STATUS_NOT_FOUND);
        # only transport-level failures (timeout) raise
        return self._read_u32(SHM_OFF_OUTLEN), self._read_u32(SHM_OFF_STATUS)

    # -- transport interface -------------------------------------------------

    def read_memory(self, pid: int, addr: int, size: int) -> bytes:
        if size <= 0 or size > MAX_READ:
            raise ValueError("size must be 1..%d" % MAX_READ)
        out_len, status = self._call(SHM_CMD_READ, pid, address=addr, size=size)
        if status != 0:
            raise DriverError("read %#x failed, NTSTATUS 0x%08X" % (addr, status))
        return ctypes.string_at(self._data(), size)

    def get_module_base(self, pid: int, name: str) -> Optional[Tuple[int, int]]:
        name_b = name.encode("utf-16-le")
        _out_len, status = self._call(SHM_CMD_MODULE, pid, size=len(name_b) // 2, name_b=name_b)
        if status != 0:
            return None
        base = self._read_u64(SHM_OFF_MODULEBASE)
        size = self._read_u32(SHM_OFF_MODULESIZE)
        return (base, size) if base else None

    def enum_regions(self, pid: int) -> List[Region]:
        out_len, status = self._call(SHM_CMD_REGIONS, pid, timeout=self.POLL_TIMEOUT_REGIONS)
        if status != 0 or out_len == 0 or out_len > SHM_REGIONS_SIZE:
            if status not in (0, 0xC0000225):
                raise DriverError("enum regions failed, NTSTATUS 0x%08X" % status)
            return []
        data = ctypes.string_at(self._regions(), out_len)
        return _parse_regions(data, 0)


def _parse_regions(data: bytes, offset: int) -> List[Region]:
    regions = []
    for off in range(offset, len(data) - REGION_SIZE + 1, REGION_SIZE):
        base, size, protect, rtype = struct.unpack_from("<QQII", data, off)
        regions.append(Region(base, size, protect, rtype))
    return regions

_shared: Optional[_TransportBase] = None


def _shared_driver() -> _TransportBase:
    global _shared
    if _shared is None:
        try:
            _shared = _DeviceTransport()
        except DriverNotLoaded:
            _shared = _ShmTransport()
    return _shared


# ---------------------------------------------------------------------------
# key search
# ---------------------------------------------------------------------------

_klass_cache = {}  # (pid, module_base) -> list[(klass_addr, string_addr)]


def _readable_mapped(r: Region) -> bool:
    return r.type == MEM_MAPPED and r.protect in (PAGE_READONLY, PAGE_EXECUTE_READ)


def _readable_image(r: Region) -> bool:
    return r.type == MEM_IMAGE and r.protect in (PAGE_READONLY, PAGE_EXECUTE_READ)


def _readable_static(r: Region) -> bool:
    return _readable_mapped(r) or _readable_image(r)


def _writable_private(r: Region) -> bool:
    return r.type == MEM_PRIVATE and r.protect in (PAGE_READWRITE, PAGE_EXECUTE_READWRITE)


def _find_string_addrs(drv: _TransportBase, pid: int, regions: List[Region],
                       needle: bytes) -> Set[int]:
    """Addresses of `needle` inside read-only MEM_MAPPED/MEM_IMAGE regions
    (metadata blob и секции GameAssembly.dll - имя класса может жить
    в любом из двух мест)."""
    addrs: Set[int] = set()
    keep = len(needle) - 1
    for r in regions:
        if not _readable_static(r):
            continue
        carry = b""
        for addr, buf in drv.read_span(pid, r.base, r.size, overlap=keep):
            data = carry + buf
            daddr = addr - len(carry)
            i = data.find(needle)
            while i != -1:
                addrs.add(daddr + i)
                i = data.find(needle, i + 1)
            carry = buf[-keep:]
    return addrs


def _scan_qwords(drv: _TransportBase, pid: int, regions: List[Region],
                 targets: Set[int]) -> Iterator[Tuple[int, int]]:
    """(addr, value) for qwords in writable MEM_PRIVATE regions whose value is in targets.

    Сначала пробует кернел-скан (один IOCTL на значение, ~секунды);
    при отсутствии поддержки в драйвере - медленный userspace-скан.
    """
    # быстрый путь: IOCTL_ALB_SCAN_MEMORY (только для IOCTL-транспорта)
    if getattr(drv, "_scan_ok", None) is not False and hasattr(drv, "scan_memory"):
        ok = True
        for t in targets:
            try:
                addrs = drv.scan_memory(struct.pack("<Q", t), pid,
                                        filter_code=SCAN_FILTER_PRIV_RW,
                                        align8=True)
            except AttributeError:
                ok = False
                break
            except DriverError as e:
                if "win32 error 1" in str(e) or "win32 error 87" in str(e):
                    ok = False   # старый драйвер без IOCTL +4
                    break
                raise
            for a in addrs:
                yield a, t
        if ok:
            drv._scan_ok = True
            return
        drv._scan_ok = False   # больше не пробовать в этом транспорте

    # медленный путь: чтение всего heap через READ_MEMORY по 64 КБ
    patterns = {t: struct.pack("<Q", t) for t in targets}
    for r in regions:
        if not _writable_private(r):
            continue
        for addr, buf in drv.read_span(pid, r.base, r.size, overlap=7):
            for t, pat in patterns.items():
                i = buf.find(pat)
                while i != -1:
                    yield addr + i, t
                    i = buf.find(pat, i + 1)


def _find_klass_candidates(drv: _TransportBase, pid: int,
                           regions: List[Region]) -> List[Tuple[int, int]]:
    """
    klass candidates as (klass_addr, string_addr). klass->name lives at
    +0x10, so a qword holding the class-name string address is klass + 0x10.
    Класс DH-провайдера в старых билдах назывался "g80", в новых - "g88",
    ищем оба имени.
    """
    # strings = _find_string_addrs(drv, pid, regions, b"g80\x00")
    strings = _find_string_addrs(drv, pid, regions, b"g88\x00")
    if not strings:
        return []

    candidates: List[Tuple[int, int]] = []
    seen: Set[int] = set()
    for qaddr, saddr in _scan_qwords(drv, pid, regions, strings):
        klass = qaddr - 0x10
        if klass in seen or klass <= 0x10000 or klass > USER_MAX:
            continue
        # explicit check per spec: [klass + 0x10] == ref
        if drv.try_read_qword(pid, klass + 0x10) != saddr:
            continue
        seen.add(klass)
        candidates.append((klass, saddr))
    return candidates


def _find_instances(drv: _TransportBase, pid: int, regions: List[Region],
                    klass: int) -> Iterator[int]:
    """
    Live g80 objects: qword == klass in writable private memory, and the
    monitor word at +0x08 is zero.
    """
    seen: Set[int] = set()
    for obj_addr, _val in _scan_qwords(drv, pid, regions, {klass}):
        if obj_addr in seen:
            continue
        seen.add(obj_addr)
        monitor = drv.try_read_qword(pid, obj_addr + 8)
        if monitor == 0:
            yield obj_addr


def _extract_key(drv: _TransportBase, pid: int, obj: int) -> Optional[bytes]:
    """obj+0x40 = Rijndael/AES object (sanity), obj+0x48 = IL2CPP byte[] secret."""
    aes = drv.read_qword_checked(pid, obj + 0x40)
    arr = drv.read_qword_checked(pid, obj + 0x48)
    if not aes or not arr:
        return None
    if drv.try_read_qword(pid, aes) is None:   # AES object must be readable
        return None

    length = drv.try_read_u32(pid, arr + 0x18)
    if length is None or length < KEY_SIZE:
        return None

    return drv.try_read(pid, arr + 0x20, KEY_SIZE)


# ---------------------------------------------------------------------------
# public API: MemoryReader + DriverManager
# ---------------------------------------------------------------------------

GAME_EXE = "Albion-Online.exe"

# Default location of the .sys (overridable via env var)
DRIVER_SYS_PATH = os.environ.get(
    "ALBION_DRIVER_SYS", r"C:\albion\real4\AlbionReader.sys")
SERVICE_NAME = "AlbionReaderSvc"


class MemoryReader:
    """Клиент драйвера: открытое устройство/секция + чтение памяти игры.

    Используется как контекстный менеджер:

        with MemoryReader() as reader:
            mats = reader.get_key_materials(pid)
    """

    def __init__(self) -> None:
        self._t: Optional[_TransportBase] = None

    # -- жизненный цикл ------------------------------------------------------

    def open(self) -> "MemoryReader":
        """Подключиться к драйверу (устройство IOCTL или shared memory)."""
        if self._t is None:
            try:
                self._t = _DeviceTransport()
            except DriverNotLoaded:
                self._t = _ShmTransport()
        return self

    def close(self) -> None:
        t, self._t = self._t, None
        if t is not None:
            try:
                t.close()
            except Exception:
                pass

    def __enter__(self) -> "MemoryReader":
        return self.open()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _transport(self) -> _TransportBase:
        if self._t is None:
            self.open()
        return self._t

    # -- транспортные операции ------------------------------------------------

    def read_memory(self, pid: int, addr: int, size: int) -> bytes:
        return self._transport().read_memory(pid, addr, size)

    def get_module_base(self, pid: int, name: str) -> Optional[Tuple[int, int]]:
        return self._transport().get_module_base(pid, name)

    def enum_regions(self, pid: int) -> List[Region]:
        return self._transport().enum_regions(pid)

    # -- поиск ключей -----------------------------------------------------------

    def get_key_materials(self, pid: int, probe_aes: bool = False) -> Optional[dict]:
        """Возвращает материалы ключей из ВСЕХ живых сетевых peer-ов (g80):

          {
            'instances': [
              { 'secret96': 96-байтный DH-секрет,
                'sha256':   SHA256(секрета) - ключ AES,
                'aes_obj':  адрес AES-объекта,
                'aes_key':  ключ из byte[] внутри AES-объекта (если найден), }, ...
            ],
          }
        None - процесс не существует или объекты ещё не инициализированы.
        Актуальный peer определяется на этапе расшифровки перебором.
        """
        drv = self._transport()
        try:
            regions = drv.enum_regions(pid)
        except DriverError:
            return None
        if not regions:
            return None
        mod = drv.get_module_base(pid, GAME_MODULE)
        module_base = mod[0] if mod else 0
        cache_key = (pid, module_base)
        candidates = _klass_cache.get(cache_key)
        if candidates is None:
            candidates = _find_klass_candidates(drv, pid, regions)
            if not candidates:
                return None
            _klass_cache[cache_key] = candidates
        instances = []
        for klass, _saddr in candidates:
            for obj in _find_instances(drv, pid, regions, klass):
                aes = drv.read_qword_checked(pid, obj + 0x40)
                arr = drv.read_qword_checked(pid, obj + 0x48)
                if not aes or not arr:
                    continue
                if drv.try_read_qword(pid, aes) is None:
                    continue
                secret = drv.try_read(pid, arr + 0x20, KEY_SIZE)
                if not secret or not any(secret):
                    continue
                inst = {
                    "obj": obj,
                    "secret96": secret,
                    "sha256": hashlib.sha256(secret).digest(),
                    "aes_obj": aes,
                }
                if probe_aes:
                    inst["aes_key"] = _extract_aes_key(drv, pid, aes)
                instances.append(inst)
        if not instances:
            return None
        return {"instances": instances}

    def get_key(self, pid: int) -> Optional[bytes]:
        """Первый найденный 96-байтный DH-секрет процесса игры, либо None."""
        drv = self._transport()
        try:
            regions = drv.enum_regions(pid)
        except DriverError:
            return None  # нет такого процесса
        if not regions:
            return None

        mod = drv.get_module_base(pid, GAME_MODULE)
        module_base = mod[0] if mod else 0
        cache_key = (pid, module_base)

        candidates = _klass_cache.get(cache_key)
        if candidates is None:
            candidates = _find_klass_candidates(drv, pid, regions)
            if not candidates:
                return None
            _klass_cache[cache_key] = candidates

        for klass, _saddr in candidates:
            for obj in _find_instances(drv, pid, regions, klass):
                key = _extract_key(drv, pid, obj)
                if key is not None:
                    return key
        return None


class DriverManager:
    r"""Управление жизненным циклом драйвера в системе (сервис SCM).

        dm = DriverManager(r"C:\path\to\AlbionReader.sys")
        with dm:              # dm.load_driver() ... dm.close_driver()
            ...

    BattlEye проверяет окружение только при старте игры, поэтому драйвер
    обязан находиться в памяти лишь на время чтения ключей - контекстный
    менеджер гарантирует выгрузку даже при исключении.
    """

    def __init__(self, driver_path: str = DRIVER_SYS_PATH,
                 service_name: str = SERVICE_NAME) -> None:
        self.driver_path = driver_path
        self.service_name = service_name
        self._loaded = False

    # -- жизненный цикл ------------------------------------------------------

    def load_driver(self) -> None:
        """Создать (при необходимости) и запустить сервис драйвера. Нужен админ."""
        global _shared
        if not os.path.isfile(self.driver_path):
            raise DriverNotLoaded("driver image not found: %s" % self.driver_path)
        driver_service_start(self.driver_path, self.service_name)
        _shared = None        # устройство появляется только после старта
        self._loaded = True

    def close_driver(self) -> None:
        """Выгрузить драйвер (сервис остаётся зарегистрированным -
        это позволяет избежать гонок marked-for-delete).

        ВАЖНО: сначала закрываем хэндл устройства - открытый хэндл
        держит выгрузку в STOP_PENDING до закрытия."""
        global _shared
        drv, _shared = _shared, None
        if drv is not None:
            try:
                drv.close()
            except Exception:
                pass
        try:
            driver_service_stop(self.service_name, remove=False)
        finally:
            _shared = None
            self._loaded = False

    def __enter__(self) -> "DriverManager":
        self.load_driver()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close_driver()

    # -- основная операция ------------------------------------------------------

    def get_keys(self, pid: Optional[int] = None) -> List[bytes]:
        """Найти процесс игры (или использовать переданный pid), под
        with-менеджером прочитать из памяти игры ключи шифрования и вернуть их.

        Возвращает список AES-ключей (SHA256 от 96-байтного DH-секрета)
        всех живых g80-инстансов - актуальный определяется перебором
        на этапе расшифровки.
        """
        if pid is None:
            pid = find_pid_by_name(GAME_EXE)
        if pid is None:
            raise DriverNotLoaded("игра %s не запущена" % GAME_EXE)
        with self:
            with MemoryReader() as reader:
                mats = reader.get_key_materials(pid)
        if not mats:
            return []
        return [inst["sha256"] for inst in mats.get("instances", [])
                if inst.get("sha256")]


def find_pid_by_name(name: str) -> Optional[int]:
    """Best-effort pid lookup for the CLI (no VM_READ access needed)."""
    psapi = ctypes.WinDLL("psapi")
    n = 4096
    while True:
        arr = (ctypes.c_uint32 * n)()
        needed = ctypes.c_uint32(0)
        if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
            return None
        count = needed.value // ctypes.sizeof(ctypes.c_uint32)
        for i in range(count):
            pid = arr[i]
            if not pid:
                continue
            h = _kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                continue
            try:
                size = ctypes.c_uint32(512)
                buf = ctypes.create_unicode_buffer(512)
                if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    exe = buf.value.rsplit("\\", 1)[-1].lower()
                    if exe == name.lower():
                        return pid
            finally:
                _kernel32.CloseHandle(h)
        if count < n:
            return None
        n *= 2


def shutdown_driver() -> None:
    """Ask the shm worker to stop (safe only for manual-map teardown)."""
    global _shared
    if isinstance(_shared, _ShmTransport):
        try:
            _shared._call(SHM_CMD_SHUTDOWN, 0, timeout=5.0)
        except DriverError:
            pass


# ---------------------------------------------------------------------------
# driver service auto-management
# ---------------------------------------------------------------------------

_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi32.OpenSCManagerW.restype = ctypes.c_void_p
_advapi32.OpenSCManagerW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
_advapi32.OpenServiceW.restype = ctypes.c_void_p
_advapi32.OpenServiceW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
_advapi32.CreateServiceW.restype = ctypes.c_void_p
_advapi32.CreateServiceW.argtypes = [
    ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
    ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_wchar_p,
    ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_wchar_p,
    ctypes.c_wchar_p, ctypes.c_wchar_p,
]
_advapi32.StartServiceW.restype = ctypes.c_int
_advapi32.StartServiceW.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
_advapi32.ControlService.restype = ctypes.c_int
_advapi32.ControlService.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
_advapi32.QueryServiceStatus.restype = ctypes.c_int
_advapi32.QueryServiceStatus.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_advapi32.DeleteService.restype = ctypes.c_int
_advapi32.DeleteService.argtypes = [ctypes.c_void_p]
_advapi32.CloseServiceHandle.restype = ctypes.c_int
_advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]

_SC_MANAGER_ALL_ACCESS = 0xF003F
_SERVICE_ALL_ACCESS = 0xF01FF
_SERVICE_KERNEL_DRIVER = 1
_SERVICE_DEMAND_START = 3
_SERVICE_ERROR_NORMAL = 1
_SERVICE_STOP = 0x00000001
_SERVICE_STOPPED = 1
_SERVICE_RUNNING = 4
_ERROR_SERVICE_DOES_NOT_EXIST = 1060
_ERROR_SERVICE_ALREADY_RUNNING = 1056


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32), ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32), ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32), ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


_advapi32.ChangeServiceConfigW.restype = ctypes.c_int
_advapi32.ChangeServiceConfigW.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
    ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
]

_SERVICE_NO_CHANGE = 0xFFFFFFFF
_SERVICE_DEMAND_START_CFG = 3


def _sc_open():
    handle = _advapi32.OpenSCManagerW(None, None, _SC_MANAGER_ALL_ACCESS)
    if not handle:
        raise OSError(ctypes.get_last_error(),
                      "OpenSCManager failed — запустите SDK от имени администратора")
    return handle


def _svc_state(svc: int) -> int:
    st = _SERVICE_STATUS()
    if _advapi32.QueryServiceStatus(svc, ctypes.byref(st)):
        return st.dwCurrentState
    return 0


def driver_service_start(sys_path: str = DRIVER_SYS_PATH, name: str = SERVICE_NAME) -> None:
    """Create (if needed) and start the kernel driver service. Needs admin.
    Ретраит при гонке с 'marked for delete' от предыдущего цикла."""
    if not os.path.isfile(sys_path):
        raise DriverNotLoaded("driver image not found: %s" % sys_path)
    last_err: OSError = None
    for attempt in range(3):
        try:
            _driver_service_start_once(sys_path, name)
            return
        except OSError as e:
            last_err = e
            code = e.winerror if getattr(e, "winerror", None) is not None else e.errno
            if code in (1058, 1072, 1073):
                # сервис в грязном состоянии — удалить и пересоздать
                try:
                    driver_service_stop(name, remove=True)
                except Exception:
                    pass
                time.sleep(0.5)
                continue
            raise
    raise last_err


def _driver_service_start_once(sys_path: str, name: str) -> None:
    sc = _sc_open()
    try:
        svc = _advapi32.OpenServiceW(sc, name, _SERVICE_ALL_ACCESS)
        if not svc:
            if ctypes.get_last_error() != _ERROR_SERVICE_DOES_NOT_EXIST:
                raise OSError(ctypes.get_last_error(), "OpenService failed")
            svc = _advapi32.CreateServiceW(
                sc, name, name, _SERVICE_ALL_ACCESS, _SERVICE_KERNEL_DRIVER,
                _SERVICE_DEMAND_START, _SERVICE_ERROR_NORMAL, sys_path,
                None, None, None, None, None)
            if not svc:
                raise OSError(ctypes.get_last_error(), "CreateService failed")
        try:
            if _svc_state(svc) != _SERVICE_RUNNING:
                if not _advapi32.StartServiceW(svc, 0, None):
                    err = ctypes.get_last_error()
                    if err == 1058:
                        # сервис отключён — принудительно вернём demand-старт и повторим
                        _advapi32.ChangeServiceConfigW(
                            svc, _SERVICE_NO_CHANGE, _SERVICE_DEMAND_START_CFG,
                            _SERVICE_NO_CHANGE, None, None, None, None, None, None, None)
                        if _advapi32.StartServiceW(svc, 0, None):
                            err = 0
                    if err != 0 and err != _ERROR_SERVICE_ALREADY_RUNNING:
                        raise OSError(err, "StartService failed (driver rejected? DSE active?)")
        finally:
            _advapi32.CloseServiceHandle(svc)
    finally:
        _advapi32.CloseServiceHandle(sc)


def driver_service_stop(name: str = SERVICE_NAME, remove: bool = True) -> None:
    """Stop the driver service and (by default) delete its registration."""
    sc = _sc_open()
    try:
        svc = _advapi32.OpenServiceW(sc, name, _SERVICE_ALL_ACCESS)
        if not svc:
            return  # nothing to do
        try:
            if _svc_state(svc) != _SERVICE_STOPPED:
                status = _SERVICE_STATUS()
                _advapi32.ControlService(svc, _SERVICE_STOP, ctypes.byref(status))
                for _ in range(50):          # up to ~5 s
                    if _svc_state(svc) == _SERVICE_STOPPED:
                        break
                    time.sleep(0.1)
            if remove:
                _advapi32.DeleteService(svc)
        finally:
            _advapi32.CloseServiceHandle(svc)
    finally:
        _advapi32.CloseServiceHandle(sc)


def get_key_auto(pid: int, sys_path: str = DRIVER_SYS_PATH,
                 keep_service: bool = False) -> Optional[bytes]:
    """
    One-shot managed read: start the driver service, call get_key(), then
    stop (and delete) the service again.

    This is the safe sequence when BattlEye is running: the driver is only
    resident while the scan runs, so the game never starts with it loaded.
    ``keep_service=True`` stops but keeps the service registered.
    Raises whatever get_key raises (DriverNotLoaded/DriverError/OSError).
    """
    driver_service_start(sys_path)
    try:
        # fresh transport: the device appears only after the service start
        global _shared
        _shared = None
        return get_key(pid)
    finally:
        driver_service_stop(remove=not keep_service)
        _shared = None


# ---------------------------------------------------------------------------
# legacy wrappers (старый функциональный API поверх классов)
# ---------------------------------------------------------------------------


def get_key(pid: int) -> Optional[bytes]:
    """96-байтный секрет первого живого g80 процесса pid, либо None."""
    with MemoryReader() as r:
        return r.get_key(pid)


def get_key_materials(pid: int, probe_aes: bool = False) -> Optional[dict]:
    """Материалы ключей всех живых g80 процесса pid, либо None."""
    with MemoryReader() as r:
        return r.get_key_materials(pid, probe_aes)


def get_key_auto(pid: int, sys_path: str = DRIVER_SYS_PATH,
                 keep_service: bool = False) -> Optional[bytes]:
    """Одна управляемая операция: загрузить драйвер, прочитать ключ, выгрузить."""
    driver_service_start(sys_path)
    try:
        global _shared
        _shared = None
        return get_key(pid)
    finally:
        driver_service_stop(remove=not keep_service)
        _shared = None


def _main() -> int:
    if len(sys.argv) != 2:
        print("usage: python albion_key.py <pid | Albion-Online.exe>")
        return 2
    arg = sys.argv[1]
    if arg.isdigit():
        pid = int(arg)
    else:
        pid = find_pid_by_name(arg)
        if pid is None:
            print("process %r not found" % arg)
            return 1
        print("pid: %d" % pid)

    dm = DriverManager()
    try:
        keys = dm.get_keys(pid)
    except Exception as e:
        print("error: %s" % e)
        return 1
    if not keys:
        print("keys: none")
        return 1
    for i, k in enumerate(keys):
        print("KEY%d (%d bytes): %s" % (i, len(k), k.hex()))
    return 0


if __name__ == "__main__":
    sys.exit(_main())
