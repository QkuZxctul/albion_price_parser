/*
*   regions.c - IOCTL_ALB_ENUM_REGIONS handler
*
*   Returns the committed user-mode address map of the target process
*   (base, size, protect, type per region). The python side uses this to
*   decide what is safe to scan: the read-only MEM_MAPPED metadata blob,
*   and the writable MEM_PRIVATE heap regions that hold live objects.
*
*   Implemented by attaching to the process and querying
*   ZwQueryVirtualMemory(MemoryBasicInformation) from address 0 upward.
*   The reply is a two-phase protocol: if the caller's buffer is too
*   small the driver returns STATUS_BUFFER_TOO_SMALL with Information =
*   required size so the caller can retry once with the right buffer.
*/
#include "reader.h"

NTSTATUS
AlbEnumRegions(
    _In_    PALB_PID_REQUEST Request,
    _Out_   PVOID            OutBuffer,
    _In_    ULONG            OutLength,
    _Out_   ULONG_PTR        *Info)
{
    NTSTATUS                 status;
    PEPROCESS                process   = NULL;
    KAPC_STATE               apc_state;
    PALB_REGION_INFO         out       = NULL;
    PALB_REGION_INFO         tmp       = NULL;
    ULONG                    count     = 0;
    ULONG                    emitted   = 0;
    ULONG                    required;
    PVOID                    addr;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T                   current;
    BOOLEAN                  attached  = FALSE;

    *Info = 0;

    if (Request->Pid == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = PsLookupProcessByProcessId((HANDLE)Request->Pid, &process);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    KeStackAttachProcess(process, &apc_state);
    attached = TRUE;

    //
    // pass 1: count committed regions
    //

    addr    = NULL;
    current = 0;

    __try
    {
        for (;;)
        {
            status = ZwQueryVirtualMemory(
                ZwCurrentProcess(),
                addr,
                MemoryBasicInformation,
                &mbi,
                sizeof(mbi),
                NULL);

            if (!NT_SUCCESS(status))
            {
                break;
            }

            if (mbi.State == MEM_COMMIT)
            {
                count++;
            }

            current = (SIZE_T)mbi.BaseAddress + mbi.RegionSize;
            if (current <= (SIZE_T)addr || current > ALB_MAX_USER_ADDR)
            {
                break;
            }

            addr = (PVOID)current;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        KeUnstackDetachProcess(&apc_state);
        ObDereferenceObject(process);
        return STATUS_ACCESS_VIOLATION;
    }

    required = count * sizeof(ALB_REGION_INFO);

    if (OutLength < required)
    {
        KeUnstackDetachProcess(&apc_state);
        ObDereferenceObject(process);
        *Info = required;
        return STATUS_BUFFER_TOO_SMALL;
    }

    //
    // pass 2: emit entries into a kernel (non-paged) buffer: the shared/
    // system-buffer destination may be a user-mode VA of ANOTHER process
    // (shm transport maps it into System) and is not addressable while we
    // are KeStackAttachProcess'ed to the target address space.
    //
    tmp = (PALB_REGION_INFO)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                            required,
                                            ALB_POOL_TAG);
    if (tmp == NULL)
    {
        KeUnstackDetachProcess(&apc_state);
        ObDereferenceObject(process);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    out = (PALB_REGION_INFO)tmp;

    addr    = NULL;
    current = 0;

    __try
    {
        for (;;)
        {
            status = ZwQueryVirtualMemory(
                ZwCurrentProcess(),
                addr,
                MemoryBasicInformation,
                &mbi,
                sizeof(mbi),
                NULL);

            if (!NT_SUCCESS(status))
            {
                break;
            }

            /*
            *   Guard against pass-1/pass-2 drift: the game can commit new
            *   regions between the two walks, so `emitted` must never exceed
            *   the tmp buffer allocated with the pass-1 count (`required`).
            *   Otherwise this is a non-paged pool overflow -> delayed
            *   KERNEL_MODE_HEAP_CORRUPTION (0x13A).
            */
            if (mbi.State == MEM_COMMIT &&
                emitted < ALB_MAX_REGIONS &&
                (emitted + 1) * sizeof(ALB_REGION_INFO) <= required)
            {
                out[emitted].Base    = (UINT64)mbi.BaseAddress;
                out[emitted].Size    = (UINT64)mbi.RegionSize;
                out[emitted].Protect = (UINT32)mbi.Protect;
                out[emitted].Type    = (UINT32)mbi.Type;
                emitted++;
            }

            current = (SIZE_T)mbi.BaseAddress + mbi.RegionSize;
            if (current <= (SIZE_T)addr || current > ALB_MAX_USER_ADDR)
            {
                break;
            }

            addr = (PVOID)current;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = STATUS_ACCESS_VIOLATION;
        KeUnstackDetachProcess(&apc_state);
        ObDereferenceObject(process);
        ExFreePoolWithTag(tmp, ALB_POOL_TAG);
        *Info = emitted * sizeof(ALB_REGION_INFO);
        return status;
    }

    KeUnstackDetachProcess(&apc_state);
    ObDereferenceObject(process);

    /* now back in the caller's address space: publish the results */
    RtlCopyMemory(OutBuffer, tmp, (SIZE_T)emitted * sizeof(ALB_REGION_INFO));
    ExFreePoolWithTag(tmp, ALB_POOL_TAG);

    *Info = emitted * sizeof(ALB_REGION_INFO);
    return STATUS_SUCCESS;
}
