/*
*   memory.c - IOCTL_ALB_READ_MEMORY handler
*
*   The single primitive everything else is built on (the key search
*   itself lives in usermode/python on top of this).
*
*   Path: PsLookupProcessByProcessId -> MmCopyVirtualMemory.
*
*   Guarantees:
*     - read-only: only Source/Target roles are used, the target process
*       is never written to
*     - hard cap of 64 KB per call (bigger requests are refused)
*     - user-mode addresses only, canonical user VA range enforced
*     - an unreadable page returns an error instead of crashing
*/
#include "reader.h"

NTSTATUS
AlbReadMemory(
    _In_    PALB_READ_REQUEST Request,
    _Out_   PVOID             OutBuffer,
    _In_    ULONG             OutLength,
    _Out_   ULONG_PTR         *Info)
{
    NTSTATUS  status;
    PEPROCESS process      = NULL;
    SIZE_T    transferred  = 0;

    *Info = 0;

    if (Request->Size == 0 || Request->Size > ALB_MAX_READ)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (OutLength < Request->Size)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (Request->Pid == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (Request->Address < 0x10000 || Request->Address > ALB_MAX_USER_ADDR)
    {
        return STATUS_INVALID_PARAMETER;
    }

    status = PsLookupProcessByProcessId((HANDLE)Request->Pid, &process);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    //
    // copy target -> our (the IOCTL caller's) system buffer. KernelMode as
    // PreviousMode is safe: the system buffer is kernel memory already
    // probed by the I/O manager.
    //
    status = MmCopyVirtualMemory(
        process,
        (const VOID *)(ULONG_PTR)Request->Address,
        PsGetCurrentProcess(),
        OutBuffer,
        Request->Size,
        KernelMode,
        &transferred);

    ObDereferenceObject(process);

    if (!NT_SUCCESS(status))
    {
        return status;
    }

    *Info = transferred;
    return status;
}
