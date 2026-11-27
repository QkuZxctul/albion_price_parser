/*
*   shm.c - shared-memory transport for manually mapped (kdmapper) loading
*
*   A manually mapped driver receives DriverObject == NULL: there is no
*   device object and no IRP dispatch, so this module provides the same
*   three commands (READ_MEMORY / GET_MODULE / ENUM_REGIONS) over a named
*   section (\BaseNamedObjects\AlbionReaderSHM, usermode: Global\AlbionReaderSHM)
*   serviced by a kernel worker thread.
*
*   The commands reuse the IOCTL handlers verbatim (same validation, same
*   limits: 64 KB per read, user-VA range checks, read-only).
*
*   Note: a manually mapped driver cannot be unloaded by kdmapper while this
*   thread is running, so do NOT pass --free. The worker keeps the section
*   handle open for the lifetime of the mapping.
*/
#include "reader.h"

/* not exposed by kernel-mode headers */
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif

extern NTKERNELAPI PEPROCESS PsInitialSystemProcess; /* declared in ntddk.h */
static HANDLE       ShmSectionHandle = NULL;
static PVOID        ShmSystemView    = NULL;
static HANDLE       ShmThreadHandle  = NULL;
static volatile LONG ShmRunning      = 0;

static VOID
AlbShmProcess(
    _In_ PALB_SHM_HEADER Header,
    _In_ UINT8           *DataArea,
    _In_ UINT8           *RegionsArea)
{
    NTSTATUS  status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info   = 0;

    switch (Header->Command)
    {
    case ALB_SHM_CMD_READ:
    {
        ALB_READ_REQUEST req;

        req.Pid      = Header->Pid;
        req.Address  = Header->Address;
        req.Size     = Header->Size;
        req.Reserved = 0;

        status = AlbReadMemory(&req, DataArea, Header->Size, &info);
        break;
    }

    case ALB_SHM_CMD_MODULE:
    {
        ALB_MODULE_REQUEST req;
        UINT32             chars = Header->Size;

        if (chars > ALB_MAX_NAME_CHARS)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        req.Pid      = Header->Pid;
        req.NameChars = chars;
        req.Reserved  = 0;

        /* name bytes are staged in the shared data area */
        RtlCopyMemory((UINT8 *)&req + sizeof(ALB_MODULE_REQUEST), DataArea,
                      (SIZE_T)chars * sizeof(WCHAR));

        status = AlbGetModule(&req,
                              sizeof(ALB_MODULE_REQUEST) + chars * sizeof(WCHAR),
                              DataArea,
                              sizeof(ALB_MODULE_RESULT),
                              &info);

        if (NT_SUCCESS(status) && info >= sizeof(ALB_MODULE_RESULT))
        {
            PALB_MODULE_RESULT res = (PALB_MODULE_RESULT)DataArea;
            Header->ModuleBase = res->Base;
            Header->ModuleSize = res->Size;
        }
        break;
    }

    case ALB_SHM_CMD_REGIONS:
    {
        ALB_PID_REQUEST req;

        req.Pid = Header->Pid;

        status = AlbEnumRegions(&req, RegionsArea, ALB_SHM_REGIONS_SIZE, &info);
        break;
    }

    case ALB_SHM_CMD_SHUTDOWN:
        status = STATUS_SUCCESS;
        break;

    default:
        break;
    }

    Header->Status = (UINT32)status;
    Header->OutLen = (UINT32)info;
    KeMemoryBarrier();
    InterlockedExchange64((volatile LONG64 *)&Header->ResSeq, (LONG64)Header->ReqSeq);
}

static VOID
AlbShmWorker(_In_ PVOID Context)
{
    volatile PALB_SHM_HEADER header = (volatile PALB_SHM_HEADER)ShmSystemView;
    UINT8          *data    = (UINT8 *)ShmSystemView + ALB_SHM_HEADER_SIZE;
    UINT8          *regions = data + ALB_SHM_DATA_SIZE;
    UINT64          last    = 0;
    ULONG           idle    = 0;

    UNREFERENCED_PARAMETER(Context);

    DbgPrintEx(0, 0, "[alb] shm: worker started\n");

    /* zero the shared view from the System process context (the view
     * exists only there; DriverEntry runs in the mapper's process and
     * must not touch user-mode VAs of another process) */
    RtlZeroMemory((PVOID)header, ALB_SHM_TOTAL);
    DbgPrintEx(0, 0, "[alb] shm: view zeroed by worker\n");

    for (;;)
    {
        UINT64 req = header->ReqSeq;   /* volatile, aligned u64 read is atomic on x64 */

        if (req != last)
        {
            last = req;
            AlbShmProcess((PALB_SHM_HEADER)header, data, regions);
            idle = 0;

            if (header->Command == ALB_SHM_CMD_SHUTDOWN)
            {
                break;
            }
        }
        else if (++idle > 100000)
        {
            LARGE_INTEGER delay;

            /* ~1ms backoff when idle; back-to-back requests are picked up
             * inside the spin without ever reaching this sleep */
            idle        = 0;
            delay.QuadPart = -10000;
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
    }

    ShmRunning = 0;
    PsTerminateSystemThread(STATUS_SUCCESS);
}

BOOLEAN
AlbShmStart(VOID)
{
    NTSTATUS          status;
    OBJECT_ATTRIBUTES attrs;
    UNICODE_STRING    name;
    LARGE_INTEGER     max_size;
    SIZE_T            view_size = ALB_SHM_TOTAL;
    HANDLE            thread    = NULL;

    ShmRunning = 1;

    DbgPrintEx(0, 0, "[alb] shm: enter\n");

    RtlInitUnicodeString(&name, ALB_SHM_SECTION_NAME);
    InitializeObjectAttributes(&attrs, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    max_size.QuadPart = ALB_SHM_TOTAL;

    status = ZwCreateSection(
        &ShmSectionHandle,
        SECTION_ALL_ACCESS,
        &attrs,
        &max_size,
        PAGE_READWRITE,
        SEC_COMMIT,
        NULL);

    DbgPrintEx(0, 0, "[alb] shm: ZwCreateSection -> 0x%X\n", status);

    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[alb] shm: ZwCreateSection failed 0x%X\n", status);
        ShmRunning = 0;
        return FALSE;
    }

    /* map into the System process so the kernel worker thread (which runs in
     * the System process) sees it regardless of the process context
     * DriverEntry happened to run in. MmMapViewInSystemSpace deadlocks when
     * invoked from a manually-mapped driver's context (system-view lock),
     * so a plain ZwMapViewOfSection is used instead. */
    {
        OBJECT_ATTRIBUTES poa;
        CLIENT_ID         cid;
        HANDLE            sysproc = NULL;

        InitializeObjectAttributes(&poa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        RtlZeroMemory(&cid, sizeof(cid));
        cid.UniqueProcess = (HANDLE)4;   /* System */

        status = ZwOpenProcess(&sysproc, PROCESS_VM_OPERATION, &poa, &cid);
        if (!NT_SUCCESS(status))
        {
            DbgPrintEx(0, 0, "[alb] shm: ZwOpenProcess(System) failed 0x%X\n", status);
            ZwClose(ShmSectionHandle);
            ShmSectionHandle = NULL;
            ShmRunning = 0;
            return FALSE;
        }

        status = ZwMapViewOfSection(
            ShmSectionHandle,
            sysproc,
            &ShmSystemView,
            0,
            ALB_SHM_TOTAL,
            NULL,
            &view_size,
            ViewUnmap,
            0,
            PAGE_READWRITE);

        ZwClose(sysproc);

        DbgPrintEx(0, 0, "[alb] shm: ZwMapViewOfSection -> 0x%X at %p\n", status, ShmSystemView);

        if (!NT_SUCCESS(status))
        {
            DbgPrintEx(0, 0, "[alb] shm: map into System failed 0x%X\n", status);
            ZwClose(ShmSectionHandle);
            ShmSectionHandle = NULL;
            ShmRunning = 0;
            return FALSE;
        }
    }


    status = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, NULL, NULL, NULL, AlbShmWorker, NULL);

    DbgPrintEx(0, 0, "[alb] shm: PsCreateSystemThread -> 0x%X\n", status);

    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[alb] shm: PsCreateSystemThread failed 0x%X\n", status);
        ShmRunning = 0;
        return FALSE;
    }

    ShmThreadHandle = thread;
    /* keep the thread handle open for the lifetime of the mapping */

    DbgPrintEx(0, 0, "[alb] shm transport active: Global\\AlbionReaderSHM\n");
    return TRUE;
}
