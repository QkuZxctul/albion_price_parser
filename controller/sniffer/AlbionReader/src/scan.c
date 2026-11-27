/*
*   scan.c - IOCTL_ALB_SCAN_MEMORY handler
*
*   Searches the target process memory for a byte pattern and returns
*   every matching user-mode address. The whole scan happens inside the
*   kernel: one IOCTL replaces the tens of thousands of READ_MEMORY
*   round-trips the user-mode scanner used to make (each of them paid a
*   ctypes/DeviceIoControl marshalling cost of ~175 us, which dominated
*   the total scan time).
*
*   Path: PsLookupProcessByProcessId -> KeStackAttachProcess (once) ->
*         ZwQueryVirtualMemory walk -> direct RtlCopyMemory of committed
*         readable regions under __try/__except -> in-kernel pattern scan.
*
*   Guarantees (same as the rest of the driver):
*     - read-only: the target process is never written to
*     - user-mode address range enforced
*     - unreadable/unexpected pages are skipped, never crash
*     - PASSIVE_LEVEL only (checked in the IOCTL dispatcher)
*/
#include "reader.h"

#define ALB_SCAN_CHUNK   (2 * 1024 * 1024)   /* in-kernel copy granularity  */

/*
*   Does the region match the caller's filter?
*/
static BOOLEAN
AlbScanRegionMatches(
    _In_ UINT32 Filter,
    _In_ UINT32 Protect,
    _In_ UINT32 Type)
{
    BOOLEAN readable = FALSE;
    BOOLEAN writable = FALSE;

    switch (Protect)
    {
    case PAGE_READONLY:
    case PAGE_EXECUTE_READ:
    case PAGE_WRITECOPY:
        readable = TRUE;
        break;
    case PAGE_READWRITE:
    case PAGE_EXECUTE_READWRITE:
        readable = TRUE;
        writable = TRUE;
        break;
    default:
        return FALSE;   /* NOACCESS / guard / unknown: skip */
    }

    switch (Filter)
    {
    case ALB_SCAN_FILTER_ALL:
        return readable;
    case ALB_SCAN_FILTER_PRIV_RW:
        return writable && Type == MEM_PRIVATE;
    case ALB_SCAN_FILTER_MAPPED_RO:
        return readable && Type == MEM_MAPPED;
    default:
        return readable;
    }
}

/*
*   Find all occurrences of Pattern in data[start..] and record their
*   absolute addresses. Matches that end at or before 'report_from'
*   (relative offset) are skipped: they were already reported when the
*   previous chunk was scanned.
*/
static VOID
AlbScanBuffer(
    _In_    const UINT8  *data,
    _In_    SIZE_T        length,
    _In_    UINT64        base_addr,
    _In_    SIZE_T        report_from,     /* relative offset of first new match */
    _In_    const UINT8  *pattern,
    _In_    ULONG         pattern_len,
    _In_    BOOLEAN       align8,
    _Inout_ UINT64       *results,
    _In_    ULONG         cap,
    _Inout_ ULONG        *found)
{
    SIZE_T  i;
    UINT8   first = pattern[0];
    SIZE_T  start = report_from;

    if (align8 && start < 8)
    {
        start = 0;
    }

    for (i = start; i + (SIZE_T)pattern_len <= length; )
    {
        const UINT8 *hit;
        SIZE_T span = length - i;

        hit = (const UINT8 *)memchr(data + i, first, span);
        if (hit == NULL)
        {
            break;
        }

        i = (SIZE_T)(hit - data);

        if (i + (SIZE_T)pattern_len <= length &&
            RtlEqualMemory(data + i, pattern, pattern_len))
        {
            if (align8 && ((base_addr + (UINT64)i) & 7) != 0)
            {
                i += 1;
                continue;
            }
            if (*found < cap)
            {
                results[*found] = base_addr + (UINT64)i;
                (*found)++;
            }
        }

        i += 1;
    }
}

NTSTATUS
AlbScanMemory(
    _In_    PALB_SCAN_REQUEST Request,
    _In_    ULONG             InputLength,
    _Out_   PVOID             OutBuffer,
    _In_    ULONG             OutLength,
    _Out_   ULONG_PTR         *Info)
{
    NTSTATUS      status;
    PEPROCESS     process    = NULL;
    KAPC_STATE    apc_state;
    UINT8        *chunk      = NULL;
    UINT8         carry[ALB_SCAN_MAX_PATTERN];
    ULONG         carry_len  = 0;
    UINT64       *results    = NULL;
    ULONG         cap;
    ULONG         found      = 0;
    ULONG         pattern_len;
    SIZE_T        work;
    PVOID         addr;
    SIZE_T        current;
    BOOLEAN       attached   = FALSE;
    const UINT8  *pattern;
    BOOLEAN       align8;

    *Info = 0;

    pattern_len = Request->PatternLen;

    if (Request->Pid == 0 ||
        pattern_len == 0 ||
        pattern_len > ALB_SCAN_MAX_PATTERN ||
        InputLength < sizeof(ALB_SCAN_REQUEST) + (SIZE_T)pattern_len)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (Request->MaxResults == 0 || Request->MaxResults > ALB_SCAN_MAX_RESULTS)
    {
        Request->MaxResults = ALB_SCAN_MAX_RESULTS;
    }

    cap = Request->MaxResults;
    if (OutLength < (ULONG)(cap * sizeof(UINT64)))
    {
        /* the caller must provide a full-size results buffer */
        return STATUS_BUFFER_TOO_SMALL;
    }

    pattern = (const UINT8 *)Request + sizeof(ALB_SCAN_REQUEST);
    align8  = (Request->Flags & ALB_SCAN_FLAG_ALIGN8) ? TRUE : FALSE;

    status = PsLookupProcessByProcessId((HANDLE)Request->Pid, &process);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    /* chunk buffer carries pattern_len-1 bytes of overlap at its front */
    work = ALB_SCAN_CHUNK + (SIZE_T)ALB_SCAN_MAX_PATTERN;

    chunk = (UINT8 *)ExAllocatePool2(POOL_FLAG_NON_PAGED, work, ALB_POOL_TAG);
    results = (UINT64 *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                        (SIZE_T)cap * sizeof(UINT64),
                                        ALB_POOL_TAG);
    if (chunk == NULL || results == NULL)
    {
        if (chunk)   ExFreePoolWithTag(chunk, ALB_POOL_TAG);
        if (results) ExFreePoolWithTag(results, ALB_POOL_TAG);
        ObDereferenceObject(process);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeStackAttachProcess(process, &apc_state);
    attached = TRUE;

    addr    = NULL;
    current = 0;

    __try
    {
        for (;;)
        {
            MEMORY_BASIC_INFORMATION mbi;
            UINT64 region_base;
            UINT64 region_size;
            UINT64 off;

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

            region_base = (UINT64)mbi.BaseAddress;
            region_size = (UINT64)mbi.RegionSize;

            if (mbi.State == MEM_COMMIT &&
                region_base <= ALB_MAX_USER_ADDR &&
                AlbScanRegionMatches(Request->Filter,
                                     (UINT32)mbi.Protect,
                                     (UINT32)mbi.Type))
            {
                /* walk the region in large chunks */
                off = 0;
                carry_len = 0;   /* no overlap at region start */

                while (off < region_size && found < cap)
                {
                    SIZE_T  n = (SIZE_T)(region_size - off);

                    UINT64  base_addr;
                    ULONG   added = 0;
                    ULONG   report_from;
                    SIZE_T  tail_src;

                    if (n > ALB_SCAN_CHUNK)
                    {
                        n = ALB_SCAN_CHUNK;
                    }

                    base_addr = region_base + off;

                    __try
                    {
                        /* combined buffer: [carry][chunk] */
                        if (carry_len)
                        {
                            RtlCopyMemory(chunk, carry, carry_len);
                        }
                        RtlCopyMemory(chunk + carry_len,
                                      (PVOID)(ULONG_PTR)base_addr,
                                      n);

                        report_from = carry_len;

                        AlbScanBuffer(
                            chunk,
                            carry_len + n,
                            base_addr - (UINT64)carry_len,
                            report_from,
                            pattern,
                            pattern_len,
                            align8,
                            results,
                            cap,
                            &found);

                        /* keep the tail of this chunk as the next carry */
                        tail_src = carry_len + n;
                        carry_len = (ULONG)pattern_len - 1;
                        if ((SIZE_T)carry_len > n)
                        {
                            carry_len = (ULONG)n;
                        }
                        if (carry_len)
                        {
                            RtlCopyMemory(carry,
                                          chunk + tail_src - carry_len,
                                          carry_len);
                        }
                    }
                    __except (EXCEPTION_EXECUTE_HANDLER)
                    {
                        carry_len = 0;   /* unreadable chunk: skip it */
                    }

                    off += (UINT64)n;
                }
            }

            if (found >= cap)
            {
                break;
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
        found  = 0;
    }

    KeUnstackDetachProcess(&apc_state);
    attached = FALSE;

    /* publish results into the system buffer (caller's address space) */
    if (NT_SUCCESS(status))
    {
        ULONG copy = found;
        if (copy * sizeof(UINT64) > OutLength)
        {
            copy = OutLength / sizeof(UINT64);
        }
        if (copy)
        {
            RtlCopyMemory(OutBuffer, results, (SIZE_T)copy * sizeof(UINT64));
        }
        *Info = (ULONG_PTR)copy * sizeof(UINT64);
        status = STATUS_SUCCESS;
    }

    ExFreePoolWithTag(chunk, ALB_POOL_TAG);
    ExFreePoolWithTag(results, ALB_POOL_TAG);

    if (attached)
    {
        KeUnstackDetachProcess(&apc_state);
    }

    ObDereferenceObject(process);
    return status;
}
