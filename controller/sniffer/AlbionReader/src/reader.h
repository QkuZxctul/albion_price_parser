/*
*   reader.h - shared definitions for the AlbionReader kernel driver
*
*   Minimal READ-ONLY memory access driver for the Albion Online client
*   (BattlEye strips PROCESS_VM_READ from usermode callers; the kernel is
*   not subject to that restriction).
*
*   Design rules:
*     - three IOCTLs and nothing else: READ_MEMORY / GET_MODULE / ENUM_REGIONS
*     - read-only: no code path in this driver writes to a target process
*     - max 64 KB per READ_MEMORY call
*     - PASSIVE_LEVEL only, user buffers validated, failures are returned
*       as NTSTATUS instead of crashing
*     - hypervisor-neutral: no VMX/CPUID/MSR/CR games
*/
#pragma once

#include <ntifs.h>

#define ALB_DEVICE_NAME     L"\\Device\\AlbionReader"
#define ALB_SYMLINK_NAME    L"\\DosDevices\\AlbionReader"
#define ALB_POOL_TAG        'RbAl'

/* hard limits */
#define ALB_MAX_READ        0x10000     /* max bytes per READ_MEMORY call   */
#define ALB_MAX_NAME_CHARS  512         /* max module-name characters       */
#define ALB_MAX_REGIONS     32768       /* cap on ENUM_REGIONS entries      */
#define ALB_MAX_USER_ADDR   0x00007FFFFFFEFFFFULL /* top of user VA space   */

#define ALB_REGION_INFO_SIZE 24        /* sizeof(ALB_REGION_INFO), packed  */

/*
*   IOCTL codes. METHOD_BUFFERED only, FILE_ANY_ACCESS: the primitive itself
*   is read-only, the driver never acts on behalf of one privileged process
*   against another.
*/
#define ALB_IOCTL_INDEX     0x9E0

#define IOCTL_ALB_READ_MEMORY   CTL_CODE(FILE_DEVICE_UNKNOWN, ALB_IOCTL_INDEX + 1, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)
#define IOCTL_ALB_GET_MODULE    CTL_CODE(FILE_DEVICE_UNKNOWN, ALB_IOCTL_INDEX + 2, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ALB_ENUM_REGIONS  CTL_CODE(FILE_DEVICE_UNKNOWN, ALB_IOCTL_INDEX + 3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ALB_SCAN_MEMORY   CTL_CODE(FILE_DEVICE_UNKNOWN, ALB_IOCTL_INDEX + 4, METHOD_BUFFERED, FILE_ANY_ACCESS)

/* everything is packed so the python side can use plain struct offsets */
#pragma pack(push, 1)

/* IOCTL_ALB_READ_MEMORY input */
typedef struct _ALB_READ_REQUEST {
    UINT64 Pid;         /* target process id                            */
    UINT64 Address;     /* target user-mode address                     */
    UINT32 Size;        /* bytes to read, 1..ALB_MAX_READ               */
    UINT32 Reserved;
} ALB_READ_REQUEST, *PALB_READ_REQUEST;

/* IOCTL_ALB_GET_MODULE input: header followed by NameChars WCHARs */
typedef struct _ALB_MODULE_REQUEST {
    UINT64 Pid;         /* target process id                            */
    UINT32 NameChars;   /* number of WCHARs in Name (no NUL required)   */
    UINT32 Reserved;
} ALB_MODULE_REQUEST, *PALB_MODULE_REQUEST;

/* IOCTL_ALB_GET_MODULE output */
typedef struct _ALB_MODULE_RESULT {
    UINT64 Base;        /* DllBase (0 when not found)                   */
    UINT32 Size;        /* SizeOfImage                                  */
    UINT32 Reserved;
} ALB_MODULE_RESULT, *PALB_MODULE_RESULT;

/* IOCTL_ALB_ENUM_REGIONS input */
typedef struct _ALB_PID_REQUEST {
    UINT64 Pid;
} ALB_PID_REQUEST, *PALB_PID_REQUEST;

/* IOCTL_ALB_ENUM_REGIONS output entries */
typedef struct _ALB_REGION_INFO {
    UINT64 Base;
    UINT64 Size;
    UINT32 Protect;     /* PAGE_* protection of the region              */
    UINT32 Type;        /* MEM_PRIVATE / MEM_MAPPED / MEM_IMAGE         */
} ALB_REGION_INFO, *PALB_REGION_INFO;

/*
*   IOCTL_ALB_SCAN_MEMORY input: header followed by PatternLen bytes.
*   The driver attaches to the target process, walks the committed
*   readable regions matching Filter and returns every address whose
*   bytes equal Pattern. One call replaces tens of thousands of
*   READ_MEMORY round-trips when scanning the whole address space.
*/
#define ALB_SCAN_MAX_PATTERN    64
#define ALB_SCAN_MAX_RESULTS    65536

#define ALB_SCAN_FILTER_ALL       0  /* every readable region               */
#define ALB_SCAN_FILTER_PRIV_RW   1  /* writable MEM_PRIVATE (heap)         */
#define ALB_SCAN_FILTER_MAPPED_RO 2  /* readable MEM_MAPPED (metadata blob) */

#define ALB_SCAN_FLAG_ALIGN8     0x1  /* only 8-byte aligned matches        */

typedef struct _ALB_SCAN_REQUEST {
    UINT64 Pid;         /* target process id                            */
    UINT32 PatternLen;  /* 1..ALB_SCAN_MAX_PATTERN                      */
    UINT32 Filter;      /* ALB_SCAN_FILTER_*                            */
    UINT32 Flags;       /* ALB_SCAN_FLAG_*                              */
    UINT32 MaxResults;  /* <= ALB_SCAN_MAX_RESULTS                      */
    UINT32 Reserved;
    /* UINT8 Pattern[PatternLen] follows the packed header */
} ALB_SCAN_REQUEST, *PALB_SCAN_REQUEST;

#pragma pack(pop)

/*
*   Exported by ntoskrnl but not declared by the WDK.
*/
#ifdef __cplusplus
extern "C" {
#endif

NTKERNELAPI
NTSTATUS
MmCopyVirtualMemory(
    _In_    PEPROCESS       SourceProcess,
    _In_    const VOID      *SourceAddress,
    _In_    PEPROCESS       TargetProcess,
    _Out_   VOID            *TargetAddress,
    _In_    SIZE_T          BufferSize,
    _In_    KPROCESSOR_MODE PreviousMode,
    _Out_   PSIZE_T         ReturnSize);

NTKERNELAPI
PPEB
PsGetProcessPeb(
    _In_ PEPROCESS Process);

/*
*   ------------------------------------------------------------------
*   Shared-memory transport (manual-map mode, e.g. kdmapper)
*   ------------------------------------------------------------------
*
*   When the driver is manually mapped, DriverEntry gets DriverObject == NULL
*   (or the mapped image base when kdmapper --PassAllocationPtr is used, the
*   first WORD of which is 'MZ'). In that mode no device/IOCTL channel exists,
*   so the driver creates a named section (usermode: Global\AlbionReaderSHM)
*   and a kernel worker thread that polls the request header. The commands
*   mirror the three IOCTLs one-to-one and go through the exact same
*   validation/handler code.
*
*   Layout: [ALB_SHM_HEADER 64B][data area 64KB][region table 768KB]
*
*   Request protocol (x64 TSO: plain stores/loads are ordered):
*     1. usermode fills header + data, then sets ReqSeq = seq (u64, atomic)
*     2. worker notices ReqSeq != last, executes, fills results/status/OutLen
*     3. worker sets ResSeq = seq; usermode spins on ResSeq == seq
*
*   Single slot: only one request may be in flight (the SDK is sequential).
*/

#define ALB_SHM_SECTION_NAME L"\\BaseNamedObjects\\AlbionReaderSHM"
#define ALB_SHM_HEADER_SIZE  64
#define ALB_SHM_DATA_SIZE    ALB_MAX_READ
#define ALB_SHM_REGIONS_SIZE (ALB_MAX_REGIONS * ALB_REGION_INFO_SIZE)
#define ALB_SHM_TOTAL        (ALB_SHM_HEADER_SIZE + ALB_SHM_DATA_SIZE + ALB_SHM_REGIONS_SIZE)

#define ALB_SHM_CMD_READ       1
#define ALB_SHM_CMD_MODULE     2
#define ALB_SHM_CMD_REGIONS    3
#define ALB_SHM_CMD_SHUTDOWN   4

typedef struct _ALB_SHM_HEADER {
    UINT64 ReqSeq;      /* usermode: sequence of the last submitted request     */
    UINT64 ResSeq;      /* driver: sequence of the last completed request       */
    UINT32 Command;     /* ALB_SHM_CMD_*                                        */
    UINT32 Status;      /* NTSTATUS of the executed command                     */
    UINT64 Pid;         /* target process id                                    */
    UINT64 Address;     /* READ: target user-mode address                       */
    UINT32 Size;        /* READ: bytes;  MODULE: name chars;  REGIONS: 0        */
    UINT32 OutLen;      /* driver: bytes written into the data/regions area     */
    UINT64 ModuleBase;  /* MODULE: DllBase                                      */
    UINT32 ModuleSize;  /* MODULE: SizeOfImage                                  */
    UINT32 Reserved;
} ALB_SHM_HEADER, *PALB_SHM_HEADER;

C_ASSERT(sizeof(ALB_SHM_HEADER) == ALB_SHM_HEADER_SIZE);
C_ASSERT(ALB_SHM_HEADER_SIZE + ALB_SHM_DATA_SIZE + ALB_SHM_REGIONS_SIZE == 0xD0040);

/*
*   handlers
*/
NTSTATUS
AlbReadMemory(
    _In_    PALB_READ_REQUEST Request,
    _In_    PMDL              OutputMdl,
    _In_    ULONG             OutLength,
    _Out_   ULONG_PTR         *Info);

NTSTATUS
AlbGetModule(
    _In_    PALB_MODULE_REQUEST Request,
    _In_    ULONG               InputLength,
    _Out_   PVOID               OutBuffer,
    _In_    ULONG               OutLength,
    _Out_   ULONG_PTR           *Info);

NTSTATUS
AlbEnumRegions(
    _In_    PALB_PID_REQUEST Request,
    _Out_   PVOID            OutBuffer,
    _In_    ULONG            OutLength,
    _Out_   ULONG_PTR        *Info);

NTSTATUS
AlbScanMemory(
    _In_    PALB_SCAN_REQUEST Request,
    _In_    ULONG             InputLength,
    _Out_   PVOID             OutBuffer,
    _In_    ULONG             OutLength,
    _Out_   ULONG_PTR         *Info);

/*
*   shm.c - manual-map transport
*/
BOOLEAN
AlbShmStart(
    VOID);

#ifdef __cplusplus
} /* extern "C" */
#endif
