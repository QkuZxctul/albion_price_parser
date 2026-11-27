/*
*   modules.c - IOCTL_ALB_GET_MODULE handler
*
*   Returns DllBase / SizeOfImage of a module loaded in the target
*   process (used to locate GameAssembly.dll). Implemented by attaching
*   to the target address space and walking PEB->Ldr. Strictly read-only;
*   every dereference of user-mode memory is wrapped in try/except.
*/
#include "reader.h"

/*
*   x64 PEB: Ldr pointer at offset 0x18.
*/
typedef struct _ALB_PEB {
    UINT8 Pad[0x18];
    struct _ALB_LDR_DATA *Ldr;
} ALB_PEB, *PALB_PEB;

/*
*   x64 PEB_LDR_DATA: InLoadOrderModuleList at offset 0x10.
*/
typedef struct _ALB_LDR_DATA {
    UINT8      Pad[0x10];
    LIST_ENTRY InLoadOrderModuleList;
} ALB_LDR_DATA, *PALB_LDR_DATA;

/*
*   Minimal x64 LDR_DATA_TABLE_ENTRY for the InLoadOrderLinks list.
*/
typedef struct _ALB_LDR_ENTRY {
    LIST_ENTRY     InLoadOrderLinks;            /* 0x00 */
    LIST_ENTRY     InMemoryOrderLinks;          /* 0x10 */
    LIST_ENTRY     InInitializationOrderLinks;  /* 0x20 */
    PVOID          DllBase;                     /* 0x30 */
    PVOID          EntryPoint;                  /* 0x38 */
    ULONG          SizeOfImage;                 /* 0x40 */
    ULONG          Reserved;                    /* 0x44 */
    UNICODE_STRING FullDllName;                 /* 0x48 */
    UNICODE_STRING BaseDllName;                 /* 0x58 */
} ALB_LDR_ENTRY, *PALB_LDR_ENTRY;

C_ASSERT(sizeof(ALB_LDR_ENTRY) == 0x68);

/*
*   Compare two unicode char buffers case-insensitively. Both buffers may
*   live in the (attached) target address space; a fault on either side
*   just yields "no match".
*/
static BOOLEAN
AlbNameMatches(
    _In_reads_bytes_(TargetChars * sizeof(WCHAR)) const WCHAR *Target,
    _In_ ULONG TargetChars,
    _In_reads_bytes_(NameChars * sizeof(WCHAR)) const WCHAR *Name,
    _In_ ULONG NameChars)
{
    ULONG i;

    if (TargetChars != NameChars)
    {
        return FALSE;
    }

    __try
    {
        for (i = 0; i < NameChars; i++)
        {
            WCHAR a = Target[i];
            WCHAR b = Name[i];

            if (a >= L'A' && a <= L'Z') a += (L'a' - L'A');
            if (b >= L'A' && b <= L'Z') b += (L'a' - L'A');

            if (a != b)
            {
                return FALSE;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return FALSE;
    }

    return TRUE;
}

NTSTATUS
AlbGetModule(
    _In_    PALB_MODULE_REQUEST Request,
    _In_    ULONG               InputLength,
    _Out_   PVOID               OutBuffer,
    _In_    ULONG               OutLength,
    _Out_   ULONG_PTR           *Info)
{
    NTSTATUS             status;
    PEPROCESS            process = NULL;
    KAPC_STATE           apc_state;
    PALB_PEB             peb;
    PALB_LDR_DATA        ldr;
    PLIST_ENTRY          head;
    PLIST_ENTRY          entry;
    PALB_MODULE_RESULT   result;
    const WCHAR         *name;
    ULONG                name_chars;
    BOOLEAN              found       = FALSE;
    BOOLEAN              has_path    = FALSE;
    UINT64               base        = 0;
    ULONG                size        = 0;

    *Info = 0;

    if (OutLength < sizeof(ALB_MODULE_RESULT))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }

    if (InputLength < sizeof(ALB_MODULE_REQUEST))
    {
        return STATUS_INVALID_PARAMETER;
    }

    name_chars = Request->NameChars;
    if (name_chars == 0 || name_chars > ALB_MAX_NAME_CHARS)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (InputLength < sizeof(ALB_MODULE_REQUEST) + (ULONG)name_chars * sizeof(WCHAR))
    {
        return STATUS_INVALID_PARAMETER;
    }

    name = (const WCHAR *)((UINT8 *)Request + sizeof(ALB_MODULE_REQUEST));

    /* request containing '\\' is treated as a full-path match */
    __try
    {
        for (ULONG i = 0; i < name_chars; i++)
        {
            if (name[i] == L'\\')
            {
                has_path = TRUE;
                break;
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return STATUS_ACCESS_VIOLATION;
    }

    status = PsLookupProcessByProcessId((HANDLE)Request->Pid, &process);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    KeStackAttachProcess(process, &apc_state);

    __try
    {
        peb = (PALB_PEB)PsGetProcessPeb(process);
        if (peb == NULL || peb->Ldr == NULL)
        {
            status = STATUS_NOT_FOUND;
            __leave;
        }

        ldr  = peb->Ldr;
        head = &ldr->InLoadOrderModuleList;

        for (entry = head->Flink; entry && entry != head; entry = entry->Flink)
        {
            PALB_LDR_ENTRY ldr_entry = CONTAINING_RECORD(entry, ALB_LDR_ENTRY, InLoadOrderLinks);
            PUNICODE_STRING    ref;

            ref = has_path ? &ldr_entry->FullDllName : &ldr_entry->BaseDllName;

            if (ref->Length == 0 || ref->Length > ALB_MAX_NAME_CHARS * sizeof(WCHAR) || ref->Buffer == NULL)
            {
                continue;
            }

            if (AlbNameMatches(ref->Buffer, ref->Length / sizeof(WCHAR), name, name_chars))
            {
                base  = (UINT64)ldr_entry->DllBase;
                size  = ldr_entry->SizeOfImage;
                found = TRUE;
                break;
            }
        }

        status = found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = STATUS_ACCESS_VIOLATION;
    }

    KeUnstackDetachProcess(&apc_state);
    ObDereferenceObject(process);

    if (NT_SUCCESS(status))
    {
        result          = (PALB_MODULE_RESULT)OutBuffer;
        result->Base     = base;
        result->Size     = size;
        result->Reserved = 0;

        *Info = sizeof(ALB_MODULE_RESULT);
    }

    return status;
}
