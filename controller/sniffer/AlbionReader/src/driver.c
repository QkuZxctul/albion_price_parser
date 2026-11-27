/*
*   driver.c - entry point and IOCTL dispatch for AlbionReader
*
*   Creates \Device\AlbionReader + \DosDevices\AlbionReader and routes
*   three buffered IOCTLs to the handlers in memory.c / modules.c /
*   regions.c. Everything runs at PASSIVE_LEVEL; any other IRQL is
*   rejected up front.
*
*   The driver is intentionally hypervisor-neutral (no VMX, no privileged
*   CR/MSR access).
*/
#include "reader.h"

static NTSTATUS AlbCreateClose(PDEVICE_OBJECT device_obj, PIRP irp);
static NTSTATUS AlbIoControl(PDEVICE_OBJECT device_obj, PIRP irp);

VOID
AlbUnload(_In_ PDRIVER_OBJECT driver_obj)
{
    UNICODE_STRING symlink;

    DbgPrintEx(0, 0, "[alb] Unloading reader driver...\n");

    RtlInitUnicodeString(&symlink, ALB_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symlink);

    if (driver_obj->DeviceObject)
    {
        IoDeleteDevice(driver_obj->DeviceObject);
    }

    DbgPrintEx(0, 0, "[alb] Reader driver unloaded.\n");
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  driver_obj,
    _In_ PUNICODE_STRING registry_path)
{
    /*
    *   Manual map (kdmapper): DriverObject is NULL, or --PassAllocationPtr
    *   passes the mapped image base as the first argument — the first WORD
    *   of that is our own 'MZ' header, not a DriverObject. In both cases
    *   there is no device/IOCTL channel, so run the shared-memory transport.
    *   DriverEntry must return fast either way.
    */
    if (driver_obj == NULL || *(const UINT16 *)(const VOID *)driver_obj == 0x5A4D)
    {
        DbgPrintEx(0, 0, "[alb] Manual map detected, starting shm transport...\n");
        return AlbShmStart() ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }

    NTSTATUS       status;
    PDEVICE_OBJECT device_obj = NULL;
    UNICODE_STRING device_name;
    UNICODE_STRING symlink;

    UNREFERENCED_PARAMETER(registry_path);

    DbgPrintEx(0, 0, "[alb] AlbionReader initializing (read-only primitive)...\n");

    /* service-loaded mode: classic device + IOCTL */

    RtlInitUnicodeString(&device_name, ALB_DEVICE_NAME);
    status = IoCreateDevice(
        driver_obj,
        0,
        &device_name,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &device_obj);

    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[alb] IoCreateDevice failed: 0x%X\n", status);
        return status;
    }

    RtlInitUnicodeString(&symlink, ALB_SYMLINK_NAME);
    status = IoCreateSymbolicLink(&symlink, &device_name);

    if (!NT_SUCCESS(status))
    {
        DbgPrintEx(0, 0, "[alb] IoCreateSymbolicLink failed: 0x%X\n", status);
        IoDeleteDevice(device_obj);
        return status;
    }

    driver_obj->DriverUnload                         = AlbUnload;
    driver_obj->MajorFunction[IRP_MJ_CREATE]         = AlbCreateClose;
    driver_obj->MajorFunction[IRP_MJ_CLOSE]          = AlbCreateClose;
    driver_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AlbIoControl;

    DbgPrintEx(0, 0, "[alb] AlbionReader loaded.\n");
    return STATUS_SUCCESS;
}

static NTSTATUS
AlbCreateClose(
    _In_ PDEVICE_OBJECT device_obj,
    _In_ PIRP           irp)
{
    UNREFERENCED_PARAMETER(device_obj);

    irp->IoStatus.Status      = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS
AlbIoControl(
    _In_ PDEVICE_OBJECT device_obj,
    _In_ PIRP           irp)
{
    NTSTATUS           status;
    PIO_STACK_LOCATION io_stack;
    ULONG              ioctl_code;
    ULONG              input_len;
    ULONG              output_len;
    ULONG_PTR          info = 0;
    PVOID              system_buffer;

    UNREFERENCED_PARAMETER(device_obj);

    io_stack = IoGetCurrentIrpStackLocation(irp);
    ioctl_code  = io_stack->Parameters.DeviceIoControl.IoControlCode;
    input_len   = io_stack->Parameters.DeviceIoControl.InputBufferLength;
    output_len  = io_stack->Parameters.DeviceIoControl.OutputBufferLength;
    system_buffer = irp->AssociatedIrp.SystemBuffer;

    //
    // the driver is strictly PASSIVE_LEVEL-only: it attaches to foreign
    // address spaces and touches paged structures
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
    {
        status = STATUS_DEVICE_BUSY;
        goto done;
    }

    switch (ioctl_code)
    {
    case IOCTL_ALB_READ_MEMORY:
    {
        if (input_len < sizeof(ALB_READ_REQUEST))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = AlbReadMemory(
            (PALB_READ_REQUEST)system_buffer,
            system_buffer,
            output_len,
            &info);
        break;
    }

    case IOCTL_ALB_GET_MODULE:
    {
        if (input_len < sizeof(ALB_MODULE_REQUEST))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = AlbGetModule(
            (PALB_MODULE_REQUEST)system_buffer,
            input_len,
            system_buffer,
            output_len,
            &info);
        break;
    }

    case IOCTL_ALB_ENUM_REGIONS:
    {
        if (input_len < sizeof(ALB_PID_REQUEST))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = AlbEnumRegions(
            (PALB_PID_REQUEST)system_buffer,
            system_buffer,
            output_len,
            &info);
        break;
    }

    case IOCTL_ALB_SCAN_MEMORY:
    {
        if (input_len < sizeof(ALB_SCAN_REQUEST) || output_len < sizeof(UINT64))
        {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }

        status = AlbScanMemory(
            (PALB_SCAN_REQUEST)system_buffer,
            input_len,
            system_buffer,
            output_len,
            &info);
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

done:
    irp->IoStatus.Status      = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}
