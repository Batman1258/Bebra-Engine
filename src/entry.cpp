#include <ntifs.h>

#include "includes.hpp"
#include "networking/capture.hpp"

void DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    tracker.cleanup();
    //network::shutdown();

    DBG("[-] driver unloaded\n");

    log_manager::shutdown();
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    g_ctx.g_DriverObject = DriverObject;

    NTSTATUS status = log_manager::init();
    if (!NT_SUCCESS(status))
        return status;

    DBG("[~] loading driver...\n");

    DriverObject->DriverUnload = DriverUnload;

    status = tracker.init();
    if (!NT_SUCCESS(status))
    {
        DBG("[-] failed to initialize tracker: 0x%08X\n", status);
        //network::shutdown();
        log_manager::shutdown();
        return status;
    }

    DBG("[+] driver loaded successfully\n");
    return STATUS_SUCCESS;
}