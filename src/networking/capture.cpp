#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntstrsafe.h>
#include "state.hpp"
#include "../dumping/dump.hpp"
#include "../logging/logger.hpp"

namespace network
{
State* state = nullptr;

namespace
{
void add_saturated(u64& value, u64 amount)
{
    if (amount > ~u64(0) - value)
    {
        value = ~u64(0);
        mark_error(STATUS_INTEGER_OVERFLOW);
    }
    else value += amount;
}

NTSTATUS write_bytes(const void* data, ULONG size, bool header = false)
{
    if (!header && (size > state->disk_budget ||
            state->written > max_file_bytes - size))
        return STATUS_DISK_FULL;
    LARGE_INTEGER offset{};
    offset.QuadPart = header ? 0 : static_cast<LONGLONG>(state->written);
    IO_STATUS_BLOCK iosb{};
    NTSTATUS status = ZwWriteFile(state->file, nullptr, nullptr, nullptr, &iosb,
        const_cast<void*>(data), size, &offset, nullptr);
    if (!header)
    {
        const u64 written = min(iosb.Information, size);
        state->written += written;
        state->disk_budget -= written;
    }
    if (NT_SUCCESS(status) && iosb.Information != size) status = STATUS_UNSUCCESSFUL;
    return status;
}

void finish_file()
{
    IO_STATUS_BLOCK iosb{};
    NTSTATUS status = STATUS_SUCCESS;
    if (state->written != state->complete_bytes)
    {
        FILE_END_OF_FILE_INFORMATION end{};
        end.EndOfFile.QuadPart = static_cast<LONGLONG>(state->complete_bytes);
        status = ZwSetInformationFile(state->file, &iosb, &end, sizeof(end),
            FileEndOfFileInformation);
        if (!NT_SUCCESS(status)) { mark_error(status); return; }
        state->written = state->complete_bytes;
    }
    status = ZwFlushBuffersFile(state->file, &iosb);
    if (!NT_SUCCESS(status)) mark_error(status);
    if (!NT_SUCCESS(status)) return;

    state->header.status = InterlockedCompareExchange(&state->status, 0, 0);
    state->header.dropped_records = state->dropped_records;
    state->header.missing_bytes = state->missing_bytes;
    state->header.missed_flows = state->missed_flows;
    state->header.file_size = state->written;
    LARGE_INTEGER now{};
    KeQuerySystemTime(&now);
    state->header.stopped = now.QuadPart;
    state->header.flags = finalized;
    status = write_bytes(&state->header, sizeof(state->header), true);
    if (NT_SUCCESS(status)) status = ZwFlushBuffersFile(state->file, &iosb);
    if (!NT_SUCCESS(status)) mark_error(status);
}

void writer_thread(void*)
{
    u64 next_refresh = KeQueryInterruptTime() + 20000000;
    for (;;)
    {
        LARGE_INTEGER interval{};
        interval.QuadPart = -20000000;
        KeWaitForSingleObject(&state->queue_event, Executive, KernelMode, FALSE, &interval);
        const u64 now = KeQueryInterruptTime();
        if (!state->writer_stopping && now >= next_refresh)
        {
            refresh_targets();
            next_refresh = now + 20000000;
        }
        for (;;)
        {
            KIRQL irql;
            KeAcquireSpinLock(&state->lock, &irql);
            auto* entry = IsListEmpty(&state->queue) ? nullptr :
                CONTAINING_RECORD(RemoveHeadList(&state->queue), Event, link);
            KeReleaseSpinLock(&state->lock, irql);
            if (!entry) break;

            NTSTATUS status = STATUS_SUCCESS;
            if (!InterlockedCompareExchange(&state->recording_failed, 0, 0))
            {
                const u64 size = sizeof(Record) + entry->record.stored;
                if (size > state->disk_budget || state->written > max_file_bytes - size)
                    status = STATUS_DISK_FULL;
                else
                {
                    status = write_bytes(&entry->record, sizeof(entry->record));
                    if (NT_SUCCESS(status) && entry->record.stored)
                        status = write_bytes(entry + 1, entry->record.stored);
                }
                if (NT_SUCCESS(status))
                {
                    ++state->header.records;
                    state->complete_bytes = state->written;
                }
                else
                {
                    mark_error(status);
                    InterlockedExchange(&state->recording_failed, 1);
                    DBG("[-] WFP output stopped: 0x%08X\n", status);
                }
            }
            else status = STATUS_UNSUCCESSFUL;
            if (!NT_SUCCESS(status))
                account_loss(entry->record.kind == Kind::stream ? entry->record.stored : 0, true);
            KeAcquireSpinLock(&state->lock, &irql);
            state->budget.release(entry->allocation);
            KeReleaseSpinLock(&state->lock, irql);
            ExFreePoolWithTag(entry, pool_tag);
        }
        if (InterlockedCompareExchange(&state->writer_stopping, 0, 0)) break;
    }
    if (!state->targets_loaded) mark_error(STATUS_DEVICE_NOT_READY);
    finish_file();
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS open_capture()
{
    UNICODE_STRING directory = RTL_CONSTANT_STRING(L"\\??\\C:\\dumps");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &directory,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE handle = nullptr;
    NTSTATUS status = ZwCreateFile(&handle, FILE_LIST_DIRECTORY | SYNCHRONIZE,
        &attributes, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN_IF,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    if (!NT_SUCCESS(status)) return status;
    ZwClose(handle);

    SIZE_T budget = 0;
    status = Dumper::get_data_budget(&budget);
    if (!NT_SUCCESS(status)) return status;
    state->disk_budget = min(budget, max_file_bytes);
    if (state->disk_budget < sizeof(Header)) return STATUS_DISK_FULL;

    LARGE_INTEGER now{};
    KeQuerySystemTime(&now);
    wchar_t name[180]{};
    for (ULONG attempt = 0; attempt < 16; ++attempt)
    {
        status = RtlStringCchPrintfW(name, RTL_NUMBER_OF(name),
            L"\\??\\C:\\dumps\\network_%I64X_%lu.wfp", now.QuadPart, attempt);
        if (!NT_SUCCESS(status)) return status;
        UNICODE_STRING path;
        RtlInitUnicodeString(&path, name);
        InitializeObjectAttributes(&attributes, &path,
            OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        status = ZwCreateFile(&state->file, FILE_GENERIC_WRITE | SYNCHRONIZE,
            &attributes, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
            FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            nullptr, 0);
        if (status != STATUS_OBJECT_NAME_COLLISION) break;
    }
    if (!NT_SUCCESS(status)) return status;
    RtlCopyMemory(state->header.magic, "NLWFP001", 8);
    state->header.version = 1;
    state->header.header_size = sizeof(Header);
    state->header.record_size = sizeof(Record);
    state->header.started = now.QuadPart;
    state->header.status = STATUS_PENDING;
    status = write_bytes(&state->header, sizeof(Header));
    if (NT_SUCCESS(status)) state->complete_bytes = state->written;
    if (NT_SUCCESS(status)) DBG("[~] WFP capture: %ws\n", name);
    return status;
}
}

void mark_error(NTSTATUS status)
{
    if (!NT_SUCCESS(status))
        InterlockedCompareExchange(&state->status, status, STATUS_SUCCESS);
}

void account_loss(u64 bytes, bool event, bool flow)
{
    KIRQL irql;
    KeAcquireSpinLock(&state->lock, &irql);
    add_saturated(state->missing_bytes, bytes);
    if (event) add_saturated(state->dropped_records, 1);
    if (flow) add_saturated(state->missed_flows, 1);
    KeReleaseSpinLock(&state->lock, irql);
    if (bytes || event || flow) mark_error(STATUS_PARTIAL_COPY);
}

void queue_record(Record record, const FWPS_STREAM_DATA0* stream, const void* bytes)
{
    mark_error(record.status);
    record.stored = 0;
    const ULONG payload = stream || bytes ?
        static_cast<ULONG>(min(record.length, u64(max_payload))) : 0;
    LARGE_INTEGER now{};
    KeQuerySystemTime(&now);
    record.utc_100ns = now.QuadPart;
    KIRQL irql;
    KeAcquireSpinLock(&state->lock, &irql);
    const bool admitted = !state->recording_failed && !state->writer_stopping &&
        state->budget.reserve(payload);
    KeReleaseSpinLock(&state->lock, irql);
    if (!admitted)
    {
        account_loss(record.kind == Kind::stream ? record.length : 0, true);
        account_loss(record.missed, false);
        return;
    }

    auto* entry = static_cast<Event*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        sizeof(Event) + payload, pool_tag));
    if (!entry)
    {
        KeAcquireSpinLock(&state->lock, &irql);
        state->budget.release(payload);
        KeReleaseSpinLock(&state->lock, irql);
        account_loss(record.kind == Kind::stream ? record.length : 0, true);
        account_loss(record.missed, false);
        return;
    }
    entry->allocation = payload;
    if (payload)
    {
        SIZE_T copied = 0;
        if (stream) FwpsCopyStreamDataToBuffer0(stream, entry + 1, payload, &copied);
        else
        {
            RtlCopyMemory(entry + 1, bytes, payload);
            copied = payload;
        }
        if (copied > payload)
        {
            record.status = STATUS_DATA_ERROR;
            copied = 0;
        }
        record.stored = static_cast<ULONG>(copied);
    }
    if (stream && (record.stored < record.length || record.missed))
    {
        if (NT_SUCCESS(record.status))
            record.status = record.length > max_payload ?
                STATUS_BUFFER_OVERFLOW : STATUS_PARTIAL_COPY;
        if (record.stored < record.length) record.flags |= payload_truncated;
        account_loss(record.length - record.stored, false);
        account_loss(record.missed, false);
    }
    mark_error(record.status);
    entry->record = record;
    KeAcquireSpinLock(&state->lock, &irql);
    entry->record.sequence = ++state->next_sequence;
    InsertTailList(&state->queue, &entry->link);
    KeReleaseSpinLock(&state->lock, irql);
    KeSetEvent(&state->queue_event, IO_NO_INCREMENT, FALSE);
}

NTSTATUS start_writer()
{
    NTSTATUS status = open_capture();
    if (!NT_SUCCESS(status)) return status;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, nullptr, OBJ_KERNEL_HANDLE, nullptr, nullptr);
    status = PsCreateSystemThread(&state->writer, THREAD_ALL_ACCESS, &attributes,
        nullptr, nullptr, writer_thread, nullptr);
    if (NT_SUCCESS(status)) refresh_targets();
    return status;
}

void stop_writer()
{
    if (state->writer)
    {
        InterlockedExchange(&state->writer_stopping, 1);
        KeSetEvent(&state->queue_event, IO_NO_INCREMENT, FALSE);
        ZwWaitForSingleObject(state->writer, FALSE, nullptr);
        ZwClose(state->writer);
        state->writer = nullptr;
    }
    if (state->file)
    {
        ZwClose(state->file);
        state->file = nullptr;
    }
}

NTSTATUS initialize(PDRIVER_OBJECT driver)
{
    if (state) return STATUS_INVALID_DEVICE_STATE;
    state = static_cast<State*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(State), pool_tag));
    if (!state) return STATUS_INSUFFICIENT_RESOURCES;
    KeInitializeSpinLock(&state->lock);
    InitializeListHead(&state->queue);
    KeInitializeEvent(&state->queue_event, SynchronizationEvent, FALSE);
    ExInitializeRundownProtection(&state->classify_rundown);
    NTSTATUS status = IoCreateDevice(driver, 0, nullptr, FILE_DEVICE_NETWORK,
        FILE_DEVICE_SECURE_OPEN, FALSE, &state->device);
    if (NT_SUCCESS(status)) status = start_writer();
    if (NT_SUCCESS(status)) status = register_filters();
    if (!NT_SUCCESS(status))
    {
        mark_error(status);
        shutdown();
    }
    return status;
}

void shutdown()
{
    if (!state) return;
    InterlockedExchange(&state->stopping, 1);
    unregister_filters();
    stop_writer();
    DBG("[~] WFP finished: %I64u records, %I64u dropped, %I64u missing bytes, "
        "%I64u missed flows, status 0x%08X\n", state->header.records,
        state->dropped_records, state->missing_bytes, state->missed_flows, state->status);
    if (state->device) IoDeleteDevice(state->device);
    ExFreePoolWithTag(state, pool_tag);
    state = nullptr;
}
}
