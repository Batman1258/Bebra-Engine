#include "threads.hpp"

namespace
{
constexpr ULONG pool_tag = 'tSnN';
struct system_process_entry
{
    ULONG next, threads;
    UCHAR reserved1[48];
    UNICODE_STRING image_name;
    KPRIORITY base_priority;
    HANDLE process_id, parent_id;
    ULONG handle_count, session_id;
    void* reserved3;
    SIZE_T peak_virtual_size, virtual_size;
    ULONG reserved4;
    SIZE_T peak_working_set, working_set;
    void* reserved5;
    SIZE_T quota_paged_pool;
    void* reserved6;
    SIZE_T quota_nonpaged_pool, pagefile, peak_pagefile, private_pages;
    LARGE_INTEGER reserved7[6];
};
struct system_thread_entry
{
    LARGE_INTEGER reserved1[3];
    ULONG reserved2;
    void* start_address;
    CLIENT_ID client_id;
    KPRIORITY priority;
    LONG base_priority;
    ULONG reserved3, state, wait_reason;
};
static_assert(FIELD_OFFSET(system_process_entry, process_id) == 0x50);
static_assert(sizeof(system_process_entry) == 0x100);
static_assert(sizeof(system_thread_entry) == 0x50);

}

NTSTATUS query_process_threads(DumpContext& capture, ThreadIdentity* threads,
    ULONG thread_capacity, ULONG* count)
{
    if (!threads || !count || !thread_capacity) return STATUS_INVALID_PARAMETER;
    *count = 0;
    using query_system = NTSTATUS(NTAPI*)(ULONG, void*, ULONG, ULONG*);
    UNICODE_STRING name{};
    RtlInitUnicodeString(&name, L"ZwQuerySystemInformation");
    const auto query = reinterpret_cast<query_system>(MmGetSystemRoutineAddress(&name));
    if (!query) return STATUS_PROCEDURE_NOT_FOUND;

    ULONG capacity = 1 << 20;
    UCHAR* buffer = nullptr;
    ULONG used = 0;
    NTSTATUS status = STATUS_INFO_LENGTH_MISMATCH;
    while (capacity <= 32u * 1024 * 1024)
    {
        if (InterlockedCompareExchange(capture.unloading, 0, 0)) return STATUS_CANCELLED;
        buffer = static_cast<UCHAR*>(ExAllocatePool2(POOL_FLAG_PAGED,
            capacity, pool_tag));
        if (!buffer) return STATUS_INSUFFICIENT_RESOURCES;
        used = 0;
        status = query(5, buffer, capacity, &used); // SystemProcessInformation
        if (status != STATUS_INFO_LENGTH_MISMATCH) break;
        ExFreePoolWithTag(buffer, pool_tag);
        buffer = nullptr;
        if (capacity > 16u * 1024 * 1024) break;
        capacity = max(capacity * 2, used);
    }
    if (!buffer) return STATUS_BUFFER_OVERFLOW;
    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(buffer, pool_tag);
        return status;
    }
    if (!used || used > capacity)
    {
        ExFreePoolWithTag(buffer, pool_tag);
        return STATUS_DATA_ERROR;
    }

    ULONG offset = 0;
    status = STATUS_NOT_FOUND;
    while (offset < used)
    {
        if (used - offset < sizeof(system_process_entry))
        {
            status = STATUS_DATA_ERROR;
            break;
        }
        const auto* process = reinterpret_cast<const system_process_entry*>(
            buffer + offset);
        const ULONG size = process->next ? process->next : used - offset;
        if (size < sizeof(*process) || size > used - offset ||
            (process->next && process->next % alignof(system_process_entry)))
        {
            status = STATUS_DATA_ERROR;
            break;
        }
        if (process->process_id == PsGetProcessId(capture.process))
        {
            if (process->threads > thread_capacity ||
                process->threads > (size - sizeof(*process)) /
                    sizeof(system_thread_entry))
                status = STATUS_BUFFER_OVERFLOW;
            else
            {
                const auto* entries = reinterpret_cast<const system_thread_entry*>(
                    process + 1);
                for (ULONG i = 0; i < process->threads; ++i)
                {
                    threads[i].id = entries[i].client_id.UniqueThread;
                    threads[i].priority = entries[i].priority;
                }
                *count = process->threads;
                status = process->threads ? STATUS_SUCCESS : STATUS_NOT_FOUND;
            }
            break;
        }
        if (!process->next) break;
        offset += process->next;
    }
    ExFreePoolWithTag(buffer, pool_tag);
    return status;
}
