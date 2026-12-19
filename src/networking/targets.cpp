#include "state.hpp"
#include "../logging/logger.hpp"

namespace network
{
void refresh_targets()
{
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, config::registry_kernel_path);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE key = nullptr;
    NTSTATUS status = ZwOpenKey(&key, KEY_QUERY_VALUE, &attributes);
    if (!NT_SUCCESS(status))
    {
        if (status != STATUS_OBJECT_NAME_NOT_FOUND && status != STATUS_OBJECT_PATH_NOT_FOUND)
            mark_error(status);
        return;
    }
    constexpr ULONG buffer_size = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) +
        sizeof(TargetSnapshot);
    auto* buffer = static_cast<KEY_VALUE_PARTIAL_INFORMATION*>(
        ExAllocatePool2(POOL_FLAG_PAGED, buffer_size, pool_tag));
    if (!buffer) { ZwClose(key); mark_error(STATUS_INSUFFICIENT_RESOURCES); return; }
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, config::registry_value);
    ULONG received = 0;
    status = ZwQueryValueKey(key, &name, KeyValuePartialInformation, buffer, buffer_size, &received);
    ZwClose(key);
    if (NT_SUCCESS(status))
    {
        if (received != buffer_size || buffer->Type != REG_BINARY ||
            buffer->DataLength != sizeof(TargetSnapshot)) status = STATUS_DATA_ERROR;
        else
        {
            // xqzme: copy before 64-bit reads, registry data is only 4-byte aligned.
            auto* targets = static_cast<TargetSnapshot*>(
                ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(TargetSnapshot), pool_tag));
            if (!targets) status = STATUS_INSUFFICIENT_RESOURCES;
            else
            {
                RtlCopyMemory(targets, buffer->Data, sizeof(*targets));
                LARGE_INTEGER now{};
                KeQuerySystemTime(&now);
                if (!valid_targets(*targets)) status = STATUS_DATA_ERROR;
                else if (targets_current(*targets, now.QuadPart))
                {
                    KIRQL irql;
                    KeAcquireSpinLock(&state->lock, &irql);
                    const bool changed = RtlCompareMemory(&state->targets, targets,
                        sizeof(*targets)) != sizeof(*targets);
                    if (changed)
                    {
                        state->targets = *targets;
                        state->targets_loaded = true;
                    }
                    KeReleaseSpinLock(&state->lock, irql);
                    if (changed)
                    {
                        Record record{};
                        record.kind = Kind::targets;
                        record.length = sizeof(*targets);
                        queue_record(record, nullptr, targets);
                        DBG("[~] WFP target list: %u addresses for %u hosts\n",
                            targets->count, targets->hosts);
                    }
                }
                ExFreePoolWithTag(targets, pool_tag);
            }
        }
    }
    else if (status == STATUS_OBJECT_NAME_NOT_FOUND) status = STATUS_SUCCESS;
    if (!NT_SUCCESS(status)) mark_error(status);
    ExFreePoolWithTag(buffer, pool_tag);
}
}
