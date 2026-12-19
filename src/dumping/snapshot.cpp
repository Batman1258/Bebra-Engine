#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntstrsafe.h>
#include "snapshot.hpp"

namespace
{
constexpr ULONG pool_tag = 'pSnN';
constexpr ULONGLONG max_file_size = 256ull * 1024 * 1024;
constexpr SIZE_T max_range_size = 16 * 1024 * 1024;
}

SnapshotFile::~SnapshotFile()
{
    if (file_) ZwClose(file_);
    if (buffer_) ExFreePoolWithTag(buffer_, pool_tag);
}

bool SnapshotFile::stopped() const
{
    return !NT_SUCCESS(io_status_) ||
        InterlockedCompareExchange(capture_.unloading, 0, 0) != 0;
}

NTSTATUS SnapshotFile::write(const void* data, ULONG size, bool header)
{
    if (!NT_SUCCESS(io_status_)) return io_status_;
    if (!file_) return io_status_ = STATUS_INVALID_HANDLE;
    if (!header && (size > max_file_size || size > capture_.data_budget ||
            position_ > max_file_size - size))
        return io_status_ = STATUS_DISK_FULL;

    LARGE_INTEGER offset{};
    offset.QuadPart = header ? 0 : static_cast<LONGLONG>(position_);
    IO_STATUS_BLOCK iosb{};
    NTSTATUS status = ZwWriteFile(file_, nullptr, nullptr, nullptr, &iosb,
        const_cast<void*>(data), size, &offset, nullptr);
    if (!header)
    {
        const SIZE_T written = min(static_cast<SIZE_T>(iosb.Information), size);
        capture_.data_budget -= written;
        position_ += written;
    }
    if (NT_SUCCESS(status) && iosb.Information != size)
        status = STATUS_UNSUCCESSFUL;
    if (!NT_SUCCESS(status)) io_status_ = status;
    return status;
}

NTSTATUS SnapshotFile::open(const wchar_t* root, const wchar_t* name,
    const char (&magic)[9], ULONG flags)
{
    if (file_ || buffer_) return STATUS_INVALID_DEVICE_STATE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    wchar_t path[260]{};
    NTSTATUS status = RtlStringCchPrintfW(path, RTL_NUMBER_OF(path),
        L"%ws\\misc\\%ws", root, name);
    if (!NT_SUCCESS(status)) return status;
    buffer_ = static_cast<UCHAR*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        PAGE_SIZE, pool_tag));
    if (!buffer_) return STATUS_INSUFFICIENT_RESOURCES;
    status = Dumper::open_output_file(path, &file_);
    if (!NT_SUCCESS(status)) return status;

    RtlCopyMemory(header_.magic, magic, sizeof(header_.magic));
    header_.version = snapshot::version;
    header_.header_size = sizeof(header_);
#if defined(_M_AMD64)
    header_.machine = 0x8664;
#else
    header_.machine = 0xAA64;
#endif
    header_.flags = flags;
    LARGE_INTEGER time{};
    KeQuerySystemTime(&time);
    header_.utc_100ns = time.QuadPart;
    header_.process_id = reinterpret_cast<ULONG_PTR>(PsGetProcessId(capture_.process));
    header_.status = STATUS_PENDING;
    return write(&header_, sizeof(header_));
}

NTSTATUS SnapshotFile::record(snapshot::Kind kind, ULONG owner,
    ULONGLONG address, ULONG requested, const void* data, ULONG stored,
    NTSTATUS status, ULONG flags)
{
    if (stored > requested || (stored && !data))
        return io_status_ = STATUS_INVALID_PARAMETER;
    if (header_.flags & snapshot::finalized)
        return io_status_ = STATUS_INVALID_DEVICE_STATE;
    if (NT_SUCCESS(status) && stored != requested) status = STATUS_PARTIAL_COPY;
    if (!NT_SUCCESS(status) && NT_SUCCESS(capture_status_))
        capture_status_ = status;
    const snapshot::Record entry{kind, owner, address, requested, stored, status, flags};
    NTSTATUS result = write(&entry, sizeof(entry));
    if (NT_SUCCESS(result) && stored) result = write(data, stored);
    if (NT_SUCCESS(result)) ++header_.records;
    return result;
}

NTSTATUS SnapshotFile::note(NTSTATUS status, snapshot::Kind kind,
    ULONG owner, ULONGLONG address)
{
    return record(kind, owner, address, 0, nullptr, 0, status);
}

NTSTATUS SnapshotFile::memory(snapshot::Kind kind, ULONG owner,
    ULONGLONG address, SIZE_T size)
{
    const auto highest = reinterpret_cast<ULONG_PTR>(MmHighestUserAddress);
    if (!address || !size || size > max_range_size ||
        address > highest || size - 1 > highest - address)
    {
        note(STATUS_INVALID_PARAMETER, kind, owner, address);
        return STATUS_INVALID_PARAMETER;
    }
    NTSTATUS result = STATUS_SUCCESS;
    for (SIZE_T offset = 0; offset < size;)
    {
        if (stopped())
            return NT_SUCCESS(io_status_) ? STATUS_CANCELLED : io_status_;
        const ULONG length = static_cast<ULONG>(min(size - offset,
            PAGE_SIZE - ((address + offset) & (PAGE_SIZE - 1))));
        SIZE_T copied = 0;
        NTSTATUS status = Dumper::copy_target(capture_.process, buffer_,
            reinterpret_cast<const void*>(address + offset), length, &copied);
        if (copied > length) return io_status_ = STATUS_DATA_ERROR;
        if (NT_SUCCESS(status) && copied != length) status = STATUS_PARTIAL_COPY;
        if (!NT_SUCCESS(status) && NT_SUCCESS(result)) result = status;
        const NTSTATUS saved = record(kind, owner, address + offset, length,
            buffer_, static_cast<ULONG>(copied), status);
        if (!NT_SUCCESS(saved)) return saved;
        offset += length;
    }
    return result;
}

NTSTATUS SnapshotFile::finish(NTSTATUS status)
{
    if (!NT_SUCCESS(io_status_)) return io_status_;
    if (!file_) return STATUS_INVALID_HANDLE;
    if (InterlockedCompareExchange(capture_.unloading, 0, 0))
        status = STATUS_CANCELLED;
    if (NT_SUCCESS(status)) status = capture_status_;
    IO_STATUS_BLOCK iosb{};
    io_status_ = ZwFlushBuffersFile(file_, &iosb);
    if (!NT_SUCCESS(io_status_)) return io_status_;
    header_.status = status;
    header_.file_size = position_;
    header_.flags |= snapshot::finalized;
    io_status_ = write(&header_, sizeof(header_), true);
    if (NT_SUCCESS(io_status_)) io_status_ = ZwFlushBuffersFile(file_, &iosb);
    return NT_SUCCESS(io_status_) ? status : io_status_;
}
