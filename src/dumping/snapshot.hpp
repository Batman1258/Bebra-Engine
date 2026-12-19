#pragma once

#include <ntifs.h>
#include "dump.hpp"
#include "snapshot_format.hpp"

class SnapshotFile
{
public:
    explicit SnapshotFile(DumpContext& capture) : capture_(capture) {}
    ~SnapshotFile();
    SnapshotFile(const SnapshotFile&) = delete;
    SnapshotFile& operator=(const SnapshotFile&) = delete;

    NTSTATUS open(const wchar_t* root, const wchar_t* name, const char (&magic)[9],
        ULONG flags = 0);
    NTSTATUS record(snapshot::Kind kind, ULONG owner, ULONGLONG address,
        ULONG requested, const void* data, ULONG stored, NTSTATUS status,
        ULONG flags = 0);
    NTSTATUS memory(snapshot::Kind kind, ULONG owner, ULONGLONG address, SIZE_T size);
    NTSTATUS note(NTSTATUS status, snapshot::Kind kind = snapshot::Kind::diagnostic,
        ULONG owner = 0, ULONGLONG address = 0);
    NTSTATUS finish(NTSTATUS status = STATUS_SUCCESS);
    bool stopped() const;
    NTSTATUS io_status() const { return io_status_; }

private:
    NTSTATUS write(const void* data, ULONG size, bool header = false);
    DumpContext& capture_;
    HANDLE file_ = nullptr;
    UCHAR* buffer_ = nullptr;
    snapshot::Header header_{};
    ULONGLONG position_ = 0;
    NTSTATUS io_status_ = STATUS_SUCCESS;
    NTSTATUS capture_status_ = STATUS_SUCCESS;
};

NTSTATUS dump_environment(DumpContext& capture, const wchar_t* root);
NTSTATUS dump_cpuid(DumpContext& capture, const wchar_t* root);
