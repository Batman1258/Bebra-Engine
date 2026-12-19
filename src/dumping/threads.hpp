#pragma once

#include <ntifs.h>
#include "dump.hpp"

constexpr ULONG max_snapshot_threads = 2048;

struct ThreadIdentity
{
    HANDLE id;
    KPRIORITY priority;
};

NTSTATUS query_process_threads(DumpContext& capture, ThreadIdentity* threads,
    ULONG capacity, ULONG* count);
