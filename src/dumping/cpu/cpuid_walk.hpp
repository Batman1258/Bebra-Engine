#pragma once

#include "../snapshot_format.hpp"

using CpuQuery = bool (*)(void*, snapshot::u32, snapshot::u32, snapshot::CpuId&);
using CpuSink = bool (*)(void*, const snapshot::CpuId&, snapshot::u32);

struct CpuWalkResult
{
    snapshot::u32 flags = 0;
    snapshot::u32 leaf1_ecx = 0;
    snapshot::u32 xsave1_eax = 0;
};

// xqzme: query/sink errors stop the walk, coverage limits go in result.
bool walk_cpuid(void* context, CpuQuery query, CpuSink sink, CpuWalkResult& result);
