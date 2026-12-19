#include "cpuid_walk.hpp"

namespace
{
constexpr snapshot::u32 max_leaves = 256;
constexpr snapshot::u32 max_subleaves = 256;

struct Walker
{
    void* context;
    CpuQuery query;
    CpuSink sink;
    CpuWalkResult& result;

    bool sample(snapshot::u32 leaf, snapshot::u32 subleaf, snapshot::CpuId& value,
        snapshot::u32 flags = 0, snapshot::u32 iteration = 0)
    {
        value = {};
        if (!query(context, leaf, subleaf, value)) return false;
        value.leaf = leaf;
        value.subleaf = subleaf;
        value.iteration = iteration;
        result.flags |= flags;
        return sink(context, value, flags);
    }

    bool leaf(snapshot::u32 number, const snapshot::CpuId& first)
    {
        snapshot::CpuId value{};
        snapshot::u32 last = 0;
        snapshot::u32 flags = 0;
        switch (number)
        {
        case 1:
            result.leaf1_ecx = first.ecx;
            return true;
        case 2:
            for (snapshot::u32 i = 1; i < (first.eax & 0xFF); ++i)
                if (!sample(number, 0, value, 0, i)) return false;
            return true;
        case 4: case 0x8000001D:
        case 0xB: case 0x1F: case 0x80000026:
        case 0x1B:
            value = first;
            for (snapshot::u32 i = 0; i < max_subleaves; ++i)
            {
                const bool end = number == 4 || number == 0x8000001D ?
                    !(value.eax & 31) : number == 0x1B ?
                    !(value.eax & 0xFFF) : !(value.ecx & 0xFF00);
                if (end) return true;
                if (i + 1 == max_subleaves) break;
                if (!sample(number, i + 1, value)) return false;
            }
            result.flags |= snapshot::limit_reached;
            return true;
        case 7: case 0x14: case 0x17: case 0x18:
        case 0x1D: case 0x1E: case 0x20: case 0x24:
            last = first.eax;
            break;
        case 0xD:
        {
            if (!sample(number, 1, value)) return false;
            result.xsave1_eax = value.eax;
            const snapshot::u64 mask = (snapshot::u64(first.edx | value.edx) << 32) |
                first.eax | value.ecx;
            for (snapshot::u32 i = 2; i < 64; ++i)
                if ((mask & (snapshot::u64(1) << i)) &&
                    !sample(number, i, value)) return false;
            return true;
        }
        case 0xF: case 0x10: case 0x23:
        {
            const snapshot::u32 mask = number == 0xF ? first.edx :
                number == 0x10 ? first.ebx : first.eax;
            for (snapshot::u32 i = 1; i < 32; ++i)
                if ((mask & (snapshot::u32(1) << i)) &&
                    !sample(number, i, value)) return false;
            return true;
        }
        case 0x12:
            if (!sample(number, 1, value)) return false;
            if (!(first.eax & 3)) return true;
            for (snapshot::u32 i = 2; i < max_subleaves; ++i)
            {
                if (!sample(number, i, value)) return false;
                if (!(value.eax & 15)) return true;
            }
            result.flags |= snapshot::limit_reached;
            return true;
        default:
            // xqzme: known scalar/reserved leaves are done, cap the other probes.
            if (number <= 0x24 || (number >= 0x80000000 && number <= 0x80000026 &&
                    number != 0x80000020)) return true;
            last = max_subleaves - 1;
            flags = snapshot::bounded_probe;
            break;
        }
        if (last >= max_subleaves)
        {
            result.flags |= snapshot::limit_reached;
            last = max_subleaves - 1;
        }
        for (snapshot::u32 i = 1; i <= last; ++i)
            if (!sample(number, i, value, flags)) return false;
        return true;
    }

    bool range(snapshot::u32 base, snapshot::CpuId& root)
    {
        if (!sample(base, 0, root)) return false;
        if (root.eax < base) return true;
        snapshot::u32 last = root.eax - base;
        if (last >= max_leaves)
        {
            result.flags |= snapshot::limit_reached;
            last = max_leaves - 1;
        }
        for (snapshot::u32 i = 1; i <= last; ++i)
        {
            snapshot::CpuId first{};
            if (!sample(base + i, 0, first) || !leaf(base + i, first))
                return false;
        }
        return true;
    }
};
}

bool walk_cpuid(void* context, CpuQuery query, CpuSink sink, CpuWalkResult& result)
{
    result = {};
    if (!query || !sink) return false;
    Walker walker{context, query, sink, result};
    snapshot::CpuId root{};
    if (!walker.range(0, root) || !walker.range(0x80000000, root)) return false;
    if ((result.leaf1_ecx & (1u << 31)) && !walker.range(0x40000000, root))
        return false;
    return true;
}
