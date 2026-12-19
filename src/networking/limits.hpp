#pragma once
#include "format.hpp"

namespace network
{
constexpr u32 queue_overhead = sizeof(Record) + 24;
// xqzme: keep the queue lock held for reserve/release.
struct QueueBudget
{
    u64 bytes;
    u32 entries;

    bool reserve(u32 payload)
    {
        const u64 size = queue_overhead + u64(payload);
        if (payload > max_payload || entries >= max_queue_entries ||
            bytes > max_queue_bytes || size > max_queue_bytes - bytes)
            return false;
        bytes += size;
        ++entries;
        return true;
    }

    void release(u32 payload)
    {
        bytes -= queue_overhead + u64(payload);
        --entries;
    }
};

inline bool advance_stream(u64& position, u64 missed, u64 length, u64& offset)
{
    if (missed > ~u64(0) - position || length > ~u64(0) - position - missed)
        return false;
    offset = position + missed;
    position = offset + length;
    return true;
}

inline bool target_path(const u8* bytes, u32 size, const char* target)
{
    if (!bytes || !target || !size || (size & 1) || size > 65534) return false;
    u32 chars = size / 2;
    if (!bytes[(chars - 1) * 2] && !bytes[(chars - 1) * 2 + 1]) --chars;
    for (u32 i = 0; i < chars; ++i)
        if (!bytes[i * 2] && !bytes[i * 2 + 1]) return false;
    u32 start = chars;
    while (start && (bytes[(start - 1) * 2 + 1] ||
            (bytes[(start - 1) * 2] != '\\' && bytes[(start - 1) * 2] != '/')))
        --start;
    u32 i = 0;
    for (; start + i < chars && target[i]; ++i)
    {
        if (bytes[(start + i) * 2 + 1]) return false;
        u8 actual = bytes[(start + i) * 2];
        u8 expected = static_cast<u8>(target[i]);
        if (actual >= 'A' && actual <= 'Z') actual += 'a' - 'A';
        if (expected >= 'A' && expected <= 'Z') expected += 'a' - 'A';
        if (actual != expected) return false;
    }
    return start + i == chars && target[i] == 0;
}
}
