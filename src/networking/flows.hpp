#pragma once
#include "format.hpp"

namespace network
{
struct Flow
{
    Record info;
    u64 sent, received;
    u16 layer;
    u32 callout;
    bool used;
};

// xqzme: hold State::lock here, reused slots need fresh tokens.
struct FlowTable
{
    static constexpr u32 slot_bits = 10;
    static_assert(max_flows == (1u << slot_bits));
    Flow items[max_flows];
    u64 next_id;

    bool contains(u64 handle) const
    {
        for (const auto& flow : items)
            if (flow.used && flow.info.flow_handle == handle) return true;
        return false;
    }

    u64 insert(Record& info, u16 layer, u32 callout)
    {
        if (next_id == (~u64(0) >> slot_bits)) return 0;
        for (u32 i = 0; i < max_flows; ++i)
        {
            if (items[i].used) continue;
            info.capture_id = ++next_id;
            items[i] = {info, 0, 0, layer, callout, true};
            return (info.capture_id << slot_bits) | i;
        }
        return 0;
    }

    Flow* get(u64 token)
    {
        auto& flow = items[token & (max_flows - 1)];
        return token && flow.used && flow.info.capture_id == (token >> slot_bits) ?
            &flow : nullptr;
    }
};
}
