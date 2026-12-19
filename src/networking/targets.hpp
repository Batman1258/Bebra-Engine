#pragma once
#include "format.hpp"
#include "config.hpp"

namespace network
{
constexpr u32 max_hosts = 8;
constexpr u32 max_hostname = 128;
constexpr u32 max_addresses = 128;
constexpr u32 host_count = sizeof(config::base_hosts) / sizeof(config::base_hosts[0]);
static_assert(host_count > 0 && host_count <= max_hosts);
static_assert(config::refresh_seconds > 0 && config::refresh_seconds < config::lease_seconds);

struct TargetAddress
{
    u16 family, server;
    u8 bytes[16];
};

struct TargetSnapshot
{
    u32 version, hosts, count, reserved;
    u64 resolved_100ns;
    char names[max_hosts][max_hostname];
    TargetAddress addresses[max_addresses];
    char redirect_host[max_hostname];
    u32 redirect_count, redirect_reserved;
    struct RedirectEndpoint
    {
        u16 family, port;
        u32 process_id;
        u8 bytes[16];
    } redirects[8];
};
using RedirectEndpoint = TargetSnapshot::RedirectEndpoint;
static_assert(sizeof(RedirectEndpoint) == 24);
static_assert(sizeof(TargetAddress) == 20 && sizeof(TargetSnapshot) == 3936);

inline bool valid_targets(const TargetSnapshot& targets)
{
    if (targets.version != 1 || targets.hosts != host_count ||
        !targets.count || targets.count > max_addresses || targets.reserved) return false;
    for (u32 i = 0; i < host_count; ++i)
    {
        u32 j = 0;
        for (; j < max_hostname; ++j)
        {
            if (targets.names[i][j] != config::base_hosts[i][j]) return false;
            if (!config::base_hosts[i][j]) break;
        }
        if (j == max_hostname) return false;
    }
    u32 servers = 0;
    for (u32 i = 0; i < targets.count; ++i)
    {
        const auto& address = targets.addresses[i];
        if ((address.family != 2 && address.family != 23) || address.server >= host_count)
            return false;
        bool nonzero = false;
        for (u32 j = 0; j < 16; ++j)
        {
            if (address.family == 2 && j >= 4 && address.bytes[j]) return false;
            nonzero |= address.bytes[j] != 0;
        }
        if (!nonzero || (address.family == 2 && address.bytes[0] >= 224) ||
            (address.family == 23 && address.bytes[0] == 255)) return false;
        servers |= 1u << address.server;
    }
    if (servers != (1u << host_count) - 1 || targets.redirect_reserved ||
        targets.redirect_count > 8) return false;
    u32 j = 0;
    for (; j < max_hostname; ++j)
    {
        if (targets.redirect_host[j] != config::redirect_host[j]) return false;
        if (!config::redirect_host[j]) break;
    }
    if (j == max_hostname || bool(j) != bool(targets.redirect_count)) return false;
    for (u32 i = 0; i < targets.redirect_count; ++i)
    {
        const auto& address = targets.redirects[i];
        if ((address.family != 2 && address.family != 23) ||
            !address.port || address.port != config::redirect_port) return false;
        bool nonzero = false;
        for (u32 k = 0; k < 16; ++k)
        {
            if (address.family == 2 && k >= 4 && address.bytes[k]) return false;
            nonzero |= address.bytes[k] != 0;
        }
        if (!nonzero || (address.family == 2 && address.bytes[0] >= 224) ||
            (address.family == 23 && address.bytes[0] == 255)) return false;
    }
    return true;
}

inline bool targets_current(const TargetSnapshot& targets, u64 now)
{
    return targets.resolved_100ns && now >= targets.resolved_100ns &&
        now - targets.resolved_100ns < u64(config::lease_seconds) * 10000000;
}

inline bool target_address(const TargetSnapshot& targets, u16 family, const u8* address)
{
    for (u32 i = 0; i < targets.count; ++i)
    {
        const auto& expected = targets.addresses[i];
        if (expected.family != family) continue;
        u32 j = 0;
        for (; j < 16 && expected.bytes[j] == address[j]; ++j) {}
        if (j == 16) return true;
    }
    return false;
}

inline bool redirected_address(const TargetSnapshot& targets, u16 family, const u8* address, u16 port)
{
    for (u32 i = 0; i < targets.redirect_count; ++i)
    {
        const auto& expected = targets.redirects[i];
        if (expected.family != family || expected.port != port) continue;
        u32 j = 0;
        for (; j < 16 && expected.bytes[j] == address[j]; ++j) {}
        if (j == 16) return true;
    }
    return false;
}
}
