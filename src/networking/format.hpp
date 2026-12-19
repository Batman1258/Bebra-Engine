#pragma once

namespace network
{
using u8 = unsigned char;
using u16 = unsigned short;
using u32 = unsigned int;
using u64 = unsigned long long;
using i32 = int;
static_assert(sizeof(u8) == 1 && sizeof(u16) == 2 && sizeof(u32) == 4 &&
    sizeof(u64) == 8 && sizeof(i32) == 4);

constexpr u32 max_payload = 1024 * 1024;
constexpr u32 max_queue_entries = 256;
constexpr u64 max_queue_bytes = 8ull * 1024 * 1024;
constexpr u32 max_flows = 1024;
constexpr u64 max_file_bytes = 256ull * 1024 * 1024;
constexpr u32 finalized = 1;
constexpr u32 cut_at_shutdown = 1;
constexpr u32 payload_truncated = 2;

enum class Kind : u32 { flow_open = 1, stream, flow_close, service, targets, redirect };

#pragma pack(push, 1)
struct Header
{
    char magic[8];
    u32 version, header_size, record_size, flags;
    u64 started, stopped, file_size, records;
    u64 dropped_records, missing_bytes, missed_flows;
    i32 status;
    u32 reserved;
};

struct Record
{
    Kind kind;
    u32 flags;
    u64 sequence, utc_100ns, capture_id, flow_handle, process_id;
    u64 offset, length, missed, sent_end, received_end;
    u32 stored;
    i32 status;
    u32 stream_flags;
    u16 family;
    u8 direction, protocol;
    u16 local_port, remote_port;
    u8 local_address[16], remote_address[16];
    u8 connection_direction, reserved[3];
};
#pragma pack(pop)

static_assert(sizeof(Header) == 88);
static_assert(sizeof(Record) == 144);
}
