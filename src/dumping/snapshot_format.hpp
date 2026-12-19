#pragma once


namespace snapshot
{
using u32 = unsigned int;
using u64 = unsigned long long;
using i32 = int;
static_assert(sizeof(u32) == 4 && sizeof(u64) == 8 && sizeof(i32) == 4);
constexpr snapshot::u32 version = 1;
constexpr snapshot::u32 finalized = 1;
constexpr snapshot::u32 kernel_cpu = 2;
constexpr snapshot::u32 bounded_probe = 1;
constexpr snapshot::u32 limit_reached = 2;

enum class Kind : snapshot::u32
{
    peb = 1, teb, loader, loader_entry, unicode, parameters,
    environment, api_set, heap_array, shared_data,
    cpuid = 32, xcr, processor,
    diagnostic = 255
};

#pragma pack(push, 1)
struct Header
{
    char magic[8];
    snapshot::u32 version, header_size, machine, flags;
    snapshot::u64 utc_100ns, process_id, records, file_size;
    snapshot::i32 status;
    snapshot::u32 reserved;
};

struct Record
{
    Kind kind;
    snapshot::u32 owner;
    snapshot::u64 address;
    snapshot::u32 requested, stored;
    snapshot::i32 status;
    snapshot::u32 flags;
};

struct CpuId
{
    snapshot::u32 leaf, subleaf, iteration, reserved;
    snapshot::u32 eax, ebx, ecx, edx;
};

struct Xcr
{
    snapshot::u32 index, reserved;
    snapshot::u64 value;
};
#pragma pack(pop)

static_assert(sizeof(Header) == 64);
static_assert(sizeof(Record) == 32);
static_assert(sizeof(CpuId) == 32);
static_assert(sizeof(Xcr) == 16);
}
