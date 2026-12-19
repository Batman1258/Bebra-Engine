#pragma once
#include <ntifs.h>
#define NDIS630
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>

#include "capture.hpp"
#include "limits.hpp"
#include "flows.hpp"
#include "targets.hpp"

namespace network
{
constexpr ULONG pool_tag = 'fWnN';

struct Event
{
    LIST_ENTRY link;
    u32 allocation;
    Record record;
    // xqzme: payload sits right after this header.
};
static_assert(sizeof(Event) == queue_overhead);

struct State
{
    KSPIN_LOCK lock;
    LIST_ENTRY queue;
    KEVENT queue_event;
    EX_RUNDOWN_REF classify_rundown;
    QueueBudget budget;
    FlowTable flows;
    TargetSnapshot targets;
    bool targets_loaded;
    u64 next_sequence, dropped_records, missing_bytes, missed_flows;
    volatile LONG stopping, writer_stopping, recording_failed, status;
    HANDLE writer, file, engine, bfe_subscription, redirect_handle;
    PDEVICE_OBJECT device;
    UINT32 callouts[6];
    Header header;
    u64 written, complete_bytes, disk_budget;
};

extern State* state;

void mark_error(NTSTATUS status);
void account_loss(u64 bytes, bool event, bool flow = false);
void queue_record(Record record, const FWPS_STREAM_DATA0* stream = nullptr,
    const void* bytes = nullptr);
void refresh_targets();
NTSTATUS start_writer();
void stop_writer();
NTSTATUS register_filters();
void unregister_filters();
}
