#include <ntifs.h>
#include <initguid.h>
#include "state.hpp"
#include "../core/driver_context.hpp"
#include "../logging/logger.hpp"

namespace network
{
    namespace
    {
        const GUID sublayer_key =
        { 0xa1ee823b, 0x15bc, 0x4af3, {0x8d, 0x54, 0x4e, 0x3b, 0x7b, 0x52, 0x21, 0xd3} };
        const GUID callout_keys[6] = {
            {0x4e60e230, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}},
            {0x4e60e231, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}},
            {0x4e60e232, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}},
            {0x4e60e233, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}},
            {0x4e60e234, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}},
            {0x4e60e235, 0x7cd8, 0x48ec, {0xb3, 0x24, 0xce, 0x70, 0x1c, 0xe4, 0xc9, 0x11}}
        };
        const GUID* const layers[6] = {
            &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
            &FWPM_LAYER_STREAM_V4, &FWPM_LAYER_STREAM_V6,
            &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6
        };

        class ClassifyGuard
        {
            bool held;
        public:
            ClassifyGuard() : held(ExAcquireRundownProtection(&state->classify_rundown) != FALSE) {}
            ~ClassifyGuard() { if (held) ExReleaseRundownProtection(&state->classify_rundown); }
            explicit operator bool() const { return held && !state->stopping; }
            ClassifyGuard(const ClassifyGuard&) = delete;
            ClassifyGuard& operator=(const ClassifyGuard&) = delete;
        };

        void continue_filter(FWPS_CLASSIFY_OUT0* out)
        {
            if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = FWP_ACTION_CONTINUE;
        }

        NTSTATUS NTAPI notify(FWPS_CALLOUT_NOTIFY_TYPE, const GUID*, FWPS_FILTER0*)
        {
            return STATUS_SUCCESS;
        }

        void NTAPI flow_deleted(UINT16 layer, UINT32 callout, UINT64 token)
        {
            Record record{};
            KIRQL irql;
            KeAcquireSpinLock(&state->lock, &irql);
            auto* flow = state->flows.get(token);
            const bool found = flow && flow->layer == layer && flow->callout == callout;
            if (found)
            {
                record = flow->info;
                record.kind = Kind::flow_close;
                record.sent_end = flow->sent;
                record.received_end = flow->received;
                if (state->stopping) record.flags |= cut_at_shutdown;
                flow->used = false;
            }
            KeReleaseSpinLock(&state->lock, irql);
            if (found) queue_record(record);
        }

        bool address(const FWP_VALUE0& value, bool v6, u8* output)
        {
            if (v6)
            {
                if (value.type != FWP_BYTE_ARRAY16_TYPE || !value.byteArray16) return false;
                RtlCopyMemory(output, value.byteArray16->byteArray16, 16);
            }
            else
            {
                if (value.type != FWP_UINT32) return false;
                for (u32 i = 0; i < 4; ++i)
                    output[i] = static_cast<u8>(value.uint32 >> (24 - i * 8));
            }
            return true;
        }

        void NTAPI flow_established(const FWPS_INCOMING_VALUES0* values,
            const FWPS_INCOMING_METADATA_VALUES0* metadata, void*, const FWPS_FILTER0*,
            UINT64, FWPS_CLASSIFY_OUT0* out)
        {
            continue_filter(out);
            ClassifyGuard guard;
            if (!guard) return;
            const bool v6 = values->layerId == FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6;
            if (!v6 && values->layerId != FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4) return;
            const u32 app_index = v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID;
            if (values->valueCount <= app_index) return;
            const auto& app = values->incomingValue[app_index].value;
            if (app.type != FWP_BYTE_BLOB_TYPE || !app.byteBlob ||
                !target_path(app.byteBlob->data, app.byteBlob->size, DriverContext::target_name))
                return;

            const u32 direction_index = v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION;
            constexpr UINT32 required = FWPS_METADATA_FIELD_FLOW_HANDLE | FWPS_METADATA_FIELD_PROCESS_ID;
            if ((metadata->currentMetadataValues & required) != required ||
                !metadata->flowHandle || !metadata->processId || values->valueCount <= direction_index)
            {
                account_loss(0, false, true);
                return;
            }
            const auto* fields = values->incomingValue;
            const auto& protocol = fields[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL].value;
            if (protocol.type != FWP_UINT8 || protocol.uint8 != IPPROTO_TCP) return;
            const auto& local_port = fields[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT].value;
            const auto& remote_port = fields[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT].value;
            const auto& local = fields[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_ADDRESS :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS].value;
            const auto& remote = fields[v6 ? FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS :
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS].value;
            const auto& direction = fields[direction_index].value;
            Record record{};
            if (local_port.type != FWP_UINT16 || remote_port.type != FWP_UINT16 ||
                direction.type != FWP_UINT32 || direction.uint32 > FWP_DIRECTION_INBOUND ||
                !address(local, v6, record.local_address) || !address(remote, v6, record.remote_address))
            {
                account_loss(0, false, true);
                return;
            }
            record.kind = Kind::flow_open;
            record.process_id = metadata->processId;
            record.flow_handle = metadata->flowHandle;
            record.family = v6 ? AF_INET6 : AF_INET;
            record.protocol = IPPROTO_TCP;
            record.local_port = local_port.uint16;
            record.remote_port = remote_port.uint16;
            record.connection_direction = static_cast<u8>(direction.uint32);
            const UINT16 layer = static_cast<UINT16>(v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4);
            const UINT32 callout = state->callouts[v6 ? 3 : 2];
            LARGE_INTEGER now{};
            KeQuerySystemTime(&now);
            KIRQL irql;
            KeAcquireSpinLock(&state->lock, &irql);
            const bool current = targets_current(state->targets, now.QuadPart);
            const bool selected = current &&
                (target_address(state->targets, record.family, record.remote_address) ||
                    redirected_address(state->targets, record.family, record.remote_address, record.remote_port));
            if (!selected)
            {
                KeReleaseSpinLock(&state->lock, irql);
                if (!current) account_loss(0, false, true);
                return;
            }
            const bool duplicate = state->flows.contains(record.flow_handle);
            const u64 token = duplicate ? 0 : state->flows.insert(record, layer, callout);
            KeReleaseSpinLock(&state->lock, irql);
            if (duplicate) return;
            if (!token)
            {
                account_loss(0, false, true);
                return;
            }

            const NTSTATUS status = FwpsFlowAssociateContext0(record.flow_handle, layer, callout, token);
            // xqzme: OBJECT_NAME_EXISTS isn't an error, but our context wasn't installed.
            if (status != STATUS_SUCCESS)
            {
                KeAcquireSpinLock(&state->lock, &irql);
                if (auto* flow = state->flows.get(token)) flow->used = false;
                KeReleaseSpinLock(&state->lock, irql);
                account_loss(0, false, true);
                record.status = NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
            }
            queue_record(record);
        }

        void NTAPI stream_data(const FWPS_INCOMING_VALUES0* values,
            const FWPS_INCOMING_METADATA_VALUES0*, void* layer_data, const FWPS_FILTER0*,
            UINT64 token, FWPS_CLASSIFY_OUT0* out)
        {
            continue_filter(out);
            auto* packet = static_cast<FWPS_STREAM_CALLOUT_IO_PACKET0*>(layer_data);
            if (!packet) return;
            packet->streamAction = FWPS_STREAM_ACTION_NONE;
            packet->countBytesRequired = 0;
            packet->countBytesEnforced = 0;
            ClassifyGuard guard;
            if (!guard || !packet->streamData) return;
            const auto* data = packet->streamData;
            const bool send = (data->flags & FWPS_STREAM_FLAG_SEND) != 0;
            const bool receive = (data->flags & FWPS_STREAM_FLAG_RECEIVE) != 0;
            Record record{};
            KIRQL irql;
            KeAcquireSpinLock(&state->lock, &irql);
            auto* flow = state->flows.get(token);
            const bool found = flow && flow->layer == values->layerId;
            bool valid = false;
            if (found)
            {
                record = flow->info;
                record.kind = Kind::stream;
                record.length = data->dataLength;
                record.missed = packet->missedBytes;
                record.stream_flags = data->flags;
                record.direction = send ? 1 : 2;
                valid = send != receive && advance_stream(send ? flow->sent : flow->received,
                    record.missed, record.length, record.offset);
                record.sent_end = flow->sent;
                record.received_end = flow->received;
            }
            KeReleaseSpinLock(&state->lock, irql);
            if (!found) return;
            if (!valid)
            {
                mark_error(STATUS_DATA_ERROR);
                account_loss(record.length, true);
                account_loss(record.missed, false);
                return;
            }
            queue_record(record, data);
        }

        NTSTATUS NTAPI redirect_notify(FWPS_CALLOUT_NOTIFY_TYPE, const GUID*, FWPS_FILTER1*)
        {
            return STATUS_SUCCESS;
        }

        void NTAPI redirect_connect(const FWPS_INCOMING_VALUES0* values,
            const FWPS_INCOMING_METADATA_VALUES0* metadata, void*, const void* context,
            const FWPS_FILTER1* filter, UINT64, FWPS_CLASSIFY_OUT0* out)
        {
            UNREFERENCED_PARAMETER(context);
            UNREFERENCED_PARAMETER(filter);

            continue_filter(out);
            ClassifyGuard guard;
            if (!guard || !(out->rights & FWPS_RIGHT_ACTION_WRITE)) return;
            const bool v6 = values->layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V6;
            if (!v6 && values->layerId != FWPS_LAYER_ALE_CONNECT_REDIRECT_V4) return;
            const u32 app_index = v6 ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID :
                FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID;
            const u32 port_index = v6 ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT :
                FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT;
            if (values->valueCount <= port_index) return;
            const auto* fields = values->incomingValue;
            const auto& app = fields[app_index].value;
            if (app.type != FWP_BYTE_BLOB_TYPE || !app.byteBlob ||
                !target_path(app.byteBlob->data, app.byteBlob->size, DriverContext::target_name))
                return;
            if (metadata->currentMetadataValues & FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE)
            {
                const auto redirected = FwpsQueryConnectionRedirectState0(metadata->redirectRecords,
                    state->redirect_handle, nullptr);
                if (redirected != FWPS_CONNECTION_NOT_REDIRECTED) return;
            }
            Record record{};
            record.kind = Kind::redirect;
            record.family = v6 ? AF_INET6 : AF_INET;
            record.protocol = IPPROTO_TCP;
            if (metadata->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID)
                record.process_id = metadata->processId;
            const auto& remote = fields[v6 ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS :
                FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS].value;
            if (fields[port_index].value.type != FWP_UINT16 || !address(remote, v6, record.remote_address))
                return;
            record.remote_port = fields[port_index].value.uint16;
            RedirectEndpoint endpoint{};
            LARGE_INTEGER now{};
            KeQuerySystemTime(&now);
            KIRQL irql;
            KeAcquireSpinLock(&state->lock, &irql);
            const bool selected = state->targets.redirect_count &&
                target_address(state->targets, record.family, record.remote_address);
            const bool current = targets_current(state->targets, now.QuadPart);
            if (selected && current)
                for (u32 i = 0; i < state->targets.redirect_count; ++i)
                    if (state->targets.redirects[i].family == record.family)
                    {
                        endpoint = state->targets.redirects[i];
                        break;
                    }
            KeReleaseSpinLock(&state->lock, irql);
            if (!selected) return;

            NTSTATUS status = endpoint.family ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;

            out->actionType = FWP_ACTION_PERMIT;
            out->rights |= FWPS_RIGHT_ACTION_WRITE;

            record.status = status;
            record.length = sizeof(endpoint);
            queue_record(record, nullptr, &endpoint);
        }

        void CALLBACK service_changed(void*, FWPM_SERVICE_STATE service_state)
        {
            if (state->stopping || service_state == FWPM_SERVICE_RUNNING) return;
            Record record{};
            record.kind = Kind::service;
            record.status = STATUS_DEVICE_NOT_READY;
            record.stream_flags = static_cast<u32>(service_state);
            queue_record(record);
            DBG("[-] BFE state %u: WFP capture interrupted\n", service_state);
        }

        NTSTATUS add_filter(u32 index)
        {
            FWPM_CALLOUT0 callout{};
            callout.calloutKey = callout_keys[index];
            callout.displayData.name = const_cast<wchar_t*>(L"NlDumper TCP capture");
            callout.applicableLayer = *layers[index];
            NTSTATUS status = FwpmCalloutAdd0(state->engine, &callout, nullptr, nullptr);
            if (!NT_SUCCESS(status)) return status;

            FWPM_FILTER_CONDITION0 condition{};
            condition.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            condition.matchType = FWP_MATCH_EQUAL;
            condition.conditionValue.type = FWP_UINT8;
            condition.conditionValue.uint8 = IPPROTO_TCP;
            FWPM_FILTER0 filter{};
            filter.displayData.name = callout.displayData.name;
            filter.layerKey = *layers[index];
            filter.subLayerKey = sublayer_key;
            filter.weight.type = FWP_EMPTY;
            filter.action.type = index >= 4 ? FWP_ACTION_CALLOUT_UNKNOWN : FWP_ACTION_CALLOUT_INSPECTION;
            filter.action.calloutKey = callout_keys[index];
            if (index < 2 || index >= 4)
            {
                filter.numFilterConditions = 1;
                filter.filterCondition = &condition;
            }
            return FwpmFilterAdd0(state->engine, &filter, nullptr, nullptr);
        }

        void retry_delay()
        {
            LARGE_INTEGER interval{};
            interval.QuadPart = -100 * 10000;
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }

        void remove_flows()
        {
            for (u32 i = 0; i < max_flows; ++i)
            {
                KIRQL irql;
                KeAcquireSpinLock(&state->lock, &irql);
                const auto flow = state->flows.items[i];
                KeReleaseSpinLock(&state->lock, irql);
                if (flow.used)
                    FwpsFlowRemoveContext0(flow.info.flow_handle, flow.layer, flow.callout);
            }
        }
    }

    NTSTATUS register_filters()
    {
        NTSTATUS status = FwpmBfeStateSubscribeChanges0(state->device, service_changed,
            nullptr, &state->bfe_subscription);
        if (!NT_SUCCESS(status)) return status;
        if (FwpmBfeStateGet0() != FWPM_SERVICE_RUNNING) return STATUS_DEVICE_NOT_READY;
        status = FwpsRedirectHandleCreate0(&sublayer_key, 0, &state->redirect_handle);
        if (!NT_SUCCESS(status)) return status;
        for (u32 i = 0; i < RTL_NUMBER_OF(callout_keys); ++i)
        {
            if (i >= 4)
            {
                FWPS_CALLOUT1 callout{};
                callout.calloutKey = callout_keys[i];
                callout.classifyFn = redirect_connect;
                callout.notifyFn = redirect_notify;
                status = FwpsCalloutRegister1(state->device, &callout, &state->callouts[i]);
                if (!NT_SUCCESS(status)) return status;
                continue;
            }
            FWPS_CALLOUT0 callout{};
            callout.calloutKey = callout_keys[i];
            callout.classifyFn = i < 2 ? flow_established : stream_data;
            callout.notifyFn = notify;
            if (i >= 2)
            {
                callout.flags = FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW;
                callout.flowDeleteFn = flow_deleted;
            }
            status = FwpsCalloutRegister0(state->device, &callout, &state->callouts[i]);
            if (!NT_SUCCESS(status)) return status;
        }
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        status = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &state->engine);
        if (!NT_SUCCESS(status)) return status;
        status = FwpmTransactionBegin0(state->engine, 0);
        if (!NT_SUCCESS(status)) return status;
        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayer_key;
        sublayer.displayData.name = const_cast<wchar_t*>(L"NlDumper capture");
        sublayer.weight = 0x8000;
        status = FwpmSubLayerAdd0(state->engine, &sublayer, nullptr);
        for (u32 i = 0; NT_SUCCESS(status) && i < RTL_NUMBER_OF(callout_keys); ++i)
            status = add_filter(i);
        if (NT_SUCCESS(status)) status = FwpmTransactionCommit0(state->engine);
        if (!NT_SUCCESS(status)) FwpmTransactionAbort0(state->engine);
        if (NT_SUCCESS(status))
            DBG("[+] WFP TCP capture active for %s (IPv4/IPv6, DNS target filter)\n",
                DriverContext::target_name);
        return status;
    }

    void unregister_filters()
    {
        ExWaitForRundownProtectionRelease(&state->classify_rundown);
        if (state->bfe_subscription)
        {
            NTSTATUS status;
            while (!NT_SUCCESS(status = FwpmBfeStateUnsubscribeChanges0(state->bfe_subscription)))
            {
                mark_error(status);
                DBG("[-] WFP service callback still registered: 0x%08X\n", status);
                retry_delay();
            }
            state->bfe_subscription = nullptr;
        }
        if (state->engine)
        {
            bool reported = false;
            for (;;)
            {
                const NTSTATUS status = FwpmEngineClose0(state->engine);
                if (NT_SUCCESS(status) || status == STATUS_INVALID_HANDLE ||
                    status == STATUS_FWP_SESSION_ABORTED) break;
                mark_error(status);
                if (!reported)
                {
                    DBG("[-] WFP unload waiting for dynamic filters: 0x%08X\n", status);
                    reported = true;
                }
                retry_delay();
            }
            state->engine = nullptr;
        }
        for (auto& id : state->callouts)
        {
            if (!id) continue;
            bool reported = false;
            for (;;)
            {
                remove_flows();
                const NTSTATUS status = FwpsCalloutUnregisterById0(id);
                if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) break;
                if (!reported)
                {
                    DBG("[-] WFP unload waiting for callout %u: 0x%08X\n", id, status);
                    reported = true;
                }
                retry_delay();
            }
            id = 0;
        }
        // xqzme: BFE may drop associations on stop without keeping the flow context.
        for (u32 i = 0; i < max_flows; ++i)
        {
            const auto& flow = state->flows.items[i];
            if (flow.used)
                flow_deleted(flow.layer, flow.callout, (flow.info.capture_id << FlowTable::slot_bits) | i);
        }
        if (state->redirect_handle)
        {
            FwpsRedirectHandleDestroy0(state->redirect_handle);
            state->redirect_handle = nullptr;
        }
    }
}