#include <ntifs.h>
#include <ntimage.h>

#include "../includes.hpp"

constexpr ULONG POOL_TAG_WORK_CTX = 'AltS';

#ifndef THREAD_BASIC_INFORMATION_DEFINED
#define THREAD_BASIC_INFORMATION_DEFINED
struct THREAD_BASIC_INFORMATION {
    NTSTATUS  exit_status;
    PVOID     teb_base_address;
    CLIENT_ID client_id;
    KAFFINITY affinity_mask;
    KPRIORITY priority;
    LONG      base_priority;
};
#endif

struct DUMP_WORK_CONTEXT {
    LIST_ENTRY Link;
    PEPROCESS  TargetProcess;
    PETHREAD   TargetThread;
    LONGLONG   TargetGeneration;
};

static void release_context(DUMP_WORK_CONTEXT* context) {
    if (context) {
        if (context->TargetThread)  ObDereferenceObject(context->TargetThread);
        if (context->TargetProcess) ObDereferenceObject(context->TargetProcess);
        ExFreePoolWithTag(context, POOL_TAG_WORK_CTX);
    }
}

static void* get_win32_start_address(PETHREAD thread) {
    HANDLE thread_handle = nullptr;
    NTSTATUS status = ObOpenObjectByPointer(
        thread,
        OBJ_KERNEL_HANDLE,
        nullptr,
        THREAD_QUERY_INFORMATION_ACCESS,
        *PsThreadType,
        KernelMode,
        &thread_handle
    );

    if (!NT_SUCCESS(status))
        return nullptr;

    void* start_address = nullptr;
    ULONG return_length = 0;

    status = ZwQueryInformationThread(
        thread_handle,
        ThreadQuerySetWin32StartAddress,
        &start_address,
        sizeof(start_address),
        &return_length
    );

    ZwClose(thread_handle);
    return NT_SUCCESS(status) ? start_address : nullptr;
}

static bool is_capture_thread(PETHREAD thread, PEPROCESS process, void** start_address_out) {
    if (!thread || !process)
        return false;

    void* start_address = get_win32_start_address(thread);
    if (!start_address)
        return false;

    HANDLE process_handle = nullptr;
    NTSTATUS status = ObOpenObjectByPointer(
        process,
        OBJ_KERNEL_HANDLE,
        nullptr,
        PROCESS_QUERY_INFORMATION_ACCESS | PROCESS_VM_READ_ACCESS,
        *PsProcessType,
        KernelMode,
        &process_handle
    );

    if (!NT_SUCCESS(status))
        return false;

    HANDLE thread_handle = nullptr;
    status = ObOpenObjectByPointer(
        thread,
        OBJ_KERNEL_HANDLE,
        nullptr,
        THREAD_QUERY_LIMITED_INFORMATION,
        *PsThreadType,
        KernelMode,
        &thread_handle
    );

    if (NT_SUCCESS(status)) {
        ULONG suspend_count = 0;
        THREAD_BASIC_INFORMATION tbi{};

        ZwQueryInformationThread(thread_handle, static_cast<THREADINFOCLASS>(35), &suspend_count, sizeof(suspend_count), nullptr);
        ZwQueryInformationThread(thread_handle, static_cast<THREADINFOCLASS>(0), &tbi, sizeof(tbi), nullptr);
        ZwClose(thread_handle);

        DBG("start addr: 0x%p | TID: 0x%p | Suspend: %lu | Priority: %ld\n",
            start_address, tbi.client_id.UniqueThread, suspend_count, tbi.priority);
    }

    MEMORY_BASIC_INFORMATION memory{};
    SIZE_T returned_length = 0;

    status = ZwQueryVirtualMemory(
        process_handle,
        start_address,
        MemoryBasicInformation,
        &memory,
        sizeof(memory),
        &returned_length
    );

    ZwClose(process_handle);

    if (!NT_SUCCESS(status) || returned_length < sizeof(memory) ||
        !Dumper::is_rwx_region(memory))
        return false;

    if (start_address_out)
        *start_address_out = start_address;

    return true;
}

static void worker_thread(void*) {
    for (;;) {
        KeWaitForSingleObject(&g_ctx.pending_event, Executive, KernelMode, FALSE, nullptr);

        for (;;) {
            KIRQL irql;
            KeAcquireSpinLock(&g_ctx.pending_lock, &irql);

            if (IsListEmpty(&g_ctx.pending_list)) {
                KeReleaseSpinLock(&g_ctx.pending_lock, irql);
                break;
            }

            auto* context = CONTAINING_RECORD(RemoveHeadList(&g_ctx.pending_list), DUMP_WORK_CONTEXT, Link);
            --g_ctx.pending_count;
            KeReleaseSpinLock(&g_ctx.pending_lock, irql);

            void* start_address = nullptr;
            const LONGLONG generation = InterlockedCompareExchange64(&g_ctx.target_generation, 0, 0);
            const LONG state = InterlockedCompareExchange(&g_ctx.dump_state, 0, 0);

            if (!InterlockedCompareExchange(&g_ctx.is_unloading, 0, 0) &&
                context->TargetGeneration == generation &&
                static_cast<LONG>(reinterpret_cast<ULONG_PTR>(PsGetProcessId(context->TargetProcess))) == InterlockedCompareExchange(&g_ctx.pid, 0, 0) &&
                state == static_cast<LONG>(DumpState::Idle) &&
                is_capture_thread(context->TargetThread, context->TargetProcess, &start_address) &&
                context->TargetGeneration == InterlockedCompareExchange64(&g_ctx.target_generation, 0, 0) &&
                InterlockedCompareExchange(&g_ctx.dump_state, static_cast<LONG>(DumpState::Running), state) == state)
            {
                if (context->TargetGeneration != InterlockedCompareExchange64(&g_ctx.target_generation, 0, 0) ||
                    static_cast<LONG>(reinterpret_cast<ULONG_PTR>(PsGetProcessId(context->TargetProcess))) != InterlockedCompareExchange(&g_ctx.pid, 0, 0))
                {
                    InterlockedCompareExchange(&g_ctx.dump_state, state, static_cast<LONG>(DumpState::Running));
                    release_context(context);
                    continue;
                }

                DBG("[!] caught cheat thread [TID: %p] @ %p\n",
                    PsGetThreadId(context->TargetThread), start_address);

                const DumpResult result = Dumper::capture_process(
                    context->TargetProcess, context->TargetThread, &g_ctx.is_unloading);

                if (context->TargetGeneration == InterlockedCompareExchange64(
                    &g_ctx.target_generation, 0, 0))
                    InterlockedCompareExchange(&g_ctx.dump_state,
                        static_cast<LONG>(result == DumpResult::Complete ? DumpState::Complete :
                            result == DumpResult::Partial ? DumpState::Partial : DumpState::Failed),
                        static_cast<LONG>(DumpState::Running));
                if (result != DumpResult::Complete)
                    DBG("[-] dump incomplete; waiting for a new target process\n");
            }

            release_context(context);
        }

        if (InterlockedCompareExchange(&g_ctx.is_unloading, 0, 0))
            break;
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static void process_creation(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create) {
    UNREFERENCED_PARAMETER(ParentId);
    const LONG pid = static_cast<LONG>(reinterpret_cast<ULONG_PTR>(ProcessId));

    if (!Create) {
        if (InterlockedCompareExchange(&g_ctx.pid, 0, pid) == pid) {
            InterlockedIncrement64(&g_ctx.target_generation);
            InterlockedExchange(&g_ctx.dump_state, static_cast<LONG>(DumpState::Idle));
            DBG("[-] target process exited: %s (PID: %ld)\n", DriverContext::target_name, pid);
        }
        return;
    }

    PEPROCESS process = nullptr;
    NTSTATUS status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        DBG("[-] PsLookupProcessByProcessId(%ld) failed: 0x%08X\n", pid, status);
        return;
    }

    PCHAR name = PsGetProcessImageFileName(process);
    if (name && _stricmp(name, DriverContext::target_name) == 0) {
        if (InterlockedExchange(&g_ctx.pid, pid) != pid) {
            InterlockedIncrement64(&g_ctx.target_generation);
            InterlockedExchange(&g_ctx.dump_state, static_cast<LONG>(DumpState::Idle));
        }
        DBG("[+] target created: %s (PID: %ld)\n", name, pid);
    }

    ObDereferenceObject(process);
}

static void thread_creation(HANDLE ParentId, HANDLE ThreadId, BOOLEAN Create) {
    if (!Create || InterlockedCompareExchange(&g_ctx.is_unloading, 0, 0))
        return;

    const LONG pid = static_cast<LONG>(reinterpret_cast<ULONG_PTR>(ParentId));
    const LONG target_pid = InterlockedCompareExchange(&g_ctx.pid, 0, 0);
    const LONG state = InterlockedCompareExchange(&g_ctx.dump_state, 0, 0);

    if ((target_pid && pid != target_pid) || state != static_cast<LONG>(DumpState::Idle))
        return;

    PEPROCESS process = nullptr;
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ParentId, &process)))
        return;

    const PCHAR name = PsGetProcessImageFileName(process);
    if (!name || _stricmp(name, DriverContext::target_name) != 0) {
        ObDereferenceObject(process);
        return;
    }

    if (!target_pid && InterlockedCompareExchange(&g_ctx.pid, pid, 0) == 0)
        InterlockedIncrement64(&g_ctx.target_generation);

    PETHREAD thread = nullptr;
    if (!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &thread))) {
        ObDereferenceObject(process);
        return;
    }

    auto* context = static_cast<DUMP_WORK_CONTEXT*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(DUMP_WORK_CONTEXT), POOL_TAG_WORK_CTX));
    if (!context) {
        ObDereferenceObject(thread);
        ObDereferenceObject(process);
        return;
    }

    context->TargetProcess = process;
    context->TargetThread = thread;
    context->TargetGeneration = InterlockedCompareExchange64(&g_ctx.target_generation, 0, 0);

    if (InterlockedCompareExchange(&g_ctx.pid, 0, 0) != pid) {
        release_context(context);
        return;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_ctx.pending_lock, &irql);
    const bool queued = !InterlockedCompareExchange(&g_ctx.is_unloading, 0, 0) && (g_ctx.pending_count < 256);

    if (queued) {
        InsertTailList(&g_ctx.pending_list, &context->Link);
        ++g_ctx.pending_count;
    }
    KeReleaseSpinLock(&g_ctx.pending_lock, irql);

    if (queued)
        KeSetEvent(&g_ctx.pending_event, IO_NO_INCREMENT, FALSE);
    else
        release_context(context);
}

NTSTATUS Tracker::init() {
    KeInitializeSpinLock(&g_ctx.pending_lock);
    InitializeListHead(&g_ctx.pending_list);
    KeInitializeEvent(&g_ctx.pending_event, SynchronizationEvent, FALSE);

    NTSTATUS status = PsCreateSystemThread(
        &g_ctx.worker_handle,
        THREAD_ALL_ACCESS,
        nullptr,
        nullptr,
        nullptr,
        worker_thread,
        nullptr
    );

    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = PsSetCreateProcessNotifyRoutine(process_creation, FALSE);
    if (!NT_SUCCESS(status)) {
        cleanup();
        return status;
    }
    g_ctx.process_notify_registered = true;

    status = PsSetCreateThreadNotifyRoutine(thread_creation);
    if (!NT_SUCCESS(status)) {
        cleanup();
        return status;
    }
    g_ctx.thread_notify_registered = true;

    return STATUS_SUCCESS;
}

void Tracker::cleanup() {
    InterlockedExchange(&g_ctx.is_unloading, 1);

    if (g_ctx.thread_notify_registered) {
        PsRemoveCreateThreadNotifyRoutine(thread_creation);
        g_ctx.thread_notify_registered = false;
    }

    if (g_ctx.process_notify_registered) {
        PsSetCreateProcessNotifyRoutine(process_creation, TRUE);
        g_ctx.process_notify_registered = false;
    }

    if (g_ctx.worker_handle) {
        KeSetEvent(&g_ctx.pending_event, IO_NO_INCREMENT, FALSE);

        PVOID worker_thread_obj = nullptr;
        if (NT_SUCCESS(ObReferenceObjectByHandle(g_ctx.worker_handle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode, &worker_thread_obj, nullptr))) {
            KeWaitForSingleObject(worker_thread_obj, Executive, KernelMode, FALSE, nullptr);
            ObDereferenceObject(worker_thread_obj);
        }
        ZwClose(g_ctx.worker_handle);
        g_ctx.worker_handle = nullptr;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_ctx.pending_lock, &irql);
    while (!IsListEmpty(&g_ctx.pending_list)) {
        auto* context = CONTAINING_RECORD(RemoveHeadList(&g_ctx.pending_list), DUMP_WORK_CONTEXT, Link);
        release_context(context);
    }
    g_ctx.pending_count = 0;
    KeReleaseSpinLock(&g_ctx.pending_lock, irql);
}
