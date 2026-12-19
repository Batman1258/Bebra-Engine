#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include <aux_klib.h>

#pragma comment(lib, "aux_klib.lib")

#include "../includes.hpp"
#include "snapshot.hpp"

#include "../networking/capture.hpp"
#include "../dll/dll.hpp"

extern "C" PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID BaseAddress);
typedef NTSTATUS(NTAPI* PS_SUSPEND_THREAD)(PETHREAD, PULONG);
typedef NTSTATUS(NTAPI* PS_MULTI_RESUME)(PETHREAD, PULONG, ULONG);
typedef NTSTATUS(NTAPI* PS_RESUME_THREAD)(
    PETHREAD,
    PULONG
    );

static PVOID g_ps_suspend_thread = nullptr;
static PVOID g_ps_resume = nullptr;
static PVOID g_ps_multi_resume = nullptr;

PVOID ScanPattern(PVOID Base, SIZE_T Size, const char* Pattern, const char* Mask)
{
    const unsigned char* pBase = (const unsigned char*)Base;
    size_t patternLen = strlen(Mask);

    if (patternLen == 0 || Size < patternLen) return NULL;

    for (size_t i = 0; i <= Size - patternLen; i++)
    {
        BOOLEAN found = TRUE;
        for (size_t j = 0; j < patternLen; j++)
        {
            if (Mask[j] != '?' && Pattern[j] != (char)pBase[i + j])
            {
                found = FALSE;
                break;
            }
        }
        if (found) return (PVOID)(pBase + i);
    }
    return NULL;
}

PVOID GetKernelModuleBase(const char* ModuleName)
{
    PVOID moduleBase = NULL;
    ULONG bufferSize = 0;
    if (!NT_SUCCESS(AuxKlibInitialize())) return NULL;

    if (NT_SUCCESS(AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), NULL)))
    {
        PAUX_MODULE_EXTENDED_INFO modules = (PAUX_MODULE_EXTENDED_INFO)ExAllocatePool2(POOL_FLAG_PAGED, bufferSize, 'ModS');
        if (modules)
        {
            if (NT_SUCCESS(AuxKlibQueryModuleInformation(&bufferSize, sizeof(AUX_MODULE_EXTENDED_INFO), modules)))
            {
                ULONG count = bufferSize / sizeof(AUX_MODULE_EXTENDED_INFO);
                for (ULONG i = 0; i < count; i++)
                {
                    if (strstr((char*)modules[i].FullPathName, ModuleName))
                    {
                        moduleBase = modules[i].BasicInfo.ImageBase;
                        break;
                    }
                }
            }
            ExFreePoolWithTag(modules, 'ModS');
        }
    }
    return moduleBase;
}

static PS_SUSPEND_THREAD get_ps_suspend_thread(void)
{
    if (g_ps_suspend_thread)
    {
        DBG("[*] PsSuspendThread already cached at %p\n", g_ps_suspend_thread);
        return (PS_SUSPEND_THREAD)g_ps_suspend_thread;
    }

    PVOID kernel_base = GetKernelModuleBase("ntoskrnl.exe");
    if (!kernel_base)
    {
        DBG("[-] get_ps_suspend_thread: GetKernelModuleBase failed\n");
        return nullptr;
    }
    DBG("[*] ntoskrnl base: %p\n", kernel_base);

    PIMAGE_NT_HEADERS nt_headers = RtlImageNtHeader(kernel_base);
    if (!nt_headers)
    {
        DBG("[-] get_ps_suspend_thread: RtlImageNtHeader failed\n");
        return nullptr;
    }

    SIZE_T image_size = nt_headers->OptionalHeader.SizeOfImage;
    DBG("[*] ntoskrnl SizeOfImage: 0x%llX\n", (unsigned long long)image_size);

    const char pattern[] = "\x48\x89\x54\x24\x00\x48\x89\x4C\x24\x00\x53\x56\x57\x41\x56\x41\x57"; 
    const char mask[] = "xxxx?xxxx?xxxxxxx";

    PVOID match = ScanPattern(kernel_base, image_size, pattern, mask);

    if (!match)
    {
        DBG("[-] PsSuspendThread pattern not found\n");
        return nullptr;
    }

    DBG("[+] PsSuspendThread @ %p\n", match);

    if (InterlockedCompareExchangePointer(&g_ps_suspend_thread, match, nullptr) != nullptr)
        return (PS_SUSPEND_THREAD)g_ps_suspend_thread;

    return (PS_SUSPEND_THREAD)match;
}

static PS_RESUME_THREAD get_ps_resume(void)
{
    if (g_ps_resume)
    {
        DBG("[*] PsResumeThread already cached at %p\n", g_ps_resume);
        return reinterpret_cast<PS_RESUME_THREAD>(g_ps_resume);
    }

    PVOID kernel_base = GetKernelModuleBase("ntoskrnl.exe");
    if (!kernel_base)
    {
        DBG("[-] get_ps_resume: GetKernelModuleBase failed\n");
        return nullptr;
    }

    PIMAGE_NT_HEADERS nt_headers = RtlImageNtHeader(kernel_base);
    if (!nt_headers)
    {
        DBG("[-] get_ps_resume: RtlImageNtHeader failed\n");
        return nullptr;
    }

    SIZE_T image_size = nt_headers->OptionalHeader.SizeOfImage;

    const char pattern[] = "\x48\x89\x5C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xDA\x48\x8B\xF9\xE8\x00\x00\x00\x00\x65\x48\x8B\x14\x25";
    const char mask[] = "xxxx?xxxx?xxxxxxxxxxxx????xxxxx";

    PVOID match = ScanPattern(kernel_base, image_size, pattern, mask);
    if (!match)
    {
        DBG("[-] PsResumeThread pattern not found\n");
        return nullptr;
    }

    DBG("[+] PsResumeThread @ %p\n", match);

    PVOID prev_val = InterlockedCompareExchangePointer(&g_ps_resume, match, nullptr);
    return reinterpret_cast<PS_RESUME_THREAD>(prev_val ? prev_val : match);
}

static PS_MULTI_RESUME get_ps_multi_resume(void)
{
    if (g_ps_multi_resume)
    {
        DBG("[*] PsMultiResumeThread already cached at %p\n", g_ps_multi_resume);
        return reinterpret_cast<PS_MULTI_RESUME>(g_ps_multi_resume);
    }

    PVOID kernel_base = GetKernelModuleBase("ntoskrnl.exe");
    if (!kernel_base)
    {
        DBG("[-] get_ps_multi_resume: GetKernelModuleBase failed\n");
        return nullptr;
    }

    PIMAGE_NT_HEADERS nt_headers = RtlImageNtHeader(kernel_base);
    if (!nt_headers)
    {
        DBG("[-] get_ps_multi_resume: RtlImageNtHeader failed\n");
        return nullptr;
    }

    SIZE_T image_size = nt_headers->OptionalHeader.SizeOfImage;

    const char pattern[] = "\x48\x89\x5C\x24\x00\x48\x89\x6C\x24\x00\x48\x89\x74\x24\x00\x57\x48\x83\xEC\x20\x48\x8B\xFA\x41\x8B\xE8";
    const char mask[] = "xxxx?xxxx?xxxx?xxxxxxxxxx";

    PVOID match = ScanPattern(kernel_base, image_size, pattern, mask);
    if (!match)
    {
        DBG("[-] PsMultiResumeThread pattern not found\n");
        return nullptr;
    }

    DBG("[+] PsMultiResumeThread @ %p\n", match);

    PVOID prev_val = InterlockedCompareExchangePointer(&g_ps_multi_resume, match, nullptr);
    return reinterpret_cast<PS_MULTI_RESUME>(prev_val ? prev_val : match);
}

using thread_control_routine = NTSTATUS(NTAPI*)(PETHREAD, PULONG);

static NTSTATUS NTAPI resume_thread_once(PETHREAD thread, PULONG prev)
{
    if (const PS_MULTI_RESUME multi_resume = get_ps_multi_resume())
        return multi_resume(thread, prev, 1);

    if (const PS_RESUME_THREAD single_resume = get_ps_resume()) // win10 fix? since PsMultiResumeThread was only added in the win11 kernel
        return single_resume(thread, prev);

    return STATUS_PROCEDURE_NOT_FOUND;
}

static NTSTATUS suspend_target_thread(PETHREAD thread,
    thread_control_routine* resume_thread, bool* already_suspended)
{
    *already_suspended = false;
    *resume_thread = nullptr;

    const PS_SUSPEND_THREAD suspend_thread = get_ps_suspend_thread();
    const PS_MULTI_RESUME   multi_resume = get_ps_multi_resume();

    if (!suspend_thread || !multi_resume)
    {
        DBG("[-] suspend_target_thread: failed to resolve routines (Suspend: %p, Resume: %p)\n",
            suspend_thread, multi_resume);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    *resume_thread = &resume_thread_once;

    if (PsIsThreadTerminating(thread))
    {
        DBG("[-] suspend_target_thread: thread is already terminating\n");
        return STATUS_THREAD_IS_TERMINATING;
    }

    ULONG prev = 0;
    NTSTATUS status = suspend_thread(thread, &prev);

    if (status == STATUS_THREAD_IS_TERMINATING)
        return status;
    if (!NT_SUCCESS(status))
        return status;

    // we own one hold. don't trust prev on the new path.
    *already_suspended = false;

    LARGE_INTEGER delay;
    delay.QuadPart = -500000LL; // 50 ms
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    if (PsIsThreadTerminating(thread))
    {
        DBG("[-] Thread terminated during suspend verification.\n");
        ULONG released = 0;
        resume_thread_once(thread, &released);
        return STATUS_THREAD_IS_TERMINATING;
    }

    DBG("[+] suspend_target_thread succeeded.\n");
    return STATUS_SUCCESS;
}

bool Dumper::is_rwx_region(const MEMORY_BASIC_INFORMATION& region)
{
    if (region.State != MEM_COMMIT || (region.Protect & PAGE_GUARD))
        return false;

    const ULONG protection = region.Protect & ~(PAGE_NOCACHE | PAGE_WRITECOMBINE);
    return protection == PAGE_EXECUTE_READWRITE;
}

struct scan_summary
{
    ULONG candidates = 0;
    ULONG saved = 0;
    SIZE_T missing = 0;
    SIZE_T unstable_chunks = 0;
    ULONG mapping_changes = 0;
    ULONG partial_reads = 0;
    ULONG capture_failures = 0;
    NTSTATUS status = STATUS_SUCCESS;
};

static bool same_mapping(
    const MEMORY_BASIC_INFORMATION& before,
    const MEMORY_BASIC_INFORMATION& after)
{
    return before.BaseAddress == after.BaseAddress &&
        before.AllocationBase == after.AllocationBase &&
        before.RegionSize == after.RegionSize && before.State == after.State &&
        before.Protect == after.Protect &&
        before.AllocationProtect == after.AllocationProtect &&
        before.Type == after.Type;
}

static NTSTATUS check_mapping(
    HANDLE process, const MEMORY_BASIC_INFORMATION& before,
    HANDLE index, const char* phase, bool* stable)
{
    MEMORY_BASIC_INFORMATION after{};
    SIZE_T returned = 0;
    const NTSTATUS status = ZwQueryVirtualMemory(process, before.BaseAddress,
        MemoryBasicInformation, &after, sizeof(after), &returned);
    *stable = NT_SUCCESS(status) && returned >= sizeof(after) &&
        same_mapping(before, after);
    if (*stable) return STATUS_SUCCESS;

    char line[256]{};
    const NTSTATUS format_status = RtlStringCbPrintfA(line, sizeof(line),
        "%s mapping_changed base=%p query_status=0x%08X "
        "after_base=%p after_size=%Iu after_protect=0x%08lX after_type=0x%08lX\n",
        phase, before.BaseAddress, status, after.BaseAddress,
        after.RegionSize, after.Protect, after.Type);
    return NT_SUCCESS(format_status) ? Dumper::write_text(index, line) : format_status;
}

static NTSTATUS write_region_record(
    HANDLE index, const MEMORY_BASIC_INFORMATION& region,
    const DumpReport& report, NTSTATUS capture_status)
{
    char line[512]{};
    const NTSTATUS status = RtlStringCbPrintfA(line, sizeof(line),
        "base=%p allocation=%p size=%Iu protect=0x%08lX "
        "allocation_protect=0x%08lX type=0x%08lX "
        "status=0x%08X processed=%Iu missing=%Iu unstable=%Iu hash=0x%I64X\n",
        region.BaseAddress, region.AllocationBase, region.RegionSize,
        region.Protect, region.AllocationProtect, region.Type,
        capture_status, report.processed,
        report.missing, report.unstable_chunks, report.fingerprint);
    return NT_SUCCESS(status) ? Dumper::write_text(index, line) : status;
}

static scan_summary scan_rwx_regions(
    DumpContext& context, HANDLE index, const wchar_t* root)
{
    scan_summary summary{};
    HANDLE process_handle = nullptr;
    summary.status = ObOpenObjectByPointer(context.process,
        OBJ_KERNEL_HANDLE, nullptr,
        PROCESS_QUERY_INFORMATION_ACCESS | PROCESS_VM_READ_ACCESS,
        *PsProcessType, KernelMode, &process_handle);
    if (!NT_SUCCESS(summary.status))
    {
        DBG("[-] opening target process failed: 0x%08X\n", summary.status);
        return summary;
    }

    ULONG_PTR address = 0;
    const ULONG_PTR highest = reinterpret_cast<ULONG_PTR>(MmHighestUserAddress);
    while (address < highest && !InterlockedCompareExchange(context.unloading, 0, 0))
    {
        MEMORY_BASIC_INFORMATION region{};
        SIZE_T returned = 0;
        const NTSTATUS query_status = ZwQueryVirtualMemory(process_handle,
            reinterpret_cast<void*>(address), MemoryBasicInformation,
            &region, sizeof(region), &returned);
        if (!NT_SUCCESS(query_status))
        {
            summary.status = query_status;
            break;
        }
        if (returned < sizeof(region))
        {
            summary.status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }

        const ULONG_PTR next = reinterpret_cast<ULONG_PTR>(region.BaseAddress) +
            region.RegionSize;
        if (!region.RegionSize || next <= address)
        {
            summary.status = STATUS_DATA_ERROR;
            break;
        }
        address = next;
        if (!Dumper::is_rwx_region(region))
            continue;

        ++summary.candidates;
        DumpReport report{};

        wchar_t name[160]{};
        summary.status = RtlStringCchPrintfW(name, RTL_NUMBER_OF(name),
            L"%ws\\regions\\mapped_region_%p.bin", root, region.BaseAddress);
        if (!NT_SUCCESS(summary.status)) break;

        const NTSTATUS capture_status = Dumper::dump_target_range(context,
            name, region.BaseAddress, region.RegionSize, &region, true, &report);
        bool capture_mapping_stable = true;
        summary.status = check_mapping(process_handle, region,
            index, "capture", &capture_mapping_stable);
        if (!NT_SUCCESS(summary.status)) break;
        if (!capture_mapping_stable) ++summary.mapping_changes;
        if (NT_SUCCESS(capture_status)) ++summary.saved;
        else if (capture_status == STATUS_PARTIAL_COPY) ++summary.partial_reads;
        else ++summary.capture_failures;
        summary.missing += report.missing;
        summary.unstable_chunks += report.unstable_chunks;
        summary.status = write_region_record(index, region, report, capture_status);
        DBG("[%c] RWX region %p (%Iu bytes): 0x%08X\n",
            NT_SUCCESS(capture_status) ? '+' : '-',
            region.BaseAddress, region.RegionSize, capture_status);
        if (!NT_SUCCESS(summary.status)) break;
        if (!NT_SUCCESS(capture_status) && capture_status != STATUS_PARTIAL_COPY)
        {
            summary.status = capture_status;
            break;
        }
    }

    if (InterlockedCompareExchange(context.unloading, 0, 0) && NT_SUCCESS(summary.status))
        summary.status = STATUS_CANCELLED;
    if (!NT_SUCCESS(summary.status))
        DBG("[-] RWX scan stopped at %p: 0x%08X\n",
            reinterpret_cast<void*>(address), summary.status);
    ZwClose(process_handle);
    return summary;
}

DumpResult Dumper::capture_process(PEPROCESS process, PETHREAD target_thread, volatile LONG* unloading)
{
    DumpContext context{ process, unloading };
    wchar_t root[128]{};
    if (InterlockedCompareExchange(context.unloading, 0, 0) ||
        !Dumper::prepare_directories(context.process,
            root, RTL_NUMBER_OF(root)))
        return DumpResult::Failed;
    DBG("[~] dump path: %ws\n", root);

    NTSTATUS status = Dumper::get_data_budget(&context.data_budget);
    if (!NT_SUCCESS(status))
    {
        DBG("[-] no safe space for capture: 0x%08X\n", status);
        return DumpResult::Failed;
    }
    DBG("[~] raw dump budget: %Iu bytes (1 GiB reserved)\n", context.data_budget);

    HANDLE index = nullptr;
    wchar_t index_name[180]{};
    status = RtlStringCchPrintfW(index_name, RTL_NUMBER_OF(index_name),
        L"%ws\\regions\\snapshot_index.txt", root);
    if (NT_SUCCESS(status)) status = Dumper::open_output_file(index_name, &index);
    if (!NT_SUCCESS(status))
    {
        DBG("[-] create snapshot index failed: 0x%08X\n", status);
        return DumpResult::Failed;
    }

    LARGE_INTEGER started;
    KeQuerySystemTime(&started);
    char header[160]{};
    status = RtlStringCbPrintfA(header, sizeof(header),
        "version=1 pid=%p utc_100ns=%I64d trigger=rwx_thread\n",
        PsGetProcessId(context.process), started.QuadPart);
    if (NT_SUCCESS(status)) status = Dumper::write_text(index, header);

    scan_summary regions{};
    NTSTATUS environment_status = STATUS_NOT_SUPPORTED;
    NTSTATUS cpu_status = STATUS_NOT_SUPPORTED;
    AuxiliarySummary modules{};
    //MinidumpSummary mini{};
    bool auxiliary_attempted = false;
    NTSTATUS resume_status = STATUS_SUCCESS;
    bool did_suspend = false;
    bool was_already_suspended = false;
    thread_control_routine resume_thread = nullptr;

    if (NT_SUCCESS(status))
    {
        const NTSTATUS suspend_status = suspend_target_thread(
            target_thread, &resume_thread, &was_already_suspended);

        if (suspend_status == STATUS_THREAD_IS_TERMINATING)
        {
            DBG("[~] target thread is terminating; skipping capture\n");
            regions.status = STATUS_THREAD_IS_TERMINATING;
            ZwClose(index);
            return DumpResult::Failed;
        }

        if (NT_SUCCESS(suspend_status))
        {
            did_suspend = true;

            if (static_cast<LONG>(reinterpret_cast<ULONG_PTR>(PsGetProcessId(process)))
                != InterlockedCompareExchange(&g_ctx.pid, 0, 0) ||
                PsIsThreadTerminating(target_thread))
            {
                DBG("[-] target changed after suspend; aborting capture\n");
                if (!was_already_suspended)
                {
                    ULONG released = 0;
                    resume_status = resume_thread(target_thread, &released);
                }
                ZwClose(index);
                return DumpResult::Failed;
            }

            NTSTATUS inject_status = dll::inject(
                process,
                L"C:\\funny.dll"
            );

            if (NT_SUCCESS(inject_status))
                DBG("[+] DLL injected.\n");
            else
                DBG("[-] failed to inject DLL: 0x%08X\n", inject_status);

            status = network::initialize(g_ctx.g_DriverObject);
            if (!NT_SUCCESS(status))
            {
                DBG("[-] failed to initialize WFP capture: 0x%08X\n", status);
                log_manager::shutdown();
                if (!was_already_suspended)
                {
                    ULONG released = 0;
                    resume_thread(target_thread, &released);
                }
                ZwClose(index);
                return DumpResult::Failed;
            }

            DBG("[~] capturing RWX regions (thread %p suspended)\n",
                PsGetThreadId(target_thread));
            environment_status = dump_environment(context, root);
            regions = scan_rwx_regions(context, index, root);
            if (!InterlockedCompareExchange(context.unloading, 0, 0) &&
                regions.status != STATUS_DISK_FULL)
            {
                auxiliary_attempted = true;
                modules = Dumper::dump_loaded_modules(context, root);
            }
            //if (NT_SUCCESS(regions.status) &&
            //    !InterlockedCompareExchange(context.unloading, 0, 0))
            //{
            //    mini = Dumper::dump_process_minidump(context, root);
            //    DBG("[%c] process minidump: 0x%08X, %lu modules, %lu regions, "
            //        "%lu ranges, %lu unreadable pages (%I64u bytes), "
            //        "%I64u dump bytes, %I64u failure-log bytes\n",
            //        NT_SUCCESS(mini.status) ? '+' : '-', mini.status,
            //        mini.modules, mini.regions, mini.ranges, mini.unreadable_pages,
            //        mini.unreadable_bytes, mini.bytes, mini.failure_log_bytes);
            //}

            if (PsIsThreadTerminating(target_thread))
            {
                DBG("[~] target thread terminated during capture\n");
                resume_status = STATUS_THREAD_IS_TERMINATING;
            }
            else if (!was_already_suspended)
            {
                ULONG released = 0;
                resume_status = resume_thread(target_thread, &released);
            }
            else
                resume_status = STATUS_SUCCESS;

            DBG("[%c] resumed target thread: 0x%08X%s\n",
                NT_SUCCESS(resume_status) ? '+' : '-', resume_status,
                was_already_suspended ? " (was already suspended)" : "");
        }
        else
        {
            DBG("[-] suspending target process failed: 0x%08X\n", suspend_status);
            regions.status = suspend_status;
        }
    }
    else
    {
        regions.status = status;
    }

    if (auxiliary_attempted && !InterlockedCompareExchange(context.unloading, 0, 0))
        cpu_status = dump_cpuid(context, root);

    char line[512]{};
    const NTSTATUS format_status = RtlStringCbPrintfA(line, sizeof(line),
        "summary rwx_candidates=%lu rwx_saved=%lu mapping_changes=%lu "
        "partial_reads=%lu capture_failures=%lu missing=%Iu "
        "unstable_chunks=%Iu scan_status=0x%08X resume_status=0x%08X "
        "already_suspended=%u\n",
        regions.candidates, regions.saved, regions.mapping_changes,
        regions.partial_reads, regions.capture_failures, regions.missing,
        regions.unstable_chunks, regions.status, resume_status,
        was_already_suspended ? 1u : 0u);
    NTSTATUS index_status = NT_SUCCESS(format_status) ?
        Dumper::write_text(index, line) : format_status;

    const NTSTATUS aux_format_status = RtlStringCbPrintfA(line, sizeof(line),
        "auxiliary attempted=%u environment_status=0x%08X cpu_status=0x%08X "
        "modules_saved=%lu modules_partial=%lu "
        "modules_failed=%lu modules_error=0x%08X\n",
        auxiliary_attempted ? 1u : 0u,
        environment_status, cpu_status,
        modules.saved, modules.partial, modules.failed, modules.first_error);
    if (NT_SUCCESS(index_status))
        index_status = NT_SUCCESS(aux_format_status) ?
        Dumper::write_text(index, line) : aux_format_status;

    //const NTSTATUS mini_format_status = RtlStringCbPrintfA(line, sizeof(line),
    //    "minidump status=0x%08X threads=%lu contexts=%lu stacks=%lu "
    //    "modules=%lu regions=%lu ranges=%lu "
    //    "unreadable_pages=%lu omitted_bytes=%I64u bytes=%I64u "
    //    "failure_log_bytes=%I64u\n",
    //    mini.status, mini.threads, mini.thread_contexts, mini.thread_stacks,
    //    mini.modules, mini.regions, mini.ranges,
    //    mini.unreadable_pages, mini.unreadable_bytes,
    //    mini.bytes, mini.failure_log_bytes);
    //if (NT_SUCCESS(index_status))
    //    index_status = NT_SUCCESS(mini_format_status) ?
    //    Dumper::write_text(index, line) : mini_format_status;

    //const bool complete = !InterlockedCompareExchange(context.unloading, 0, 0) &&
    //    did_suspend &&
    //    NT_SUCCESS(regions.status) &&
    //    NT_SUCCESS(resume_status) && NT_SUCCESS(mini.status) &&
    //    !regions.capture_failures && !regions.missing &&
    //    !regions.unstable_chunks && !regions.partial_reads &&
    //    !regions.mapping_changes &&
    //    auxiliary_attempted && NT_SUCCESS(environment_status) && NT_SUCCESS(cpu_status) &&
    //    modules.saved && !modules.failed && !modules.partial &&
    //    mini.threads && mini.thread_contexts == mini.threads &&
    //    mini.thread_stacks == mini.threads &&
    //    !mini.unreadable_pages && NT_SUCCESS(index_status) &&
    //    regions.saved;

    const bool complete = !InterlockedCompareExchange(context.unloading, 0, 0) &&
        did_suspend &&
        NT_SUCCESS(regions.status) &&
        NT_SUCCESS(resume_status) &&
        !regions.capture_failures && !regions.missing &&
        !regions.unstable_chunks && !regions.partial_reads &&
        !regions.mapping_changes &&
        regions.saved;

    //const DumpResult result = complete ? DumpResult::Complete :
    //    (regions.saved || modules.saved || mini.bytes) ?
    //    DumpResult::Partial : DumpResult::Failed;

    const DumpResult result = complete ? DumpResult::Complete :
        (regions.saved || modules.saved) ?
        DumpResult::Partial : DumpResult::Failed;
    const NTSTATUS result_format_status = RtlStringCbPrintfA(line, sizeof(line),
        "capture_result=%s\n", result == DumpResult::Complete ? "complete" :
        result == DumpResult::Partial ? "partial" : "failed");
    if (NT_SUCCESS(index_status))
        index_status = NT_SUCCESS(result_format_status) ?
        Dumper::write_text(index, line) : result_format_status;
    ZwClose(index);
    DBG("[%c] dump: %lu/%lu RWX regions, %lu modules; "
        "%lu remapped, %Iu missing bytes, %Iu unstable chunks, "
        "%lu partial reads, %lu capture failures; "
        "environment 0x%08X, modules %lu failed; scan 0x%08X, resume 0x%08X\n",
        regions.saved ? '+' : '-', regions.saved, regions.candidates,
        modules.saved, regions.mapping_changes, regions.missing,
        regions.unstable_chunks, regions.partial_reads,
        regions.capture_failures, environment_status, modules.failed,
        regions.status, resume_status);

    return NT_SUCCESS(index_status) ? result : DumpResult::Failed;
}