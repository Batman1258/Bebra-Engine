#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntimage.h>
#include <ntstrsafe.h>

#include "../includes.hpp"
#include "threads.hpp"



namespace
{
constexpr ULONG pool_tag = 'dMnN';
constexpr ULONG max_modules = 1024;
constexpr ULONG max_threads = 2048;
constexpr ULONG max_ranges = 65536;
constexpr ULONG max_memory_regions = 131072;
constexpr ULONG chunk_size = 64 * 1024;
constexpr ULONG page_chunk = 4 * 1024;
constexpr ULONG thread_stack_limit = 16 * 1024;
constexpr unsigned long long failure_log_base_budget = 512;
constexpr unsigned long long max_rva = 0xFFFFFFFFull;

#pragma pack(push, 4)
struct location { ULONG size; ULONG rva; };
struct directory { ULONG type; location data; };
struct header
{
    ULONG signature, version, streams, directory_rva, checksum, timestamp;
    unsigned long long flags;
};
struct system_info
{
    USHORT architecture, level, revision;
    UCHAR processors, product_type;
    ULONG major, minor, build, platform, csd_rva;
    USHORT suite_mask, reserved;
    UCHAR cpu[24];
};
struct misc_info
{
    ULONG size, flags, pid, create_time, user_time, kernel_time;
};
struct minidump_module
{
    unsigned long long base;
    ULONG size, checksum, timestamp, name_rva;
    UCHAR version_info[52];
    location cv, misc;
    unsigned long long reserved[2];
};
struct minidump_thread
{
    ULONG id, suspend_count, priority_class, priority;
    unsigned long long teb;
    struct { unsigned long long base; location data; } stack;
    location context;
};
struct memory_range { unsigned long long base, size; };
struct memory64_header { unsigned long long count, base_rva; };
struct memory_info_list
{
    ULONG header_size, entry_size;
    unsigned long long count;
};
struct memory_info
{
    unsigned long long base, allocation_base;
    ULONG allocation_protect, alignment1;
    unsigned long long size;
    ULONG state, protect, type, alignment2;
};
#pragma pack(pop)

static_assert(sizeof(header) == 32);
static_assert(sizeof(directory) == 12);
static_assert(sizeof(system_info) == 56);
static_assert(sizeof(misc_info) == 24);
static_assert(sizeof(minidump_module) == 108);
static_assert(sizeof(minidump_thread) == 48);
static_assert(sizeof(memory_range) == 16);
static_assert(sizeof(memory_info_list) == 16);
static_assert(sizeof(memory_info) == 48);

struct module_snapshot
{
    minidump_module record;
    WCHAR* name;
    ULONG name_bytes;
    UCHAR* cv_data;
};

struct thread_snapshot
{
    minidump_thread record;
    CONTEXT context;
    unsigned long long stack_base;
    unsigned long long stack_limit;
    bool has_context;
};


struct file_writer
{
    HANDLE file;
    unsigned long long position;
};

struct failure_log
{
    file_writer writer;
    char* buffer;
    ULONG used;
};

NTSTATUS write_at(HANDLE file, unsigned long long offset,
    const void* buffer, ULONG length)
{
    if (offset > 0x7FFFFFFFFFFFFFFFull - length)
        return STATUS_INTEGER_OVERFLOW;
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = ZwWriteFile(file, nullptr, nullptr, nullptr,
        &iosb, const_cast<void*>(buffer), length, &position, nullptr);
    return NT_SUCCESS(status) && iosb.Information != length ?
        STATUS_UNSUCCESSFUL : status;
}

NTSTATUS append(file_writer& writer, const void* buffer, ULONG length)
{
    const NTSTATUS status = write_at(writer.file, writer.position,
        buffer, length);
    if (NT_SUCCESS(status)) writer.position += length;
    return status;
}

NTSTATUS flush_failure_log(failure_log& log)
{
    if (!log.used) return STATUS_SUCCESS;
    const NTSTATUS status = append(log.writer, log.buffer, log.used);
    if (NT_SUCCESS(status)) log.used = 0;
    return status;
}

NTSTATUS append_failure_line(failure_log& log, const char* line,
    unsigned long long omitted_bytes)
{
    size_t length = 0;
    NTSTATUS status = RtlStringCbLengthA(line, 256, &length);
    if (!NT_SUCCESS(status)) return status;
    const auto allowance = failure_log_base_budget + omitted_bytes;
    if (log.writer.position > allowance ||
        log.used > allowance - log.writer.position ||
        length > allowance - log.writer.position - log.used)
        return STATUS_DISK_FULL;
    if (log.used + length > chunk_size)
    {
        status = flush_failure_log(log);
        if (!NT_SUCCESS(status)) return status;
    }
    RtlCopyMemory(log.buffer + log.used, line, length);
    log.used += static_cast<ULONG>(length);
    return STATUS_SUCCESS;
}

bool readable(const MEMORY_BASIC_INFORMATION& region)
{
    return region.State == MEM_COMMIT &&
        !(region.Protect & (PAGE_NOACCESS | PAGE_GUARD));
}

NTSTATUS collect_threads(DumpContext& capture, thread_snapshot* threads,
    MinidumpSummary& summary)
{
    auto* identities = static_cast<ThreadIdentity*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(ThreadIdentity) * max_threads, pool_tag));
    if (!identities) return STATUS_INSUFFICIENT_RESOURCES;
    const NTSTATUS status = query_process_threads(capture, identities,
        max_threads, &summary.threads);
    if (NT_SUCCESS(status))
        for (ULONG i = 0; i < summary.threads; ++i)
        {
            threads[i].record.id = HandleToULong(identities[i].id);
            threads[i].record.priority = identities[i].priority;
        }
    ExFreePoolWithTag(identities, pool_tag);
    if (!NT_SUCCESS(status)) return status;

    using get_context = NTSTATUS(NTAPI*)(PETHREAD, PCONTEXT, KPROCESSOR_MODE);
    using get_teb = void*(NTAPI*)(PETHREAD);
    UNICODE_STRING name{};
    RtlInitUnicodeString(&name, L"PsGetContextThread");
    const auto context = reinterpret_cast<get_context>(
        MmGetSystemRoutineAddress(&name));
    RtlInitUnicodeString(&name, L"PsGetThreadTeb");
    const auto teb = reinterpret_cast<get_teb>(
        MmGetSystemRoutineAddress(&name));
    for (ULONG i = 0; i < summary.threads; ++i)
    {
        if (InterlockedCompareExchange(capture.unloading, 0, 0))
            return STATUS_CANCELLED;
        PETHREAD thread = nullptr;
        if (!NT_SUCCESS(PsLookupThreadByThreadId(
                ULongToHandle(threads[i].record.id), &thread)))
            continue;
        if (PsGetThreadProcess(thread) == capture.process)
        {
            if (teb)
            {
                const void* address = teb(thread);
                threads[i].record.teb = reinterpret_cast<ULONG_PTR>(address);
                NL_NT_TIB64 tib{};
                SIZE_T copied = 0;
                if (address && NT_SUCCESS(Dumper::copy_target(capture.process,
                        &tib, address, sizeof(tib), &copied)) &&
                    copied == sizeof(tib))
                {
                    threads[i].stack_base = tib.StackBase;
                    threads[i].stack_limit = tib.StackLimit;
                }
            }
            if (context)
            {
                threads[i].context.ContextFlags = CONTEXT_FULL;
                threads[i].has_context = NT_SUCCESS(context(thread,
                    &threads[i].context, KernelMode));
                if (threads[i].has_context) ++summary.thread_contexts;
            }
        }
        ObDereferenceObject(thread);
    }
    return STATUS_SUCCESS;
}

NTSTATUS collect_memory(PEPROCESS process, memory_range* ranges,
    ULONG* count, memory_info* regions, ULONG* region_count,
    unsigned long long* total)
{
    HANDLE handle = nullptr;
    NTSTATUS status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE,
        nullptr, PROCESS_QUERY_INFORMATION_ACCESS | PROCESS_VM_READ_ACCESS,
        *PsProcessType, KernelMode, &handle);
    if (!NT_SUCCESS(status)) return status;

    const auto highest = reinterpret_cast<ULONG_PTR>(MmHighestUserAddress);
    ULONG_PTR address = 0;
    while (address < highest)
    {
        MEMORY_BASIC_INFORMATION region{};
        SIZE_T returned = 0;
        status = ZwQueryVirtualMemory(handle,
            reinterpret_cast<void*>(address), MemoryBasicInformation,
            &region, sizeof(region), &returned);
        if (!NT_SUCCESS(status)) break;
        if (returned < sizeof(region))
        {
            status = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        const auto base = reinterpret_cast<ULONG_PTR>(region.BaseAddress);
        const auto next = base + region.RegionSize;
        if (!region.RegionSize || next <= address || next < base)
        {
            status = STATUS_DATA_ERROR;
            break;
        }
        if (*region_count == max_memory_regions)
        {
            status = STATUS_BUFFER_OVERFLOW;
            break;
        }
        const auto start = max(base, address);
        const auto end = min(next, highest + 1);
        if (end <= start)
        {
            status = STATUS_DATA_ERROR;
            break;
        }
        auto& info = regions[(*region_count)++];
        info = {};
        info.base = start;
        info.size = end - start;
        info.state = region.State;
        if (region.State != MEM_FREE)
        {
            info.allocation_base = reinterpret_cast<ULONG_PTR>(region.AllocationBase);
            info.allocation_protect = region.AllocationProtect;
            info.type = region.Type;
            if (region.State != MEM_RESERVE)
                info.protect = region.Protect;
        }
        if (readable(region))
        {
            if (*count == max_ranges)
            {
                status = STATUS_BUFFER_OVERFLOW;
                break;
            }
            const auto length = end - start;
            if (length > ~0ull - *total)
            {
                status = STATUS_INTEGER_OVERFLOW;
                break;
            }
            ranges[*count] = { start, length };
            ++*count;
            *total += length;
        }
        address = next;
    }
    ZwClose(handle);
    return status;
}

void free_modules(module_snapshot* modules, ULONG count)
{
    if (!modules) return;
    for (ULONG i = 0; i < count; ++i)
    {
        if (modules[i].name)
            ExFreePoolWithTag(modules[i].name, pool_tag);
        if (modules[i].cv_data)
            ExFreePoolWithTag(modules[i].cv_data, pool_tag);
    }
    ExFreePoolWithTag(modules, pool_tag);
}

NTSTATUS set_module_name(PEPROCESS process, const NL_LDR_DATA_TABLE_ENTRY& entry,
    module_snapshot& item)
{
    constexpr ULONG max_name_bytes = 4096;
    const ULONG length = entry.FullDllName.Length;
    if (length && !(length & 1) && length <= max_name_bytes &&
        entry.FullDllName.Buffer)
    {
        item.name = static_cast<WCHAR*>(ExAllocatePool2(
            POOL_FLAG_NON_PAGED, length + sizeof(WCHAR), pool_tag));
        if (!item.name) return STATUS_INSUFFICIENT_RESOURCES;
        SIZE_T copied = 0;
        const NTSTATUS status = Dumper::copy_target(process, item.name,
            entry.FullDllName.Buffer, length, &copied);
        if (NT_SUCCESS(status) && copied == length)
        {
            item.name[length / sizeof(WCHAR)] = L'\0';
            item.name_bytes = length;
            return STATUS_SUCCESS;
        }
        ExFreePoolWithTag(item.name, pool_tag);
        item.name = nullptr;
    }

    WCHAR fallback[48]{};
    NTSTATUS status = RtlStringCchPrintfW(fallback,
        RTL_NUMBER_OF(fallback), L"module_%p",
        reinterpret_cast<const void*>(entry.DllBase));
    size_t bytes = 0;
    if (NT_SUCCESS(status))
        status = RtlStringCbLengthW(fallback, sizeof(fallback), &bytes);
    if (!NT_SUCCESS(status)) return status;
    item.name = static_cast<WCHAR*>(ExAllocatePool2(
        POOL_FLAG_PAGED, bytes + sizeof(WCHAR), pool_tag));
    if (!item.name) return STATUS_INSUFFICIENT_RESOURCES;
    RtlCopyMemory(item.name, fallback, bytes + sizeof(WCHAR));
    item.name_bytes = static_cast<ULONG>(bytes);
    return STATUS_SUCCESS;
}

bool read_image_bytes(PEPROCESS process, unsigned long long base,
    ULONG image_size, ULONG offset, void* destination, SIZE_T length)
{
    if (offset > image_size || length > image_size - offset ||
        base > ~0ull - offset)
        return false;
    SIZE_T copied = 0;
    const NTSTATUS status = Dumper::copy_target(process, destination,
        reinterpret_cast<const void*>(static_cast<ULONG_PTR>(base + offset)),
        length, &copied);
    return NT_SUCCESS(status) && copied == length;
}

void read_module_identity(PEPROCESS process, module_snapshot& item)
{
    const auto base = item.record.base;
    const auto size = item.record.size;
    IMAGE_DOS_HEADER dos{};
    if (!read_image_bytes(process, base, size, 0, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0)
        return;

    IMAGE_NT_HEADERS64 nt{};
    if (!read_image_bytes(process, base, size,
        static_cast<ULONG>(dos.e_lfanew), &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64))
        return;
    item.record.timestamp = nt.FileHeader.TimeDateStamp;
    item.record.checksum = nt.OptionalHeader.CheckSum;

    if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
        return;
    const auto& data = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    constexpr ULONG max_debug_entries = 64;
    if (!data.VirtualAddress || data.Size < sizeof(IMAGE_DEBUG_DIRECTORY) ||
        data.Size > max_debug_entries * sizeof(IMAGE_DEBUG_DIRECTORY))
        return;
    for (ULONG offset = 0;
         offset + sizeof(IMAGE_DEBUG_DIRECTORY) <= data.Size;
         offset += sizeof(IMAGE_DEBUG_DIRECTORY))
    {
        IMAGE_DEBUG_DIRECTORY entry{};
        if (data.VirtualAddress > ~0u - offset ||
            !read_image_bytes(process, base, size,
                data.VirtualAddress + offset, &entry, sizeof(entry)))
            break;
        if (entry.Type != IMAGE_DEBUG_TYPE_CODEVIEW ||
            entry.SizeOfData < 17 || entry.SizeOfData > 4096 ||
            !entry.AddressOfRawData)
            continue;
        auto* bytes = static_cast<UCHAR*>(ExAllocatePool2(
            POOL_FLAG_NON_PAGED, entry.SizeOfData, pool_tag));
        if (!bytes) return;
        if (read_image_bytes(process, base, size, entry.AddressOfRawData,
            bytes, entry.SizeOfData))
        {
            ULONG path_offset = 0;
            if (entry.SizeOfData >= 25 &&
                RtlCompareMemory(bytes, "RSDS", 4) == 4)
                path_offset = 24;
            else if (RtlCompareMemory(bytes, "NB10", 4) == 4)
                path_offset = 16;
            for (ULONG i = path_offset; i && i < entry.SizeOfData; ++i)
            {
                if (bytes[i] != 0) continue;
                item.cv_data = bytes;
                item.record.cv.size = entry.SizeOfData;
                return;
            }
        }
        ExFreePoolWithTag(bytes, pool_tag);
    }
}

NTSTATUS collect_modules(DumpContext& context,
    module_snapshot* modules, ULONG* count)
{
    const auto remote_peb = reinterpret_cast<PNL_PEB64>(
        PsGetProcessPeb(context.process));
    if (!remote_peb) return STATUS_NOT_FOUND;
    NL_PEB64 peb{};
    SIZE_T copied = 0;
    const SIZE_T peb_size = FIELD_OFFSET(NL_PEB64, Ldr) + sizeof(peb.Ldr);
    NTSTATUS status = Dumper::copy_target(context.process, &peb,
        remote_peb, peb_size, &copied);
    if (!NT_SUCCESS(status) || copied != peb_size || !peb.Ldr)
        return NT_SUCCESS(status) ? STATUS_PARTIAL_COPY : status;

    NL_PEB_LDR_DATA ldr{};
    const SIZE_T ldr_size =
        FIELD_OFFSET(NL_PEB_LDR_DATA, InLoadOrderModuleList) +
        sizeof(ldr.InLoadOrderModuleList);
    status = Dumper::copy_target(context.process, &ldr,
        peb.Ldr, ldr_size, &copied);
    if (!NT_SUCCESS(status) || copied != ldr_size)
        return NT_SUCCESS(status) ? STATUS_PARTIAL_COPY : status;

    const auto head = reinterpret_cast<ULONG_PTR>(peb.Ldr) +
        FIELD_OFFSET(NL_PEB_LDR_DATA, InLoadOrderModuleList);
    auto address = reinterpret_cast<ULONG_PTR>(
        ldr.InLoadOrderModuleList.Flink);
    ULONG visited = 0;
    while (address && address != head &&
        !InterlockedCompareExchange(context.unloading, 0, 0))
    {
        if (visited++ == max_modules || *count == max_modules)
            return STATUS_BUFFER_OVERFLOW;
        NL_LDR_DATA_TABLE_ENTRY entry{};
        const SIZE_T entry_size =
            FIELD_OFFSET(NL_LDR_DATA_TABLE_ENTRY, FullDllName) +
            sizeof(entry.FullDllName);
        copied = 0;
        status = Dumper::copy_target(context.process, &entry,
            reinterpret_cast<const void*>(address),
            entry_size, &copied);
        if (!NT_SUCCESS(status) || copied != entry_size)
            return NT_SUCCESS(status) ? STATUS_PARTIAL_COPY : status;
        if (entry.DllBase && entry.SizeOfImage &&
            entry.SizeOfImage <= 0x80000000u)
        {
            auto& item = modules[*count];
            item.record.base = entry.DllBase;
            item.record.size = entry.SizeOfImage;
            status = set_module_name(context.process, entry, item);
            if (!NT_SUCCESS(status)) return status;
            read_module_identity(context.process, item);
            ++*count;
        }
        address = reinterpret_cast<ULONG_PTR>(entry.InLoadOrderLinks.Flink);
    }
    if (InterlockedCompareExchange(context.unloading, 0, 0))
        return STATUS_CANCELLED;
    return address == head ? STATUS_SUCCESS : STATUS_DATA_ERROR;
}

NTSTATUS add_range(memory_range* descriptors, ULONG* count,
    unsigned long long base, ULONG size)
{
    if (*count)
    {
        auto& previous = descriptors[*count - 1];
        if (previous.base + previous.size == base)
        {
            previous.size += size;
            return STATUS_SUCCESS;
        }
    }
    if (*count == max_ranges) return STATUS_BUFFER_OVERFLOW;
    descriptors[*count] = { base, size };
    ++*count;
    return STATUS_SUCCESS;
}

NTSTATUS stream_memory(DumpContext& context, file_writer& writer,
    const memory_range* candidates, ULONG candidate_count,
    memory_range* descriptors, failure_log& log,
    MinidumpSummary& summary)
{
    auto* buffer = static_cast<UCHAR*>(ExAllocatePool2(
        POOL_FLAG_NON_PAGED, chunk_size, pool_tag));
    if (!buffer) return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS status = STATUS_SUCCESS;
    for (ULONG i = 0; i < candidate_count && NT_SUCCESS(status); ++i)
    {
        const auto& candidate = candidates[i];
        for (unsigned long long offset = 0;
             offset < candidate.size && NT_SUCCESS(status);)
        {
            if (InterlockedCompareExchange(context.unloading, 0, 0))
            {
                status = STATUS_CANCELLED;
                break;
            }
            const auto remaining = candidate.size - offset;
            const ULONG length = static_cast<ULONG>(
                min(static_cast<unsigned long long>(chunk_size), remaining));
            SIZE_T copied = 0;
            const auto source = reinterpret_cast<const void*>(
                static_cast<ULONG_PTR>(candidate.base + offset));
            const NTSTATUS read_status = Dumper::copy_target(context.process,
                buffer, source, length, &copied);
            if (NT_SUCCESS(read_status) && copied == length)
            {
                status = append(writer, buffer, length);
                if (NT_SUCCESS(status))
                    status = add_range(descriptors, &summary.ranges,
                        candidate.base + offset, length);
                offset += length;
                continue;
            }
            for (ULONG part = 0; part < length && NT_SUCCESS(status);)
            {
                const ULONG page_length = min(page_chunk, length - part);
                copied = 0;
                const auto page = reinterpret_cast<const void*>(
                    static_cast<ULONG_PTR>(candidate.base + offset + part));
                const NTSTATUS page_status = Dumper::copy_target(context.process,
                    buffer, page, page_length, &copied);
                if (NT_SUCCESS(page_status) && copied == page_length)
                {
                    status = append(writer, buffer, page_length);
                    if (NT_SUCCESS(status))
                        status = add_range(descriptors, &summary.ranges,
                            candidate.base + offset + part, page_length);
                }
                else
                {
                    ++summary.unreadable_pages;
                    summary.unreadable_bytes += page_length;
                    char line[192]{};
                    status = RtlStringCbPrintfA(line, sizeof(line),
                        "address=%p requested=0x%lX copied=0x%I64X "
                        "omitted=0x%lX status=0x%08X\n",
                        page, page_length,
                        static_cast<unsigned long long>(copied), page_length,
                        NT_SUCCESS(page_status) ? STATUS_PARTIAL_COPY : page_status);
                    if (NT_SUCCESS(status))
                        status = append_failure_line(log, line,
                            summary.unreadable_bytes);
                }
                part += page_length;
            }
            offset += length;
        }
    }
    ExFreePoolWithTag(buffer, pool_tag);
    return NT_SUCCESS(status) && !summary.ranges ? STATUS_PARTIAL_COPY : status;
}

NTSTATUS publish(HANDLE file)
{
    constexpr WCHAR name[] = L"process.dmp";
    UCHAR storage[sizeof(FILE_RENAME_INFORMATION) + sizeof(name)]{};
    auto* rename = reinterpret_cast<FILE_RENAME_INFORMATION*>(storage);
    rename->ReplaceIfExists = FALSE;
    rename->FileNameLength = sizeof(name) - sizeof(WCHAR);
    RtlCopyMemory(rename->FileName, name, rename->FileNameLength);
    IO_STATUS_BLOCK iosb{};
    NTSTATUS status = ZwFlushBuffersFile(file, &iosb);
    if (!NT_SUCCESS(status)) return status;
    return ZwSetInformationFile(file, &iosb, rename,
        sizeof(storage), FileRenameInformation);
}

NTSTATUS delete_partial(const wchar_t* path)
{
    UNICODE_STRING name{};
    RtlInitUnicodeString(&name, path);
    OBJECT_ATTRIBUTES attributes{};
    InitializeObjectAttributes(&attributes, &name,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    return ZwDeleteFile(&attributes);
}

NTSTATUS write_threads(DumpContext& capture, file_writer& writer,
    thread_snapshot* threads, MinidumpSummary& summary, directory& stream)
{
    const auto list_rva = writer.position;
    stream = { 3, {
        static_cast<ULONG>(sizeof(ULONG) + sizeof(minidump_thread) * summary.threads),
        static_cast<ULONG>(list_rva) } };
    writer.position += stream.data.size;
    auto* stack = static_cast<UCHAR*>(ExAllocatePool2(POOL_FLAG_NON_PAGED,
        thread_stack_limit, pool_tag));
    if (!stack) return STATUS_INSUFFICIENT_RESOURCES;
    NTSTATUS status = STATUS_SUCCESS;
    for (ULONG i = 0; i < summary.threads && NT_SUCCESS(status); ++i)
    {
        auto& item = threads[i];
        if (!item.has_context) continue;
        const UCHAR padding[3]{};
        const ULONG pad = (4 - static_cast<ULONG>(writer.position & 3)) & 3;
        if (pad)
        {
            status = append(writer, padding, pad);
            if (!NT_SUCCESS(status)) break;
        }
        if (writer.position + sizeof(CONTEXT) + thread_stack_limit > max_rva)
        {
            status = STATUS_INTEGER_OVERFLOW;
            break;
        }
        item.record.context = { sizeof(CONTEXT), static_cast<ULONG>(writer.position) };
        status = append(writer, &item.context, sizeof(CONTEXT));
        if (!NT_SUCCESS(status)) break;
#if defined(_M_ARM64)
        const unsigned long long sp = item.context.Sp;
#else
        const unsigned long long sp = item.context.Rsp;
#endif
        if (sp < item.stack_limit || sp >= item.stack_base)
            continue;
        const ULONG length = static_cast<ULONG>(min(
            static_cast<unsigned long long>(thread_stack_limit),
            item.stack_base - sp));
        SIZE_T copied = 0;
        const NTSTATUS copy_status = Dumper::copy_target(capture.process, stack,
            reinterpret_cast<const void*>(static_cast<ULONG_PTR>(sp)),
            length, &copied);
        if (!copied) continue;
        item.record.stack.base = sp;
        item.record.stack.data = {
            static_cast<ULONG>(copied), static_cast<ULONG>(writer.position) };
        status = append(writer, stack, static_cast<ULONG>(copied));
        if (NT_SUCCESS(status) && NT_SUCCESS(copy_status) && copied == length)
            ++summary.thread_stacks;
    }
    ExFreePoolWithTag(stack, pool_tag);
    if (NT_SUCCESS(status))
    {
        const UCHAR padding[3]{};
        const ULONG pad = (4 - static_cast<ULONG>(writer.position & 3)) & 3;
        if (pad) status = append(writer, padding, pad);
    }
    if (NT_SUCCESS(status))
        status = write_at(writer.file, list_rva, &summary.threads, sizeof(ULONG));
    for (ULONG i = 0; i < summary.threads && NT_SUCCESS(status); ++i)
        status = write_at(writer.file,
            list_rva + sizeof(ULONG) + sizeof(minidump_thread) * i,
            &threads[i].record, sizeof(minidump_thread));
    return status;
}

NTSTATUS write_dump_body(DumpContext& context, HANDLE file,
    const memory_range* candidates, ULONG candidate_count,
    const memory_info* regions, ULONG region_count,
    memory_range* descriptors, module_snapshot* modules,
    thread_snapshot* threads, failure_log& log,
    MinidumpSummary& summary, unsigned long long* file_size)
{
    file_writer writer{ file, sizeof(header) + sizeof(directory) * 6 };
    directory streams[6]{};
    system_info system{};
    RTL_OSVERSIONINFOEXW version{};
    version.dwOSVersionInfoSize = sizeof(version);
    NTSTATUS status = RtlGetVersion(
        reinterpret_cast<PRTL_OSVERSIONINFOW>(&version));
    if (!NT_SUCCESS(status)) return status;
#if defined(_M_ARM64)
    system.architecture = 12; // PROCESSOR_ARCHITECTURE_ARM64
#else
    system.architecture = 9; // PROCESSOR_ARCHITECTURE_AMD64
#endif
    system.processors = static_cast<UCHAR>(min(
        KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS), 255ul));
    system.product_type = version.wProductType;
    system.major = version.dwMajorVersion;
    system.minor = version.dwMinorVersion;
    system.build = version.dwBuildNumber;
    system.platform = version.dwPlatformId;
    system.suite_mask = version.wSuiteMask;
    streams[0] = { 7, { sizeof(system), static_cast<ULONG>(writer.position) } };
    status = append(writer, &system, sizeof(system));
    if (!NT_SUCCESS(status)) return status;

    misc_info misc{};
    misc.size = sizeof(misc);
    misc.flags = 1; // MINIDUMP_MISC1_PROCESS_ID
    misc.pid = HandleToULong(PsGetProcessId(context.process));
    streams[1] = { 15, { sizeof(misc), static_cast<ULONG>(writer.position) } };
    status = append(writer, &misc, sizeof(misc));
    if (!NT_SUCCESS(status)) return status;

    status = write_threads(context, writer, threads, summary, streams[2]);
    if (!NT_SUCCESS(status)) return status;

    const auto module_rva = writer.position;
    streams[3] = { 4, {
        static_cast<ULONG>(sizeof(ULONG) + sizeof(minidump_module) * summary.modules),
        static_cast<ULONG>(module_rva) } };
    writer.position += streams[3].data.size;
    for (ULONG i = 0; i < summary.modules; ++i)
    {
        auto& item = modules[i];
        if (writer.position + sizeof(ULONG) > max_rva)
            return STATUS_INTEGER_OVERFLOW;
        item.record.name_rva = static_cast<ULONG>(writer.position);
        status = append(writer, &item.name_bytes, sizeof(ULONG));
        if (NT_SUCCESS(status))
            status = append(writer, item.name, item.name_bytes + sizeof(WCHAR));
        if (!NT_SUCCESS(status)) return status;
        if (writer.position & 3)
        {
            const USHORT zero = 0;
            status = append(writer, &zero, sizeof(zero));
            if (!NT_SUCCESS(status)) return status;
        }
        if (item.cv_data)
        {
            if (writer.position > max_rva - item.record.cv.size)
                return STATUS_INTEGER_OVERFLOW;
            item.record.cv.rva = static_cast<ULONG>(writer.position);
            status = append(writer, item.cv_data, item.record.cv.size);
            if (!NT_SUCCESS(status)) return status;
            const UCHAR padding[3]{};
            const ULONG pad = (4 - static_cast<ULONG>(writer.position & 3)) & 3;
            if (pad)
            {
                status = append(writer, padding, pad);
                if (!NT_SUCCESS(status)) return status;
            }
        }
    }
    const ULONG module_count = summary.modules;
    status = write_at(file, module_rva, &module_count, sizeof(module_count));
    for (ULONG i = 0; i < summary.modules && NT_SUCCESS(status); ++i)
        status = write_at(file,
            module_rva + sizeof(ULONG) + sizeof(minidump_module) * i,
            &modules[i].record, sizeof(minidump_module));
    if (!NT_SUCCESS(status)) return status;

    const memory_info_list info{
        sizeof(memory_info_list), sizeof(memory_info), region_count };
    streams[4] = { 16, {
        static_cast<ULONG>(sizeof(info) + sizeof(memory_info) * region_count),
        static_cast<ULONG>(writer.position) } };
    status = append(writer, &info, sizeof(info));
    if (NT_SUCCESS(status))
        status = append(writer, regions, sizeof(memory_info) * region_count);
    if (!NT_SUCCESS(status)) return status;

    const auto memory_rva = writer.position;
    const auto raw_rva = memory_rva + sizeof(memory64_header) +
        sizeof(memory_range) * max_ranges;
    if (raw_rva > max_rva) return STATUS_INTEGER_OVERFLOW;
    writer.position = raw_rva;
    status = stream_memory(context, writer, candidates,
        candidate_count, descriptors, log, summary);
    if (!NT_SUCCESS(status)) return status;

    memory64_header memory{ summary.ranges, raw_rva };
    status = write_at(file, memory_rva, &memory, sizeof(memory));
    if (NT_SUCCESS(status))
        status = write_at(file, memory_rva + sizeof(memory),
            descriptors, sizeof(memory_range) * summary.ranges);
    if (!NT_SUCCESS(status)) return status;
    streams[5] = { 9, {
        static_cast<ULONG>(sizeof(memory) + sizeof(memory_range) * summary.ranges),
        static_cast<ULONG>(memory_rva) } };

    header file_header{};
    file_header.signature = 'PMDM';
    file_header.version = 42899;
    file_header.streams = RTL_NUMBER_OF(streams);
    file_header.directory_rva = sizeof(header);
    file_header.flags = 0x800 | (summary.unreadable_pages ? 0 : 2);
    LARGE_INTEGER now{};
    KeQuerySystemTime(&now);
    RtlTimeToSecondsSince1970(&now, &file_header.timestamp);
    status = write_at(file, sizeof(header), streams, sizeof(streams));
    if (NT_SUCCESS(status))
        status = write_at(file, 0, &file_header, sizeof(file_header));
    if (NT_SUCCESS(status)) *file_size = writer.position;
    return status;
}
}

MinidumpSummary Dumper::dump_process_minidump(
    DumpContext& context, const wchar_t* root)
{
    MinidumpSummary summary{};
    auto* candidates = static_cast<memory_range*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(memory_range) * max_ranges, pool_tag));
    auto* regions = static_cast<memory_info*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(memory_info) * max_memory_regions, pool_tag));
    auto* descriptors = static_cast<memory_range*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(memory_range) * max_ranges, pool_tag));
    auto* modules = static_cast<module_snapshot*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(module_snapshot) * max_modules, pool_tag));
    auto* threads = static_cast<thread_snapshot*>(ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(thread_snapshot) * max_threads, pool_tag));
    auto* log_buffer = static_cast<char*>(ExAllocatePool2(
        POOL_FLAG_PAGED, chunk_size, pool_tag));
    if (!candidates || !regions || !descriptors || !modules || !threads ||
        !log_buffer)
        summary.status = STATUS_INSUFFICIENT_RESOURCES;
    else
    {
        ULONG candidate_count = 0;
        unsigned long long total = 0;
        summary.status = collect_threads(context, threads, summary);
        if (NT_SUCCESS(summary.status))
            summary.status = collect_memory(context.process, candidates,
                &candidate_count, regions, &summary.regions, &total);
        if (NT_SUCCESS(summary.status))
            summary.status = collect_modules(context, modules, &summary.modules);

        wchar_t partial_path[200]{};
        if (NT_SUCCESS(summary.status))
            summary.status = RtlStringCchPrintfW(partial_path,
                RTL_NUMBER_OF(partial_path), L"%ws\\process.dmp.partial", root);
        wchar_t failure_path[200]{};
        if (NT_SUCCESS(summary.status))
            summary.status = RtlStringCchPrintfW(failure_path,
                RTL_NUMBER_OF(failure_path), L"%ws\\memory_failures.txt", root);

        // Reserve the descriptor table before raw memory so BaseRva is stable.
        constexpr unsigned long long reserved_descriptors =
            sizeof(memory64_header) + sizeof(memory_range) * max_ranges;
        constexpr unsigned long long fixed_size = sizeof(header) +
            sizeof(directory) * 6 + sizeof(system_info) + sizeof(misc_info) +
            sizeof(memory_info_list);
        const unsigned long long thread_size = sizeof(ULONG) +
            static_cast<unsigned long long>(summary.threads) *
            (sizeof(minidump_thread) + sizeof(CONTEXT) + thread_stack_limit + 3) + 3;
        unsigned long long names_size = 0;
        for (ULONG i = 0; i < summary.modules; ++i)
        {
            names_size += sizeof(ULONG) + modules[i].name_bytes + sizeof(WCHAR) + 2;
            if (modules[i].cv_data)
                names_size += modules[i].record.cv.size + 3;
        }
        const unsigned long long metadata_limit = fixed_size + thread_size +
            sizeof(ULONG) +
            sizeof(minidump_module) * summary.modules + names_size +
            sizeof(memory_info) * summary.regions + reserved_descriptors;
        if (NT_SUCCESS(summary.status) &&
            (metadata_limit > max_rva ||
             total > ~0ull - metadata_limit - failure_log_base_budget))
            summary.status = STATUS_INTEGER_OVERFLOW;
        // Skipped bytes reduce the dump size by more than their log records add.
        if (NT_SUCCESS(summary.status) &&
            metadata_limit + total + failure_log_base_budget > context.data_budget)
            summary.status = STATUS_DISK_FULL;

        if (NT_SUCCESS(summary.status))
        {
            HANDLE log_file = nullptr;
            summary.status = Dumper::open_output_file(failure_path, &log_file);
            failure_log log{ { log_file, 0 }, log_buffer, 0 };
            if (NT_SUCCESS(summary.status))
            {
                char line[160]{};
                summary.status = RtlStringCbPrintfA(line, sizeof(line),
                    "version=1 pid=%p fields=address,requested,copied,omitted,status\n",
                    PsGetProcessId(context.process));
                if (NT_SUCCESS(summary.status))
                    summary.status = append_failure_line(log, line, 0);
            }
            UNICODE_STRING path{};
            RtlInitUnicodeString(&path, partial_path);
            OBJECT_ATTRIBUTES attributes{};
            InitializeObjectAttributes(&attributes, &path,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
            IO_STATUS_BLOCK iosb{};
            HANDLE file = nullptr;
            if (NT_SUCCESS(summary.status))
                summary.status = ZwCreateFile(&file,
                    FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE, &attributes, &iosb,
                    nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
                    FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
                    nullptr, 0);
            unsigned long long file_size = 0;
            if (NT_SUCCESS(summary.status))
                summary.status = write_dump_body(context, file, candidates,
                    candidate_count, regions, summary.regions, descriptors,
                    modules, threads, log, summary, &file_size);
            if (log_file)
            {
                char line[192]{};
                NTSTATUS log_status = RtlStringCbPrintfA(line, sizeof(line),
                    "summary write_status=0x%08X unreadable_pages=%lu "
                    "omitted_bytes=%I64u\n", summary.status,
                    summary.unreadable_pages, summary.unreadable_bytes);
                if (NT_SUCCESS(log_status))
                    log_status = append_failure_line(log, line,
                        summary.unreadable_bytes);
                if (NT_SUCCESS(log_status)) log_status = flush_failure_log(log);
                if (NT_SUCCESS(log_status))
                    log_status = ZwFlushBuffersFile(log_file, &iosb);
                summary.failure_log_bytes = log.writer.position;
                ZwClose(log_file);
                context.data_budget -= static_cast<size_t>(summary.failure_log_bytes);
                if (NT_SUCCESS(summary.status)) summary.status = log_status;
            }
            if (file)
            {
                if (NT_SUCCESS(summary.status)) summary.status = publish(file);
                ZwClose(file);
                if (NT_SUCCESS(summary.status))
                {
                    summary.bytes = file_size;
                    context.data_budget -= static_cast<size_t>(file_size);
                }
                else
                {
                    const NTSTATUS delete_status = delete_partial(partial_path);
                    if (!NT_SUCCESS(delete_status))
                        DBG("[-] delete incomplete minidump failed: 0x%08X (%ws)\n",
                            delete_status, partial_path);
                }
            }
        }
    }
    free_modules(modules, summary.modules);
    if (threads) ExFreePoolWithTag(threads, pool_tag);
    if (log_buffer) ExFreePoolWithTag(log_buffer, pool_tag);
    if (descriptors) ExFreePoolWithTag(descriptors, pool_tag);
    if (regions) ExFreePoolWithTag(regions, pool_tag);
    if (candidates) ExFreePoolWithTag(candidates, pool_tag);
    return summary;
}
