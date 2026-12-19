#include "../includes.hpp"
#include "snapshot.hpp"
#include "threads.hpp"

namespace
{
constexpr ULONG pool_tag = 'eSnN';
constexpr SIZE_T max_block = 16 * 1024 * 1024;
using snapshot::Kind;

NTSTATUS read_structure(DumpContext& capture, SnapshotFile& file,
    void* local, ULONGLONG address, SIZE_T size, Kind kind, ULONG owner = 0)
{
    if (file.stopped()) return STATUS_CANCELLED;
    SIZE_T copied = 0;
    NTSTATUS status = Dumper::copy_target(capture.process, local,
        reinterpret_cast<const void*>(address), size, &copied);
    if (NT_SUCCESS(status) && copied != size) status = STATUS_PARTIAL_COPY;
    if (!NT_SUCCESS(status)) file.note(status, kind, owner, address);
    return status;
}

void save_string(SnapshotFile& file, const NL_UNICODE_STRING& text, ULONG owner)
{
    if (!text.Length) return;
    const auto address = reinterpret_cast<ULONG_PTR>(text.Buffer);
    if (!address || text.Length > text.MaximumLength || (text.Length & 1))
        file.note(STATUS_INVALID_PARAMETER, Kind::unicode, owner, address);
    else
        file.memory(Kind::unicode, owner, address, text.Length);
}

void save_loader(DumpContext& capture, SnapshotFile& file, const NL_PEB64& peb)
{
    const auto base = reinterpret_cast<ULONG_PTR>(peb.Ldr);
    NL_PEB_LDR_DATA loader{};
    if (!NT_SUCCESS(read_structure(capture, file, &loader, base,
            sizeof(loader), Kind::loader))) return;
    file.memory(Kind::loader, 0, base, sizeof(loader));
    auto* seen = static_cast<ULONGLONG*>(ExAllocatePool2(
        POOL_FLAG_PAGED, 1024 * sizeof(ULONGLONG), pool_tag));
    if (!seen)
    {
        file.note(STATUS_INSUFFICIENT_RESOURCES, Kind::loader);
        return;
    }
    const auto head = base + FIELD_OFFSET(NL_PEB_LDR_DATA, InLoadOrderModuleList);
    auto address = reinterpret_cast<ULONG_PTR>(loader.InLoadOrderModuleList.Flink);
    ULONG count = 0;
    while (address != head && !file.stopped())
    {
        bool repeated = false;
        for (ULONG i = 0; i < count; ++i)
            if (seen[i] == address) repeated = true;
        if (!address || repeated || count == 1024)
        {
            file.note(count == 1024 ? STATUS_BUFFER_OVERFLOW : STATUS_DATA_ERROR,
                Kind::loader_entry, count, address);
            break;
        }
        seen[count] = address;
        NL_LDR_DATA_TABLE_ENTRY entry{};
        constexpr SIZE_T prefix = FIELD_OFFSET(NL_LDR_DATA_TABLE_ENTRY, BaseDllName) +
            sizeof(NL_UNICODE_STRING);
        if (!NT_SUCCESS(read_structure(capture, file, &entry, address, prefix,
                Kind::loader_entry, count))) break;
        file.memory(Kind::loader_entry, count, address, 0x180);
        save_string(file, entry.FullDllName, count);
        save_string(file, entry.BaseDllName, count);
        address = reinterpret_cast<ULONG_PTR>(entry.InLoadOrderLinks.Flink);
        ++count;
    }
    ExFreePoolWithTag(seen, pool_tag);
}

void save_parameters(DumpContext& capture, SnapshotFile& file, const NL_PEB64& peb)
{
    NL_RTL_USER_PROCESS_PARAMETERS params{};
    const auto address = reinterpret_cast<ULONG_PTR>(peb.ProcessParameters);
    if (!NT_SUCCESS(read_structure(capture, file, &params, address,
            sizeof(params), Kind::parameters))) return;
    if (params.Length < sizeof(params) || params.MaximumLength < params.Length ||
        params.MaximumLength > max_block)
        file.note(STATUS_INVALID_PARAMETER, Kind::parameters, 0, address);
    else
        file.memory(Kind::parameters, 0, address, params.MaximumLength);

    const NL_UNICODE_STRING strings[] = {params.CurrentDirectory.DosPath,
        params.DllPath, params.ImagePathName, params.CommandLine,
        params.WindowTitle, params.DesktopInfo, params.ShellInfo, params.RuntimeData};
    for (ULONG i = 0; i < RTL_NUMBER_OF(strings) && !file.stopped(); ++i)
        save_string(file, strings[i], i);
    if (params.Environment || params.EnvironmentSize)
        file.memory(Kind::environment, 0, params.Environment,
            static_cast<SIZE_T>(params.EnvironmentSize));
}

void save_peb(DumpContext& capture, SnapshotFile& file)
{
    const auto address = reinterpret_cast<ULONG_PTR>(PsGetProcessPeb(capture.process));
    file.memory(Kind::peb, 0, address, PAGE_SIZE);
    NL_PEB64 peb{};
    constexpr SIZE_T prefix = FIELD_OFFSET(NL_PEB64, ProcessHeaps) + sizeof(peb.ProcessHeaps);
    if (!NT_SUCCESS(read_structure(capture, file, &peb, address, prefix, Kind::peb)))
        return;
    save_loader(capture, file, peb);
    save_parameters(capture, file, peb);
    if (peb.ApiSetMap && !file.stopped())
    {
        struct { ULONG version, size, flags, count, entries, hashes, factor; } api{};
        if (NT_SUCCESS(read_structure(capture, file, &api, peb.ApiSetMap,
                sizeof(api), Kind::api_set)))
        {
            if (api.version != 6 || api.size < sizeof(api) || api.size > max_block)
                file.note(STATUS_NOT_SUPPORTED, Kind::api_set, 0, peb.ApiSetMap);
            else
                file.memory(Kind::api_set, 0, peb.ApiSetMap, api.size);
        }
    }
    if (peb.NumberOfHeaps && !file.stopped())
    {
        if (peb.NumberOfHeaps > 4096)
            file.note(STATUS_BUFFER_OVERFLOW, Kind::heap_array, 0, peb.ProcessHeaps);
        else
            file.memory(Kind::heap_array, 0, peb.ProcessHeaps,
                static_cast<SIZE_T>(peb.NumberOfHeaps) * sizeof(ULONGLONG));
    }
}

void save_tebs(DumpContext& capture, SnapshotFile& file)
{
    using get_teb = void*(NTAPI*)(PETHREAD);
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"PsGetThreadTeb");
    const auto teb = reinterpret_cast<get_teb>(MmGetSystemRoutineAddress(&name));
    if (!teb)
    {
        file.note(STATUS_PROCEDURE_NOT_FOUND, Kind::teb);
        return;
    }
    auto* threads = static_cast<ThreadIdentity*>(ExAllocatePool2(POOL_FLAG_PAGED,
        sizeof(ThreadIdentity) * max_snapshot_threads, pool_tag));
    if (!threads)
    {
        file.note(STATUS_INSUFFICIENT_RESOURCES, Kind::teb);
        return;
    }
    ULONG count = 0;
    const NTSTATUS status = query_process_threads(capture, threads,
        max_snapshot_threads, &count);
    if (!NT_SUCCESS(status)) file.note(status, Kind::teb);
    else for (ULONG i = 0; i < count && !file.stopped(); ++i)
    {
        PETHREAD thread = nullptr;
        const ULONG tid = HandleToULong(threads[i].id);
        NTSTATUS found = PsLookupThreadByThreadId(threads[i].id, &thread);
        ULONGLONG address = 0;
        if (NT_SUCCESS(found))
        {
            if (PsGetThreadProcess(thread) != capture.process)
                found = STATUS_NOT_FOUND;
            else
            {
                address = reinterpret_cast<ULONG_PTR>(teb(thread));
                if (!address) found = STATUS_NOT_FOUND;
            }
            ObDereferenceObject(thread);
        }
        if (NT_SUCCESS(found))
            file.memory(Kind::teb, tid, address, 2 * PAGE_SIZE);
        else
            file.note(found, Kind::teb, tid, address);
    }
    ExFreePoolWithTag(threads, pool_tag);
}
}

NTSTATUS dump_environment(DumpContext& capture, const wchar_t* root)
{
    SnapshotFile file(capture);
    NTSTATUS status = file.open(root, L"environment.bin", "NLENV001");
    if (!NT_SUCCESS(status)) return status;
    save_peb(capture, file);
    if (!file.stopped()) save_tebs(capture, file);
    if (!file.stopped()) file.memory(Kind::shared_data, 0, 0x7FFE0000, PAGE_SIZE);
    return file.finish();
}
