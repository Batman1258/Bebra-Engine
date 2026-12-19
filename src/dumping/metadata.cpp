#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntimage.h>
#include <ntstrsafe.h>

#include "../includes.hpp"



static void record_auxiliary(
    AuxiliarySummary* summary, NTSTATUS status, bool required = false)
{
    if (NT_SUCCESS(status)) ++summary->saved;
    else if (status == STATUS_PARTIAL_COPY && !required) ++summary->partial;
    else
    {
        ++summary->failed;
        if (NT_SUCCESS(summary->first_error)) summary->first_error = status;
    }
}

static AuxiliarySummary dump_peb_modules(
    DumpContext& context, const wchar_t* root,
    ULONG_PTR* seen, ULONG* seen_count)
{
    AuxiliarySummary summary{};
    PNL_PEB64 pPeb = reinterpret_cast<PNL_PEB64>(
        PsGetProcessPeb(context.process));
    if (!pPeb)
    {
        record_auxiliary(&summary, STATUS_NOT_FOUND);
        return summary;
    }
    if (pPeb)
    {
        NL_PEB64 peb{};
        const SIZE_T peb_size = FIELD_OFFSET(NL_PEB64, Ldr) +
            sizeof(peb.Ldr);
        SIZE_T copied = 0;
        const NTSTATUS peb_status = Dumper::copy_target(context.process,
            &peb, pPeb, peb_size, &copied);
        if (NT_SUCCESS(peb_status) &&
            copied == peb_size && peb.Ldr)
        {
            NL_PEB_LDR_DATA ldr{};
            const SIZE_T ldr_size =
                FIELD_OFFSET(NL_PEB_LDR_DATA, InLoadOrderModuleList) +
                sizeof(ldr.InLoadOrderModuleList);
            copied = 0;
            const NTSTATUS ldr_status = Dumper::copy_target(context.process,
                &ldr, peb.Ldr, ldr_size, &copied);
            if (NT_SUCCESS(ldr_status) &&
                copied == ldr_size)
            {
                const auto list_head = reinterpret_cast<ULONG_PTR>(peb.Ldr) +
                    FIELD_OFFSET(NL_PEB_LDR_DATA, InLoadOrderModuleList);
                auto entry_address = reinterpret_cast<ULONG_PTR>(
                    ldr.InLoadOrderModuleList.Flink);

                ULONG index = 0;
                for (;
                     entry_address && entry_address != list_head &&
                     index < 1024 &&
                     !InterlockedCompareExchange(context.unloading, 0, 0);
                     ++index)
                {
                    NL_LDR_DATA_TABLE_ENTRY entry{};
                    const SIZE_T entry_size =
                        FIELD_OFFSET(NL_LDR_DATA_TABLE_ENTRY, SizeOfImage) +
                        sizeof(entry.SizeOfImage);
                    const auto remote_entry = reinterpret_cast<const void*>(
                        entry_address - FIELD_OFFSET(
                            NL_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks));
                    copied = 0;
                    const NTSTATUS entry_status = Dumper::copy_target(context.process,
                        &entry, remote_entry, entry_size, &copied);
                    if (!NT_SUCCESS(entry_status) ||
                        copied != entry_size)
                    {
                        DBG("[-] module entry %p read failed: 0x%08X (%Iu/%Iu)\n",
                            remote_entry, entry_status, copied, entry_size);
                        record_auxiliary(&summary, NT_SUCCESS(entry_status) ?
                            STATUS_PARTIAL_COPY : entry_status, true);
                        break;
                    }

                    if (entry.DllBase && entry.SizeOfImage &&
                        entry.SizeOfImage <= 0x80000000ULL)
                    {
                        NL_UNICODE_STRING base_name{};
                        const auto remote_name_ptr = reinterpret_cast<const char*>(remote_entry) +
                            FIELD_OFFSET(NL_LDR_DATA_TABLE_ENTRY, BaseDllName);
                        copied = 0;
                        const NTSTATUS name_status = Dumper::copy_target(context.process,
                            &base_name, remote_name_ptr, sizeof(base_name), &copied);

                        WCHAR dll_name[64]{};
                        if (NT_SUCCESS(name_status) && copied == sizeof(base_name) &&
                            base_name.Buffer && base_name.Length &&
                            !(base_name.Length & 1) &&
                            base_name.Length <= base_name.MaximumLength)
                        {
                            const USHORT len = min(base_name.Length, static_cast<USHORT>(sizeof(dll_name) - sizeof(WCHAR)));
                            copied = 0;
                            const NTSTATUS text_status = Dumper::copy_target(context.process,
                                dll_name, base_name.Buffer, len, &copied);
                            if (NT_SUCCESS(text_status) && copied == len)
                            {
                                for (USHORT i = 0; i < len / sizeof(WCHAR); ++i)
                                {
                                    const WCHAR ch = dll_name[i];
                                    if (ch < L' ' || ch == L'<' || ch == L'>' ||
                                        ch == L':' || ch == L'"' || ch == L'/' ||
                                        ch == L'\\' || ch == L'|' || ch == L'?' ||
                                        ch == L'*')
                                        dll_name[i] = L'_';
                                }
                            }
                            else dll_name[0] = L'\0';
                        }

                        WCHAR fileNameBuffer[260]{};
                        const NTSTATUS path_status = RtlStringCchPrintfW(
                            fileNameBuffer,
                            RTL_NUMBER_OF(fileNameBuffer),
                            L"%ws\\modules\\mod_%ws_%p.bin",
                            root,
                            dll_name[0] ? dll_name : L"unknown",
                            reinterpret_cast<void*>(entry.DllBase));

                        if (!NT_SUCCESS(path_status))
                        {
                            record_auxiliary(&summary, path_status);
                            break;
                        }
                        const NTSTATUS module_status = Dumper::dump_target_range(context,
                            fileNameBuffer,
                            reinterpret_cast<const void*>(entry.DllBase),
                            entry.SizeOfImage);
                        if (NT_SUCCESS(module_status))
                            seen[(*seen_count)++] = entry.DllBase;
                        record_auxiliary(&summary, module_status);
                        if (!NT_SUCCESS(module_status))
                            DBG("[-] module %p: 0x%08X\n",
                                reinterpret_cast<void*>(entry.DllBase), module_status);
                    }
                    else record_auxiliary(&summary, STATUS_INVALID_PARAMETER);

                    entry_address = reinterpret_cast<ULONG_PTR>(
                        entry.InLoadOrderLinks.Flink);
                }
                if (entry_address && entry_address != list_head &&
                    index == 1024)
                    record_auxiliary(&summary, STATUS_BUFFER_OVERFLOW);
                if (InterlockedCompareExchange(context.unloading, 0, 0))
                    record_auxiliary(&summary, STATUS_CANCELLED);
            }
            else
            {
                DBG("[-] module loader %p read failed: 0x%08X (%Iu/%Iu)\n",
                    peb.Ldr, ldr_status, copied, ldr_size);
                record_auxiliary(&summary, NT_SUCCESS(ldr_status) ?
                    STATUS_PARTIAL_COPY : ldr_status, true);
            }
        }
        else
        {
            const NTSTATUS status = NT_SUCCESS(peb_status) ?
                (copied == peb_size ? STATUS_NOT_FOUND : STATUS_PARTIAL_COPY) :
                peb_status;
            DBG("[-] module PEB %p read failed or loader absent: 0x%08X "
                "(%Iu/%Iu, ldr=%p)\n",
                pPeb, status, copied, peb_size, peb.Ldr);
            record_auxiliary(&summary, status, true);
        }
    }

    if (!summary.saved && !summary.partial && !summary.failed)
        record_auxiliary(&summary, STATUS_NOT_FOUND);
    return summary;
}

static ULONG image_size_from_memory(PEPROCESS process, const void* base)
{
    IMAGE_DOS_HEADER dos{};
    SIZE_T copied = 0;
    if (!NT_SUCCESS(Dumper::copy_target(process, &dos, base, sizeof(dos), &copied)) ||
        copied != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < 0 || dos.e_lfanew > PAGE_SIZE - sizeof(IMAGE_NT_HEADERS64))
        return 0;

    IMAGE_NT_HEADERS64 nt{};
    copied = 0;
    const auto address = reinterpret_cast<const UCHAR*>(base) + dos.e_lfanew;
    if (!NT_SUCCESS(Dumper::copy_target(process, &nt, address, sizeof(nt), &copied)) ||
        copied != sizeof(nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt.FileHeader.NumberOfSections == 0 ||
        nt.FileHeader.NumberOfSections > 96 ||
        nt.OptionalHeader.SizeOfImage == 0 ||
        nt.OptionalHeader.SizeOfImage > 0x80000000u ||
        nt.OptionalHeader.SizeOfHeaders > nt.OptionalHeader.SizeOfImage)
        return 0;
    return nt.OptionalHeader.SizeOfImage;
}

static AuxiliarySummary dump_unlisted_images(
    DumpContext& context, const wchar_t* root,
    ULONG_PTR* seen, ULONG* seen_count)
{
    constexpr ULONG image_region = 0x01000000;
    AuxiliarySummary summary{};
    HANDLE process = nullptr;
    NTSTATUS status = ObOpenObjectByPointer(context.process,
        OBJ_KERNEL_HANDLE, nullptr,
        PROCESS_QUERY_INFORMATION_ACCESS | PROCESS_VM_READ_ACCESS,
        *PsProcessType, KernelMode, &process);
    if (!NT_SUCCESS(status))
    {
        record_auxiliary(&summary, status);
        return summary;
    }

    const ULONG_PTR highest = reinterpret_cast<ULONG_PTR>(MmHighestUserAddress);
    for (ULONG_PTR address = 0;
         address < highest && !InterlockedCompareExchange(context.unloading, 0, 0);)
    {
        MEMORY_BASIC_INFORMATION region{};
        SIZE_T returned = 0;
        status = ZwQueryVirtualMemory(process, reinterpret_cast<void*>(address),
            MemoryBasicInformation, &region, sizeof(region), &returned);
        if (!NT_SUCCESS(status) || returned < sizeof(region))
        {
            record_auxiliary(&summary, NT_SUCCESS(status) ?
                STATUS_INFO_LENGTH_MISMATCH : status);
            break;
        }
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(region.BaseAddress);
        const ULONG_PTR next = base + region.RegionSize;
        if (!region.RegionSize || next <= address || next < base)
        {
            record_auxiliary(&summary, STATUS_DATA_ERROR);
            break;
        }
        address = next;
        if (region.State != MEM_COMMIT ||
            (region.Type != image_region && region.Type != MEM_PRIVATE) ||
            region.BaseAddress != region.AllocationBase)
            continue;
        bool known = false;
        for (ULONG i = 0; i < *seen_count; ++i)
            if (seen[i] == base) { known = true; break; }
        if (known) continue;

        const ULONG image_size = image_size_from_memory(context.process,
            region.BaseAddress);
        if (!image_size)
        {
            if (region.Type == image_region)
                record_auxiliary(&summary, STATUS_PARTIAL_COPY);
            continue;
        }
        if (*seen_count == 1024)
        {
            record_auxiliary(&summary, STATUS_BUFFER_OVERFLOW);
            break;
        }
        seen[(*seen_count)++] = base;

        wchar_t path[260]{};
        status = RtlStringCchPrintfW(path, RTL_NUMBER_OF(path),
            region.Type == image_region ?
                L"%ws\\modules\\mod_image_%p.bin" :
                L"%ws\\modules\\mod_private_pe_%p.bin",
            root, region.BaseAddress);
        if (NT_SUCCESS(status))
            status = Dumper::dump_target_range(context, path, region.BaseAddress,
                image_size, &region);
        record_auxiliary(&summary, status);
        if (status == STATUS_DISK_FULL) break;
    }
    if (InterlockedCompareExchange(context.unloading, 0, 0))
        record_auxiliary(&summary, STATUS_CANCELLED);
    ZwClose(process);
    return summary;
}

AuxiliarySummary Dumper::dump_loaded_modules(
    DumpContext& context, const wchar_t* root)
{
    constexpr ULONG max_modules = 1024;
    constexpr ULONG pool_tag = 'sMdN';
    auto* seen = static_cast<ULONG_PTR*>(ExAllocatePool2(POOL_FLAG_PAGED,
        sizeof(ULONG_PTR) * max_modules, pool_tag));
    if (!seen)
    {
        AuxiliarySummary summary{};
        record_auxiliary(&summary, STATUS_INSUFFICIENT_RESOURCES);
        return summary;
    }
    ULONG seen_count = 0;
    AuxiliarySummary summary = dump_peb_modules(context, root, seen, &seen_count);
    const AuxiliarySummary unlisted = dump_unlisted_images(
        context, root, seen, &seen_count);
    summary.saved += unlisted.saved;
    summary.partial += unlisted.partial;
    summary.failed += unlisted.failed;
    if (NT_SUCCESS(summary.first_error))
        summary.first_error = unlisted.first_error;
    ExFreePoolWithTag(seen, pool_tag);
    return summary;
}
