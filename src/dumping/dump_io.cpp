#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntstrsafe.h>

#include "../includes.hpp"


static NTSTATUS create_directory(const wchar_t* path, ULONG disposition = FILE_OPEN_IF)
{
    UNICODE_STRING directory_path;
    RtlInitUnicodeString(&directory_path, path);
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatusBlock;
    HANDLE hDir;

    InitializeObjectAttributes(&objAttr, &directory_path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS status = ZwCreateFile(
        &hDir,
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        &objAttr,
        &ioStatusBlock,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        disposition,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0
    );

    if (NT_SUCCESS(status))
    {
        ZwClose(hDir);
    }
    return status;
}

bool Dumper::prepare_directories(
    PEPROCESS process, wchar_t* root, size_t root_chars)
{
    NTSTATUS status = create_directory(L"\\??\\C:\\dumps");
    if (!NT_SUCCESS(status))
    {
        DBG("[-] create dump directory failed: 0x%08X\n", status);
        return false;
    }

    LARGE_INTEGER time{};
    KeQuerySystemTime(&time);
    for (ULONG attempt = 0; attempt < 16; ++attempt)
    {
        status = RtlStringCchPrintfW(root, root_chars,
            L"\\??\\C:\\dumps\\run_%p_%I64X_%lu",
            PsGetProcessId(process), time.QuadPart, attempt);
        if (!NT_SUCCESS(status))
            return false;
        status = create_directory(root, FILE_CREATE);
        if (status != STATUS_OBJECT_NAME_COLLISION)
            break;
    }
    if (!NT_SUCCESS(status))
    {
        DBG("[-] create run directory %ws failed: 0x%08X\n", root, status);
        return false;
    }

    const wchar_t* subdirs[] = {
        L"modules", L"misc", L"regions"
    };
    for (const wchar_t* subdir : subdirs)
    {
        wchar_t path[180]{};
        status = RtlStringCchPrintfW(path, RTL_NUMBER_OF(path),
            L"%ws\\%ws", root, subdir);
        if (NT_SUCCESS(status)) status = create_directory(path);
        if (!NT_SUCCESS(status))
        {
            DBG("[-] create directory %ws failed: 0x%08X\n", path, status);
            return false;
        }
    }
    return true;
}

NTSTATUS Dumper::get_data_budget(size_t* budget)
{
    constexpr unsigned long long reserve = 1ull << 30;
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, L"\\??\\C:\\dumps");
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    HANDLE directory = nullptr;
    NTSTATUS status = ZwCreateFile(&directory,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &iosb,
        nullptr, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
    if (!NT_SUCCESS(status)) return status;

    FILE_FS_SIZE_INFORMATION size{};
    status = ZwQueryVolumeInformationFile(directory, &iosb,
        &size, sizeof(size), FileFsSizeInformation);
    ZwClose(directory);
    if (!NT_SUCCESS(status)) return status;

    const unsigned long long unit =
        static_cast<unsigned long long>(size.SectorsPerAllocationUnit) *
        size.BytesPerSector;
    if (size.AvailableAllocationUnits.QuadPart <= 0 || !unit)
        return STATUS_DISK_FULL;
    const auto units = static_cast<unsigned long long>(
        size.AvailableAllocationUnits.QuadPart);
    if (units > ~0ull / unit)
        return STATUS_INTEGER_OVERFLOW;
    const unsigned long long available = units * unit;
    if (available <= reserve)
        return STATUS_DISK_FULL;
    *budget = static_cast<size_t>(available - reserve);
    return STATUS_SUCCESS;
}

static bool valid_user_range(const void* source, size_t size)
{
    const auto address = reinterpret_cast<ULONG_PTR>(source);
    const auto highest = reinterpret_cast<ULONG_PTR>(MmHighestUserAddress);
    return source && size && address <= highest && size - 1 <= highest - address;
}

NTSTATUS Dumper::copy_target(
    PEPROCESS process, void* destination, const void* source,
    size_t size, size_t* bytes_copied)
{
    *bytes_copied = 0;
    if (!destination || !valid_user_range(source, size))
        return STATUS_INVALID_PARAMETER;

    KAPC_STATE apc_state{};
    KeStackAttachProcess(process, &apc_state);
    MM_COPY_ADDRESS address{};
    address.VirtualAddress = const_cast<void*>(source);
    const NTSTATUS status = MmCopyMemory(
        destination, address, size, MM_COPY_MEMORY_VIRTUAL, bytes_copied);
    KeUnstackDetachProcess(&apc_state);
    return status;
}

NTSTATUS Dumper::open_output_file(const wchar_t* name, HANDLE* file)
{
    UNICODE_STRING path;
    RtlInitUnicodeString(&path, name);
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb{};
    return ZwCreateFile(file, FILE_GENERIC_WRITE | SYNCHRONIZE,
        &attributes, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        nullptr, 0);
}

static NTSTATUS write_output(
    DumpContext* context, HANDLE file, const void* data,
    ULONG length, bool data_file = false)
{
    if (data_file && (!context || length > context->data_budget))
        return STATUS_DISK_FULL;
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = ZwWriteFile(file, nullptr, nullptr, nullptr,
        &iosb, const_cast<void*>(data), length, nullptr, nullptr);
    if (data_file)
        context->data_budget -= min(static_cast<size_t>(iosb.Information),
            static_cast<size_t>(length));
    return NT_SUCCESS(status) && iosb.Information != length ? STATUS_UNSUCCESSFUL : status;
}

NTSTATUS Dumper::write_text(HANDLE file, const char* text)
{
    size_t length = 0;
    const NTSTATUS status = RtlStringCbLengthA(text, 512, &length);
    return NT_SUCCESS(status) ? write_output(nullptr, file, text, static_cast<ULONG>(length)) : status;
}

static unsigned long long hash_bytes(
    unsigned long long hash, const UCHAR* bytes, size_t length)
{
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ bytes[i]) * 1099511628211ull;
    return hash;
}

NTSTATUS Dumper::dump_target_range(
    DumpContext& context, const wchar_t* file_name, const void* source, size_t size,
    const MEMORY_BASIC_INFORMATION* region, bool verify,
    DumpReport* output)
{
    constexpr ULONG chunk_size = 64 * 1024;
    constexpr ULONG pool_tag = 'pmaD';
    if (!valid_user_range(source, size))
        return STATUS_INVALID_PARAMETER;

    DumpReport report{};
    auto* buffer = static_cast<UCHAR*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, chunk_size, pool_tag));
    auto* second = verify ? static_cast<UCHAR*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, chunk_size, pool_tag)) : nullptr;
    if (!buffer || (verify && !second))
    {
        if (second) ExFreePoolWithTag(second, pool_tag);
        if (buffer) ExFreePoolWithTag(buffer, pool_tag);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    HANDLE file = nullptr;
    HANDLE metadata = nullptr;
    NTSTATUS status = STATUS_SUCCESS;
    char line[512]{};
    if (file_name)
    {
        wchar_t metadata_name[520]{};
        status = RtlStringCchPrintfW(metadata_name,
            RTL_NUMBER_OF(metadata_name), L"%ws.meta", file_name);
        if (NT_SUCCESS(status))
            status = Dumper::open_output_file(metadata_name, &metadata);
        if (!NT_SUCCESS(status))
        {
            DBG("[-] create metadata for %ws failed: 0x%08X\n", file_name, status);
        }
        else
        {
            status = Dumper::open_output_file(file_name, &file);
            if (!NT_SUCCESS(status))
                DBG("[-] create %ws failed: 0x%08X\n", file_name, status);
        }

        if (!NT_SUCCESS(status))
        {
            if (metadata)
            {
                if (NT_SUCCESS(RtlStringCbPrintfA(line, sizeof(line),
                    "result=0x%08X data_file_open_failed\n", status)))
                    Dumper::write_text(metadata, line);
            }
            if (file) ZwClose(file);
            if (metadata) ZwClose(metadata);
            ExFreePoolWithTag(buffer, pool_tag);
            if (second) ExFreePoolWithTag(second, pool_tag);
            return status;
        }

        LARGE_INTEGER time;
        KeQuerySystemTime(&time);
        status = RtlStringCbPrintfA(line, sizeof(line),
            "version=1 pid=%p source=%p size=%Iu utc_100ns=%I64d\n",
            PsGetProcessId(context.process), source, size, time.QuadPart);
        if (NT_SUCCESS(status)) status = Dumper::write_text(metadata, line);
        if (NT_SUCCESS(status) && region)
        {
            status = RtlStringCbPrintfA(line, sizeof(line),
                "allocation=%p state=0x%08lX protect=0x%08lX "
                "allocation_protect=0x%08lX type=0x%08lX\n",
                region->AllocationBase, region->State, region->Protect,
                region->AllocationProtect, region->Type);
            if (NT_SUCCESS(status)) status = Dumper::write_text(metadata, line);
        }
    }

    SIZE_T offset = 0;
    for (; NT_SUCCESS(status) && offset < size &&
         !InterlockedCompareExchange(context.unloading, 0, 0);)
    {
        const ULONG length = static_cast<ULONG>(
            min(static_cast<SIZE_T>(chunk_size), size - offset));
        RtlZeroMemory(buffer, length);
        const SIZE_T missing_before_chunk = report.missing;

        SIZE_T cursor = 0;
        while (cursor < length)
        {
            SIZE_T copied = 0;
            const NTSTATUS read_status = Dumper::copy_target(context.process, buffer + cursor,
                reinterpret_cast<const UCHAR*>(source) + offset + cursor,
                length - cursor, &copied);
            cursor += copied;
            if (cursor == length)
                break;

            const ULONG_PTR failed_at = reinterpret_cast<ULONG_PTR>(source) + offset + cursor;
            const SIZE_T skipped = min(static_cast<SIZE_T>(length - cursor),
                static_cast<SIZE_T>(PAGE_SIZE - (failed_at & (PAGE_SIZE - 1))));
            report.missing += skipped;
            if (metadata)
            {
                status = RtlStringCbPrintfA(line, sizeof(line),
                    "gap address=%p offset=0x%I64X length=0x%I64X status=0x%08X\n",
                    reinterpret_cast<void*>(failed_at),
                    static_cast<unsigned long long>(offset + cursor),
                    static_cast<unsigned long long>(skipped),
                    NT_SUCCESS(read_status) ? STATUS_PARTIAL_COPY : read_status);
                if (NT_SUCCESS(status)) status = Dumper::write_text(metadata, line);
                if (!NT_SUCCESS(status)) break;
            }
            cursor += skipped;
        }
        if (!NT_SUCCESS(status)) break;

        if (verify && report.missing == missing_before_chunk)
        {
            RtlZeroMemory(second, length);
            SIZE_T verified = 0;
            const NTSTATUS verify_status = Dumper::copy_target(context.process, second,
                reinterpret_cast<const UCHAR*>(source) + offset, length, &verified);
            if (verified != length || RtlCompareMemory(buffer, second, length) != length)
            {
                ++report.unstable_chunks;
                if (metadata)
                {
                    status = RtlStringCbPrintfA(line, sizeof(line),
                        "unstable address=%p offset=0x%I64X length=0x%lX "
                        "verify_copied=0x%I64X status=0x%08X\n",
                        reinterpret_cast<const UCHAR*>(source) + offset,
                        static_cast<unsigned long long>(offset), length,
                        static_cast<unsigned long long>(verified),
                        NT_SUCCESS(verify_status) && verified != length ?
                            STATUS_PARTIAL_COPY : verify_status);
                    if (NT_SUCCESS(status)) status = Dumper::write_text(metadata, line);
                    if (!NT_SUCCESS(status)) break;
                }
            }
        }
        else if (verify && metadata)
        {
            status = RtlStringCbPrintfA(line, sizeof(line),
                "verify_skipped offset=0x%I64X length=0x%lX reason=gap\n",
                static_cast<unsigned long long>(offset), length);
            if (NT_SUCCESS(status)) status = Dumper::write_text(metadata, line);
            if (!NT_SUCCESS(status)) break;
        }

        if (file)
        {
            status = write_output(&context, file, buffer, length, true);
            if (!NT_SUCCESS(status)) break;
        }
        report.fingerprint = hash_bytes(report.fingerprint, buffer, length);
        report.processed += length;
        offset += length;
    }

    if (offset < size && NT_SUCCESS(status)) status = STATUS_CANCELLED;
    if (report.missing && NT_SUCCESS(status)) status = STATUS_PARTIAL_COPY;
    if (metadata)
    {
        const NTSTATUS format_status = RtlStringCbPrintfA(line, sizeof(line),
            "result=0x%08X processed=%Iu missing=%Iu unstable_chunks=%Iu hash=0x%I64X\n",
            status, report.processed, report.missing,
            report.unstable_chunks, report.fingerprint);
        const NTSTATUS metadata_status = NT_SUCCESS(format_status) ?
            Dumper::write_text(metadata, line) : format_status;
        if (NT_SUCCESS(status) && !NT_SUCCESS(metadata_status))
            status = metadata_status;
    }

    if (metadata) ZwClose(metadata);
    if (file) ZwClose(file);
    ExFreePoolWithTag(buffer, pool_tag);
    if (second) ExFreePoolWithTag(second, pool_tag);
    if (output) *output = report;
    return status;
}
