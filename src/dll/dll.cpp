#include "dll.hpp"
#include <ntimage.h>
#include <ntstrsafe.h>

#include <aux_klib.h>

#pragma comment(lib, "aux_klib.lib")
#pragma comment(linker, "/NODEFAULTLIB:LIBCMTD.lib")

#include "../core/nt_undoc.hpp"
#include "../logging/logger.hpp"

extern "C" PIMAGE_NT_HEADERS NTAPI RtlImageNtHeader(PVOID BaseAddress);
extern PVOID GetKernelModuleBase(const char* ModuleName);
extern PVOID ScanPattern(PVOID Base, SIZE_T Size, const char* Pattern, const char* Mask);

namespace dll {
    static PZWCREATETHREADEX g_zw_create_thread_ex_cached = nullptr;

    static PZWCREATETHREADEX get_zw_create_thread_ex() {
        if (g_zw_create_thread_ex_cached) return g_zw_create_thread_ex_cached;

        PVOID kernel_base = GetKernelModuleBase("ntoskrnl.exe");
        if (!kernel_base) return nullptr;

        PIMAGE_NT_HEADERS nt_headers = RtlImageNtHeader(kernel_base);
        if (!nt_headers) return nullptr;

        const char pattern[] = "\x48\x8B\xC4\xFA\x48\x83\xEC\x10\x50\x9C\x6A\x10\x48\x8D\x05\x00\x00\x00\x00\x50\xB8\xC9\x00\x00\x00";
        const char mask[] = "xxxxxxxxxxxxxxx????xxxxxx";

        PVOID match = ScanPattern(kernel_base, nt_headers->OptionalHeader.SizeOfImage, pattern, mask);
        if (!match) return nullptr;

        if (InterlockedCompareExchangePointer((PVOID*)&g_zw_create_thread_ex_cached, match, nullptr) != nullptr)
            return g_zw_create_thread_ex_cached;

        return (PZWCREATETHREADEX)match;
    }

    PVOID get_user_module_base(IN PEPROCESS process, IN PUNICODE_STRING module_name)
    {
        if (!process) return NULL;

        __try
        {
            PNL_PEB peb = (PNL_PEB)PsGetProcessPeb((PEPROCESS)process);
            if (!peb || !peb->Ldr) return NULL;

            LARGE_INTEGER timeout = { 0 };
            timeout.QuadPart = -250ll * 10 * 1000;
            for (INT i = 0; !peb->Ldr && i < 10; i++)
                KeDelayExecutionThread(KernelMode, TRUE, &timeout);

            if (!peb->Ldr) return NULL;

            PNL_LIST_ENTRY list_entry = peb->Ldr->InLoadOrderModuleList.Flink;
            while (list_entry != &peb->Ldr->InLoadOrderModuleList)
            {
                PNL_LDR_DATA_TABLE_ENTRY entry = CONTAINING_RECORD(list_entry, NL_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);

                UNICODE_STRING entry_name;
                entry_name.Length = entry->BaseDllName.Length;
                entry_name.MaximumLength = entry->BaseDllName.MaximumLength;
                entry_name.Buffer = entry->BaseDllName.Buffer;

                if (RtlCompareUnicodeString(&entry_name, module_name, TRUE) == 0)
                {
                    return (PVOID)entry->DllBase;
                }

                list_entry = list_entry->Flink;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}

        return NULL;
    }

    PVOID get_export_address(PVOID module_base, const char* function_name)
    {
        PIMAGE_DOS_HEADER dos_header = (PIMAGE_DOS_HEADER)module_base;
        if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

        PIMAGE_NT_HEADERS nt_headers = (PIMAGE_NT_HEADERS)((PUCHAR)module_base + dos_header->e_lfanew);
        if (nt_headers->Signature != IMAGE_NT_SIGNATURE) return NULL;

        IMAGE_DATA_DIRECTORY export_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (export_dir.VirtualAddress == 0) return NULL;

        PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)module_base + export_dir.VirtualAddress);
        PULONG name_rvas = (PULONG)((PUCHAR)module_base + exports->AddressOfNames);
        PUSHORT ordinals = (PUSHORT)((PUCHAR)module_base + exports->AddressOfNameOrdinals);
        PULONG functions = (PULONG)((PUCHAR)module_base + exports->AddressOfFunctions);

        for (ULONG i = 0; i < exports->NumberOfNames; i++)
        {
            const char* name = (const char*)((PUCHAR)module_base + name_rvas[i]);

            size_t name_len = 0;
            RtlStringCchLengthA(name, 256, &name_len);
            if (name_len == strlen(function_name) && RtlEqualMemory(name, function_name, name_len))
            {
                USHORT ordinal = ordinals[i];
                ULONG func_rva = functions[ordinal];
                return (PVOID)((PUCHAR)module_base + func_rva);
            }
        }
        return NULL;
    }

    NTSTATUS inject(PEPROCESS process, PCWSTR dll_path)
    {
        NTSTATUS status = STATUS_SUCCESS;
        HANDLE process_handle = NULL;
        HANDLE thread_handle = NULL;
        PVOID remote_buffer = NULL;
        KAPC_STATE apc_state;
        UNICODE_STRING kernel32_name;
        PVOID kernel32_base = NULL;
        PVOID load_library_w = NULL;
        PZWCREATETHREADEX zw_create_thread_ex = NULL;

        size_t dll_path_len = 0;
        RtlStringCchLengthW(dll_path, 32767, &dll_path_len);
        SIZE_T path_size = (dll_path_len + 1) * sizeof(WCHAR);

        DBG("[~] DLL: %ws\n", dll_path);

        status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL, PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, &process_handle);
        if (!NT_SUCCESS(status)) {
            DBG("[-] DLL: ObOpenObjectByPointer failed: 0x%08X\n", status);
            return status;
        }

        KeStackAttachProcess((PRKPROCESS)process, &apc_state);

        status = ZwAllocateVirtualMemory(NtCurrentProcess(), &remote_buffer, 0, &path_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!NT_SUCCESS(status)) {
            DBG("[-] DLL: ZwAllocateVirtualMemory failed: 0x%08X\n", status);
            KeUnstackDetachProcess(&apc_state);
            goto cleanup;
        }

        RtlCopyMemory(remote_buffer, dll_path, path_size);

        RtlInitUnicodeString(&kernel32_name, L"kernel32.dll");
        kernel32_base = get_user_module_base(process, &kernel32_name);

        if (!kernel32_base) {
            DBG("[-] DLL: failed to find kernel32.dll base!\n");
        }
        else {
            load_library_w = get_export_address(kernel32_base, "LoadLibraryW");
            if (!load_library_w) {
                DBG("[-] DLL: failed to find LoadLibraryW\n");
            }
        }

        KeUnstackDetachProcess(&apc_state);

        if (!load_library_w) {
            status = STATUS_NOT_FOUND;
            goto cleanup;
        }
        DBG("[+] DLL: LoadLibraryW @ %p\n", load_library_w);

        zw_create_thread_ex = get_zw_create_thread_ex();

        if (!zw_create_thread_ex) {
            DBG("[-] DLL: ZwCreateThreadEx pattern not found\n");
            status = STATUS_PROCEDURE_NOT_FOUND;
            goto cleanup;
        }
        DBG("[+] DLL: ZwCreateThreadEx @ %p\n", zw_create_thread_ex);

        status = zw_create_thread_ex(
            &thread_handle,
            THREAD_ALL_ACCESS,
            NULL,
            process_handle,
            load_library_w,
            remote_buffer,
            0x00000004, // THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
            0,
            0,
            0,
            NULL
        );

        if (NT_SUCCESS(status)) {
            DBG("[+] DLL: thread created successfully\n");
            LARGE_INTEGER delay;
            delay.QuadPart = -10000000LL;
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
        else {
            DBG("[-] DLL: ZwCreateThreadEx failed: 0x%08X\n", status);
        }

    cleanup:
        if (thread_handle) ZwClose(thread_handle);
        if (process_handle) ZwClose(process_handle);

        return status;
    }

} // namespace dll