#pragma once

#define NO_LEGACY_NAMES
#include <ntifs.h>
#include <ntddk.h>
#include <ntimage.h>
#include <ntstrsafe.h>

#include "../types/nl_types.hpp"

typedef NTSTATUS(NTAPI* PZWCREATETHREADEX)(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID StartRoutine,
    PVOID Argument,
    ULONG CreateFlags,
    SIZE_T ZeroBits,
    SIZE_T StackSize,
    SIZE_T MaximumStackSize,
    PVOID AttributeList
);

namespace dll {
    PVOID get_user_module_base(IN PEPROCESS process, IN PUNICODE_STRING module_name);
    PVOID get_export_address(PVOID module_base, const char* function_name);
    NTSTATUS inject(PEPROCESS process, PCWSTR dll_path);
}