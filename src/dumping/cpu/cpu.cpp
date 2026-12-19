#include <ntifs.h>
#include <intrin.h>
#include "../snapshot.hpp"
#include "cpuid_walk.hpp"

#if defined(_M_AMD64)
namespace
{
struct CpuCapture
{
    SnapshotFile& file;
    ULONG owner;
    NTSTATUS status = STATUS_SUCCESS;
};

bool query(void* opaque, snapshot::u32 leaf, snapshot::u32 subleaf, snapshot::CpuId& value)
{
    auto& capture = *static_cast<CpuCapture*>(opaque);
    if (capture.file.stopped())
    {
        capture.status = STATUS_CANCELLED;
        return false;
    }
    int registers[4]{};
    __try
    {
        __cpuidex(registers, static_cast<int>(leaf), static_cast<int>(subleaf));
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        capture.status = GetExceptionCode();
        return false;
    }
    value.eax = registers[0];
    value.ebx = registers[1];
    value.ecx = registers[2];
    value.edx = registers[3];
    return true;
}

bool save(void* opaque, const snapshot::CpuId& value, snapshot::u32 flags)
{
    auto& capture = *static_cast<CpuCapture*>(opaque);
    capture.status = capture.file.record(snapshot::Kind::cpuid, capture.owner,
        0, sizeof(value), &value, sizeof(value), STATUS_SUCCESS, flags);
    return NT_SUCCESS(capture.status);
}

void save_xcr(CpuCapture& capture, ULONG index)
{
    snapshot::Xcr value{index, 0, 0};
    NTSTATUS status = STATUS_SUCCESS;
    __try { value.value = _xgetbv(index); }
    __except (EXCEPTION_EXECUTE_HANDLER) { status = GetExceptionCode(); }
    capture.file.record(snapshot::Kind::xcr, capture.owner, index,
        sizeof(value), &value, NT_SUCCESS(status) ? sizeof(value) : 0, status);
}
}
#endif

NTSTATUS dump_cpuid(DumpContext& capture, const wchar_t* root)
{
    SnapshotFile file(capture);
    NTSTATUS status = file.open(root, L"cpuid.bin", "NLCPU001", snapshot::kernel_cpu);
    if (!NT_SUCCESS(status)) return status;
#if defined(_M_AMD64)
    const ULONG count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    if (!count) return file.finish(STATUS_NOT_FOUND);
    for (ULONG i = 0; i < count && !file.stopped(); ++i)
    {
        PROCESSOR_NUMBER processor{};
        status = KeGetProcessorNumberFromIndex(i, &processor);
        if (!NT_SUCCESS(status))
        {
            file.note(status, snapshot::Kind::processor, i);
            continue;
        }
        if (processor.Number >= sizeof(KAFFINITY) * 8)
        {
            file.note(STATUS_INVALID_PARAMETER, snapshot::Kind::processor, i);
            continue;
        }
        GROUP_AFFINITY affinity{};
        affinity.Group = processor.Group;
        affinity.Mask = KAFFINITY(1) << processor.Number;
        GROUP_AFFINITY previous{};
        KeSetSystemGroupAffinityThread(&affinity, &previous);
        PROCESSOR_NUMBER current{};
        KeGetCurrentProcessorNumberEx(&current);
        const ULONG owner = (ULONG(processor.Group) << 16) | processor.Number;
        if (current.Group != processor.Group || current.Number != processor.Number)
            file.note(STATUS_RETRY, snapshot::Kind::processor, owner);
        else
        {
            file.note(STATUS_SUCCESS, snapshot::Kind::processor, owner);
            CpuCapture cpu{file, owner};
            CpuWalkResult result{};
            if (!walk_cpuid(&cpu, query, save, result))
                file.note(cpu.status, snapshot::Kind::processor, owner);
            else
            {
                if (result.flags)
                    file.record(snapshot::Kind::diagnostic, owner, 0, 0, nullptr,
                        0, result.flags & snapshot::limit_reached ?
                            STATUS_BUFFER_OVERFLOW : STATUS_NOT_SUPPORTED, result.flags);
                // xqzme: XGETBV needs OSXSAVE, XGETBV(1) also needs its CPUID bit.
                if ((result.leaf1_ecx & (3u << 26)) == (3u << 26))
                {
                    save_xcr(cpu, 0);
                    if (result.xsave1_eax & (1u << 2)) save_xcr(cpu, 1);
                }
            }
        }
        KeGetCurrentProcessorNumberEx(&current);
        if (current.Group != processor.Group || current.Number != processor.Number)
            file.note(STATUS_RETRY, snapshot::Kind::processor, owner);
        KeRevertToUserGroupAffinityThread(&previous);
    }
    if (KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) != count)
        file.note(STATUS_RETRY, snapshot::Kind::processor);
    return file.finish();
#else
    return file.finish(STATUS_NOT_SUPPORTED);
#endif
}
