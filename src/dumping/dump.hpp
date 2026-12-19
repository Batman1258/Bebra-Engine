#ifndef DUMP_HPP
#define DUMP_HPP

inline constexpr unsigned long long DUMP_DEFAULT_FNV_OFFSET = 14695981039346656037ULL;

enum class DumpResult : LONG {
    Failed = 0,
    Partial = 1,
    Complete = 2
};

struct DumpContext {
    PEPROCESS      process{ nullptr };
    volatile LONG* unloading{ nullptr };
    size_t         data_budget{ 0 };
};

struct DumpReport {
    SIZE_T             processed{ 0 };
    SIZE_T             missing{ 0 };
    SIZE_T             unstable_chunks{ 0 };
    unsigned long long fingerprint{ DUMP_DEFAULT_FNV_OFFSET };
};

struct AuxiliarySummary {
    ULONG    saved{ 0 };
    ULONG    partial{ 0 };
    ULONG    failed{ 0 };
    NTSTATUS first_error{ STATUS_SUCCESS };
};

struct MinidumpSummary {
    NTSTATUS           status{ STATUS_NOT_SUPPORTED };
    ULONG              threads{ 0 };
    ULONG              thread_contexts{ 0 };
    ULONG              thread_stacks{ 0 };
    ULONG              modules{ 0 };
    ULONG              regions{ 0 };
    ULONG              ranges{ 0 };
    ULONG              unreadable_pages{ 0 };
    unsigned long long unreadable_bytes{ 0 };
    unsigned long long failure_log_bytes{ 0 };
    unsigned long long bytes{ 0 };
};

struct Dumper {
    Dumper() = delete;

    static bool       is_rwx_region(const MEMORY_BASIC_INFORMATION& region);
    static DumpResult capture_process(PEPROCESS process, PETHREAD target_thread, volatile LONG* unloading);

    static bool     prepare_directories(PEPROCESS process, wchar_t* root, size_t root_chars);
    static NTSTATUS get_data_budget(size_t* budget);
    static NTSTATUS open_output_file(const wchar_t* name, HANDLE* file);
    static NTSTATUS write_text(HANDLE file, const char* text);
    static NTSTATUS copy_target(PEPROCESS process, void* destination, const void* source, size_t size, size_t* bytes_copied);
    static NTSTATUS dump_target_range(
        DumpContext& context,
        const wchar_t* file_name,
        const void* source,
        size_t                          size,
        const MEMORY_BASIC_INFORMATION* region = nullptr,
        bool                            verify = false,
        DumpReport* output = nullptr
    );

    static AuxiliarySummary dump_loaded_modules(DumpContext& context, const wchar_t* root);

    static MinidumpSummary dump_process_minidump(DumpContext& context, const wchar_t* root);
};

using dumper = Dumper;

#endif // DUMP_HPP