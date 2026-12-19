#ifndef CTX_HPP
#define CTX_HPP

enum class DumpState : LONG {
    Idle = 0,
    Running = 1,
    Complete = 2,
    Failed = 3,
    Partial = 4
};

struct DriverContext {
    PDRIVER_OBJECT g_DriverObject{ };
    static constexpr const char* target_name = "cs2.exe";

    volatile LONG     pid{ 0 };
    volatile LONGLONG target_generation{ 0 };

    volatile LONG dump_state{ static_cast<LONG>(DumpState::Idle) };
    volatile LONG is_unloading{ 0 };

    bool thread_notify_registered{ false };
    bool process_notify_registered{ false };

    KSPIN_LOCK pending_lock{ };
    LIST_ENTRY pending_list{ };
    KEVENT     pending_event{ };
    ULONG      pending_count{ 0 };
    HANDLE     worker_handle{ nullptr };
};

inline DriverContext g_ctx{};

#endif // CTX_HPP