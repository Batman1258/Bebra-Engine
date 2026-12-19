#define NTSTRSAFE_LIB
#include <ntifs.h>
#include <ntstrsafe.h>

#include "../includes.hpp"

#ifndef DBG_TAG
#define DBG_TAG DPFLTR_IHVDRIVER_ID
#endif

#ifndef DBG_LVL
#define DBG_LVL DPFLTR_ERROR_LEVEL
#endif

#define LOG_FILE_PATH       L"\\??\\C:\\driver.log"
#define LOG_MESSAGE_SIZE    512
#define LOG_QUEUE_CAPACITY  1024
#define LOG_POOL_TAG        'gOLk'

struct log_entry {
    char text[LOG_MESSAGE_SIZE];
};

struct log_context {
    log_entry* queue;
    ULONG         head;
    ULONG         tail;
    ULONG         count;
    KSPIN_LOCK    lock;
    KEVENT        event;
    HANDLE        thread_handle;
    volatile LONG running;
    volatile LONG dropped;
};

static log_context g_logger{};

static bool log_queue_push(const char* text) {
    KIRQL irql;
    KeAcquireSpinLock(&g_logger.lock, &irql);

    if (g_logger.count >= LOG_QUEUE_CAPACITY) {
        InterlockedIncrement(&g_logger.dropped);
        KeReleaseSpinLock(&g_logger.lock, irql);
        return false;
    }

    RtlStringCbCopyA(g_logger.queue[g_logger.tail].text, LOG_MESSAGE_SIZE, text);
    g_logger.tail = (g_logger.tail + 1) % LOG_QUEUE_CAPACITY;
    ++g_logger.count;

    KeReleaseSpinLock(&g_logger.lock, irql);
    KeSetEvent(&g_logger.event, IO_NO_INCREMENT, FALSE);
    return true;
}

static bool log_queue_pop(log_entry* out_entry) {
    KIRQL irql;
    KeAcquireSpinLock(&g_logger.lock, &irql);

    if (g_logger.count == 0) {
        KeReleaseSpinLock(&g_logger.lock, irql);
        return false;
    }

    *out_entry = g_logger.queue[g_logger.head];
    g_logger.head = (g_logger.head + 1) % LOG_QUEUE_CAPACITY;
    --g_logger.count;

    KeReleaseSpinLock(&g_logger.lock, irql);
    return true;
}

static HANDLE log_open_file() {
    UNICODE_STRING file_path;
    RtlInitUnicodeString(&file_path, LOG_FILE_PATH);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &file_path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    IO_STATUS_BLOCK iosb{};
    HANDLE file_handle = NULL;

    NTSTATUS status = ZwCreateFile(
        &file_handle,
        FILE_APPEND_DATA | SYNCHRONIZE,
        &oa,
        &iosb,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        NULL,
        0
    );

    return NT_SUCCESS(status) ? file_handle : NULL;
}

static void log_write_entry(HANDLE file, log_entry* entry) {
    SIZE_T len = 0;
    if (!NT_SUCCESS(RtlStringCbLengthA(entry->text, sizeof(entry->text), &len)) || len == 0) {
        return;
    }

    IO_STATUS_BLOCK iosb{};
    ZwWriteFile(file, NULL, NULL, NULL, &iosb, entry->text, static_cast<ULONG>(len), NULL, NULL);
}

static void log_worker(void*) {
    HANDLE file = log_open_file();
    log_entry entry{};

    while (InterlockedCompareExchange(&g_logger.running, TRUE, TRUE)) {
        KeWaitForSingleObject(&g_logger.event, Executive, KernelMode, FALSE, NULL);

        while (log_queue_pop(&entry)) {
            if (file) {
                log_write_entry(file, &entry);
            }
            else {
                DbgPrintEx(DBG_TAG, DPFLTR_INFO_LEVEL, "%s", entry.text);
            }
        }
    }

    while (log_queue_pop(&entry)) {
        if (file) {
            log_write_entry(file, &entry);
        }
    }

    LONG dropped = InterlockedExchange(&g_logger.dropped, 0);
    if (dropped > 0 && file) {
        RtlStringCbPrintfA(entry.text, sizeof(entry.text), "[logger] dropped %ld messages due to overflow\r\n", dropped);
        log_write_entry(file, &entry);
    }

    if (file) {
        ZwClose(file);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS log_manager::init() {
    RtlZeroMemory(&g_logger, sizeof(g_logger));

    g_logger.queue = static_cast<log_entry*>(ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(log_entry) * LOG_QUEUE_CAPACITY, LOG_POOL_TAG));
    if (!g_logger.queue) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    KeInitializeSpinLock(&g_logger.lock);
    KeInitializeEvent(&g_logger.event, SynchronizationEvent, FALSE);
    g_logger.running = TRUE;

    NTSTATUS status = PsCreateSystemThread(
        &g_logger.thread_handle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        log_worker,
        NULL
    );

    if (!NT_SUCCESS(status)) {
        g_logger.running = FALSE;
        ExFreePoolWithTag(g_logger.queue, LOG_POOL_TAG);
        g_logger.queue = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}

void log_manager::write(_In_z_ _Printf_format_string_ const char* format, ...) {
    if (!g_logger.running || !g_logger.queue) {
        return;
    }

    char buffer[LOG_MESSAGE_SIZE];

    LARGE_INTEGER sys_time, local_time;
    TIME_FIELDS tf;
    KeQuerySystemTime(&sys_time);
    ExSystemTimeToLocalTime(&sys_time, &local_time);
    RtlTimeToTimeFields(&local_time, &tf);

    size_t remaining = 0;
    const NTSTATUS status = RtlStringCbPrintfExA(
        buffer,
        sizeof(buffer),
        NULL,
        &remaining,
        0,
        "[%02hu:%02hu:%02hu.%03hu] ",
        tf.Hour,
        tf.Minute,
        tf.Second,
        tf.Milliseconds
    );
    if (!NT_SUCCESS(status)) return;

    const size_t offset = sizeof(buffer) - remaining;
    va_list args;
    va_start(args, format);
    RtlStringCbVPrintfA(buffer + offset, remaining, format, args);
    va_end(args);

    if (!log_queue_push(buffer)) {
        DbgPrintEx(DBG_TAG, DPFLTR_INFO_LEVEL, "%s", buffer);
    }
}

void log_manager::shutdown() {
    if (!InterlockedExchange(&g_logger.running, FALSE)) {
        return;
    }

    KeSetEvent(&g_logger.event, IO_NO_INCREMENT, FALSE);

    if (g_logger.thread_handle) {
        ZwWaitForSingleObject(g_logger.thread_handle, FALSE, NULL);
        ZwClose(g_logger.thread_handle);
        g_logger.thread_handle = NULL;
    }

    if (g_logger.queue) {
        ExFreePoolWithTag(g_logger.queue, LOG_POOL_TAG);
        g_logger.queue = NULL;
    }
}
