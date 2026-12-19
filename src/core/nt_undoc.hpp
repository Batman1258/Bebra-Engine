#ifndef NT_UNDOC_HPP
#define NT_UNDOC_HPP

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE                  (0x0001)
#endif

#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD               (0x0002)
#endif

#ifndef PROCESS_SET_SESSIONID
#define PROCESS_SET_SESSIONID               (0x0004)
#endif

#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION                (0x0008)
#endif

#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ                     (0x0010)
#endif

#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE                    (0x0020)
#endif

#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE                  (0x0040)
#endif

#ifndef PROCESS_CREATE_PROCESS
#define PROCESS_CREATE_PROCESS              (0x0080)
#endif

#ifndef PROCESS_SET_QUOTA
#define PROCESS_SET_QUOTA                   (0x0100)
#endif

#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION             (0x0200)
#endif

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION           (0x0400)
#endif

#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME              (0x0800)
#endif

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION   (0x1000)
#endif

#ifndef PROCESS_SET_LIMITED_INFORMATION
#define PROCESS_SET_LIMITED_INFORMATION     (0x2000)
#endif

#ifndef PROCESS_QUERY_INFORMATION_ACCESS
#define PROCESS_QUERY_INFORMATION_ACCESS    PROCESS_QUERY_INFORMATION
#endif

#ifndef PROCESS_VM_READ_ACCESS
#define PROCESS_VM_READ_ACCESS              PROCESS_VM_READ
#endif

#ifndef THREAD_TERMINATE
#define THREAD_TERMINATE                    (0x0001)
#endif

#ifndef THREAD_SUSPEND_RESUME
#define THREAD_SUSPEND_RESUME               (0x0002)
#endif

#ifndef THREAD_GET_CONTEXT
#define THREAD_GET_CONTEXT                  (0x0008)
#endif

#ifndef THREAD_SET_CONTEXT
#define THREAD_SET_CONTEXT                  (0x0010)
#endif

#ifndef THREAD_QUERY_INFORMATION
#define THREAD_QUERY_INFORMATION            (0x0040)
#endif

#ifndef THREAD_SET_INFORMATION
#define THREAD_SET_INFORMATION              (0x0020)
#endif

#ifndef THREAD_SET_THREAD_TOKEN
#define THREAD_SET_THREAD_TOKEN             (0x0080)
#endif

#ifndef THREAD_IMPERSONATE
#define THREAD_IMPERSONATE                  (0x0100)
#endif

#ifndef THREAD_DIRECT_IMPERSONATION
#define THREAD_DIRECT_IMPERSONATION         (0x0200)
#endif

#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION    (0x0800)
#endif

#ifndef THREAD_SET_LIMITED_INFORMATION
#define THREAD_SET_LIMITED_INFORMATION      (0x1000)
#endif

#ifndef THREAD_QUERY_INFORMATION_ACCESS
#define THREAD_QUERY_INFORMATION_ACCESS     THREAD_QUERY_INFORMATION
#endif

extern "C" {
    NTSYSAPI PCHAR NTAPI PsGetProcessImageFileName(
        PEPROCESS Process
    );

    NTSYSAPI NTSTATUS NTAPI PsLookupThreadByThreadId(
        HANDLE ThreadId,
        PETHREAD* Thread
    );

    NTSYSAPI NTSTATUS NTAPI PsLookupProcessByProcessId(
        HANDLE ProcessId,
        PEPROCESS* Process
    );

    NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(
        HANDLE ThreadHandle,
        THREADINFOCLASS ThreadInformationClass,
        PVOID ThreadInformation,
        ULONG ThreadInformationLength,
        PULONG ReturnLength
    );

    NTSYSAPI PPEB NTAPI PsGetProcessPeb(
        PEPROCESS Process
    );
}

#endif // NT_UNDOC_HPP