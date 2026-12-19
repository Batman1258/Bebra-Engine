#pragma once

#include <intrin.h>

#pragma warning(push)
#pragma warning(disable: 4201)

using NL_U8 = unsigned char;
using NL_U16 = unsigned short;
using NL_U32 = unsigned int;
using NL_U64 = unsigned __int64;
using NL_I8 = signed char;
using NL_I16 = short;
using NL_I32 = int;
using NL_I64 = __int64;
using NL_PVOID = void*;
using NL_PVOID64 = unsigned __int64;
using NL_RVA = NL_U32;

struct NL_UNICODE_STRING { NL_U16 Length; NL_U16 MaximumLength; PWCH Buffer; };
struct NL_CLIENT_ID { NL_PVOID64 UniqueProcess; NL_PVOID64 UniqueThread; };
struct NL_LIST_ENTRY { NL_LIST_ENTRY* Flink; NL_LIST_ENTRY* Blink; };
struct NL_LARGE_INTEGER { union { struct { NL_U32 LowPart; NL_I32 HighPart; }; NL_I64 QuadPart; }; };
struct NL_CURDIR { NL_UNICODE_STRING DosPath; NL_PVOID64 Handle; };
struct NL_RTL_DRIVE_LETTER_CURDIR { NL_U16 Flags; NL_U16 Length; NL_U32 TimeStamp; NL_UNICODE_STRING DosPath; };

struct NL_NT_TIB64 {
    NL_PVOID64 ExceptionList; NL_PVOID64 StackBase; NL_PVOID64 StackLimit; NL_PVOID64 SubSystemTib;
    union { NL_PVOID64 FiberData; NL_U32 Version; };
    NL_PVOID64 ArbitraryUserPointer; NL_NT_TIB64* Self;
};

struct NL_TEB64 {
    NL_NT_TIB64 NtTib; NL_PVOID64 EnvironmentPointer; NL_CLIENT_ID ClientId; NL_PVOID64 ActiveRpcHandle;
    NL_PVOID64 ThreadLocalStoragePointer; NL_PVOID64 ProcessEnvironmentBlock;
    NL_U32 LastErrorValue; NL_U32 CountOfOwnedCriticalSections;
    NL_PVOID64 CsrClientThread; NL_PVOID64 Win32ThreadInfo;
    NL_U32 User32Reserved[26]; NL_U32 UserReserved[5];
    NL_PVOID64 WOW32Reserved; NL_U32 CurrentLocale; NL_U32 FpSoftwareStatusRegister;
    NL_PVOID64 ReservedForDebuggerInstrumentation[16]; NL_PVOID64 SystemReserved1[30];
};

struct NL_RTL_USER_PROCESS_PARAMETERS {
    NL_U32 MaximumLength; NL_U32 Length; NL_U32 Flags; NL_U32 DebugFlags;
    NL_PVOID64 ConsoleHandle; NL_U32 ConsoleFlags; NL_U32 _pad0;
    NL_PVOID64 StandardInput; NL_PVOID64 StandardOutput; NL_PVOID64 StandardError;
    NL_CURDIR CurrentDirectory;
    NL_UNICODE_STRING DllPath; NL_UNICODE_STRING ImagePathName; NL_UNICODE_STRING CommandLine;
    NL_PVOID64 Environment;
    NL_U32 StartingX; NL_U32 StartingY; NL_U32 CountX; NL_U32 CountY;
    NL_U32 CountCharsX; NL_U32 CountCharsY; NL_U32 FillAttribute;
    NL_U32 WindowFlags; NL_U32 ShowWindowFlags; NL_U32 _pad1;
    NL_UNICODE_STRING WindowTitle; NL_UNICODE_STRING DesktopInfo;
    NL_UNICODE_STRING ShellInfo; NL_UNICODE_STRING RuntimeData;
    NL_RTL_DRIVE_LETTER_CURDIR CurrentDirectories[32];
    NL_PVOID64 EnvironmentSize; NL_PVOID64 EnvironmentVersion; NL_PVOID64 PackageDependencyData;
    NL_U32 ProcessGroupId; NL_U32 LoaderThreads;
};

struct NL_PEB_LDR_DATA {
    NL_U32 Length; NL_U8 Initialized;
    NL_PVOID64 SsHandle;
    NL_LIST_ENTRY InLoadOrderModuleList;
    NL_LIST_ENTRY InMemoryOrderModuleList;
    NL_LIST_ENTRY InInitializationOrderModuleList;
    NL_PVOID64 EntryInProgress; NL_U8 ShutdownInProgress; NL_PVOID64 ShutdownThreadId;
};

struct NL_LDR_DATA_TABLE_ENTRY {
    NL_LIST_ENTRY InLoadOrderLinks; NL_LIST_ENTRY InMemoryOrderLinks; NL_LIST_ENTRY InInitializationOrderLinks;
    NL_PVOID64 DllBase; NL_PVOID64 EntryPoint;
    NL_U32 SizeOfImage; NL_U32 _pad0;
    NL_UNICODE_STRING FullDllName; NL_UNICODE_STRING BaseDllName;
    NL_U32 Flags; NL_U16 LoadCount; NL_U16 TlsIndex;
    union { NL_LIST_ENTRY HashLinks; struct { NL_PVOID64 SectionPointer; NL_U32 CheckSum; }; };
    union { NL_U32 TimeDateStamp; NL_PVOID64 LoadedImports; };
    NL_PVOID64 EntryPointActivationContext; NL_PVOID64 PatchInformation;
    NL_LIST_ENTRY ForwarderLinks; NL_LIST_ENTRY ServiceTagLinks; NL_LIST_ENTRY StaticLinks;
    NL_PVOID64 ContextInformation; NL_PVOID64 OriginalBase;
    NL_LARGE_INTEGER LoadTime;
};

struct NL_PEB64 {
    NL_U8 InheritedAddressSpace; NL_U8 ReadImageFileExecOptions; NL_U8 BeingDebugged; NL_U8 BitField; NL_U8 _pad0[4];
    NL_PVOID64 Mutant; NL_PVOID64 ImageBaseAddress;
    NL_PEB_LDR_DATA* Ldr;
    NL_RTL_USER_PROCESS_PARAMETERS* ProcessParameters;
    NL_PVOID64 SubSystemData; NL_PVOID64 ProcessHeap; NL_PVOID64 FastPebLock; NL_PVOID64 AtlThunkSListPtr; NL_PVOID64 IFEOKey;
    union {
        NL_U32 CrossProcessFlags;
        struct {
            NL_U32 ProcessInJob : 1; NL_U32 ProcessInitializing : 1; NL_U32 ProcessUsingVEH : 1;
            NL_U32 ProcessUsingVCH : 1; NL_U32 ProcessUsingFTH : 1; NL_U32 ProcessPreviouslyThrottled : 1;
            NL_U32 ProcessCurrentlyThrottled : 1; NL_U32 ProcessImagesHotPatched : 1; NL_U32 ReservedBits0 : 24;
        };
    };
    NL_U32 _pad1;
    union { NL_PVOID64 KernelCallbackTable; NL_PVOID64 UserSharedInfoPtr; };
    NL_U32 SystemReserved; NL_U32 AtlThunkSListPtr32;
    NL_PVOID64 ApiSetMap;
    NL_U32 TlsExpansionCounter; NL_U32 _pad2;
    NL_PVOID64 TlsBitmap; NL_U32 TlsBitmapBits[2];
    NL_PVOID64 ReadOnlySharedMemoryBase; NL_PVOID64 SharedData; NL_PVOID64 ReadOnlyStaticServerData;
    NL_PVOID64 AnsiCodePageData; NL_PVOID64 OemCodePageData; NL_PVOID64 UnicodeCaseTableData;
    NL_U32 NumberOfProcessors; NL_U32 NtGlobalFlag;
    NL_LARGE_INTEGER CriticalSectionTimeout;
    NL_PVOID64 HeapSegmentReserve; NL_PVOID64 HeapSegmentCommit;
    NL_PVOID64 HeapDeCommitTotalFreeThreshold; NL_PVOID64 HeapDeCommitFreeBlockThreshold;
    NL_U32 NumberOfHeaps; NL_U32 MaximumNumberOfHeaps;
    NL_PVOID64 ProcessHeaps; NL_PVOID64 GdiSharedHandleTable; NL_PVOID64 ProcessStarterHelper;
    NL_U32 GdiDCAttributeList; NL_U32 _pad3;
    NL_PVOID64 LoaderLock;
    NL_U32 OSMajorVersion; NL_U32 OSMinorVersion; NL_U16 OSBuildNumber; NL_U16 OSCSDVersion;
    NL_U32 OSPlatformId; NL_U32 ImageSubsystem; NL_U32 ImageSubsystemMajorVersion; NL_U32 ImageSubsystemMinorVersion; NL_U32 _pad4;
    NL_PVOID64 ActiveProcessAffinityMask;
    NL_U32 GdiHandleBuffer[60];
    NL_PVOID64 PostProcessInitRoutine; NL_PVOID64 TlsExpansionBitmap;
    NL_U32 TlsExpansionBitmapBits[32];
    NL_U32 SessionId; NL_U32 _pad5;
    NL_LARGE_INTEGER AppCompatFlags; NL_LARGE_INTEGER AppCompatFlagsUser;
    NL_PVOID64 pShimData; NL_PVOID64 AppCompatInfo;
    NL_UNICODE_STRING CSDVersion;
    NL_PVOID64 ActivationContextData; NL_PVOID64 ProcessAssemblyStorageMap;
    NL_PVOID64 SystemDefaultActivationContextData; NL_PVOID64 SystemAssemblyStorageMap;
    NL_PVOID64 MinimumStackCommit; NL_PVOID64 FlsCallback;
    NL_LIST_ENTRY FlsListHead;
    NL_PVOID64 FlsBitmap; NL_U32 FlsBitmapBits[4]; NL_U32 FlsHighIndex;
    NL_PVOID64 WerRegistrationData; NL_PVOID64 WerShipAssertPtr;
    NL_PVOID64 pUnused; NL_PVOID64 pImageHeaderHash;
    union {
        NL_U32 TracingFlags;
        struct {
            NL_U32 HeapTracingEnabled : 1; NL_U32 CritSecTracingEnabled : 1;
            NL_U32 LibLoaderTracingEnabled : 1; NL_U32 SpareTracingBits : 29;
        };
    };
    NL_U32 _pad6;
    NL_U64 CsrServerReadOnlySharedMemoryBase; NL_U64 TppWorkerpListLock;
    NL_LIST_ENTRY TppWorkerpList;
    NL_PVOID64 WaitOnAddressHashTable[128];
    NL_PVOID64 TelemetryCoverageHeader;
    NL_U32 CloudFileFlags;
};

using NL_TEB = NL_TEB64;
using PNL_TEB = NL_TEB64*;
using NL_PEB = NL_PEB64;
using PNL_PEB = NL_PEB64*;

using PNL_UNICODE_STRING = NL_UNICODE_STRING*;
using PNL_CLIENT_ID = NL_CLIENT_ID*;
using PNL_LIST_ENTRY = NL_LIST_ENTRY*;
using PNL_NT_TIB64 = NL_NT_TIB64*;
using PNL_TEB64 = NL_TEB64*;
using PNL_RTL_USER_PROCESS_PARAMETERS = NL_RTL_USER_PROCESS_PARAMETERS*;
using PNL_PEB_LDR_DATA = NL_PEB_LDR_DATA*;
using PNL_LDR_DATA_TABLE_ENTRY = NL_LDR_DATA_TABLE_ENTRY*;
using PNL_PEB64 = NL_PEB64*;

#pragma warning(pop)

static_assert(FIELD_OFFSET(NL_PEB64, Ldr) == 0x18);
static_assert(FIELD_OFFSET(NL_PEB64, ProcessParameters) == 0x20);
static_assert(FIELD_OFFSET(NL_PEB64, ApiSetMap) == 0x68);
static_assert(FIELD_OFFSET(NL_PEB64, NumberOfHeaps) == 0xE8);
static_assert(FIELD_OFFSET(NL_PEB64, ProcessHeaps) == 0xF0);
static_assert(FIELD_OFFSET(NL_TEB64, ClientId) == 0x40);
static_assert(FIELD_OFFSET(NL_TEB64, ProcessEnvironmentBlock) == 0x60);
static_assert(FIELD_OFFSET(NL_TEB64, CsrClientThread) == 0x70);

static_assert(FIELD_OFFSET(NL_RTL_USER_PROCESS_PARAMETERS, Environment) == 0x80);
static_assert(FIELD_OFFSET(NL_RTL_USER_PROCESS_PARAMETERS, EnvironmentSize) == 0x3F0);
