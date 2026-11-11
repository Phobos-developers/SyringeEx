#pragma once
#define WIN32_LEAN_AND_MEAN
//      WIN32_FAT_AND_STUPID

#include "CRC32.h"
#include "PortableExecutable.h"
#include "Log.h"

#include <cstddef>
#include <cstring>
#include <iostream>
#include <map>
#include <optional>
#include <ranges>
#include <string_view>
#include <unordered_map>

#include <windows.h>

#pragma warning(push, 0)
#include <Zydis/Decoder.h>
#include <Zydis/DecoderTypes.h>
#include <Zydis/Encoder.h>
#include <Zydis/Utils.h>
#pragma warning(pop)

using std::operator""sv;

class SyringeDebugger
{
    static constexpr size_t MaxNameLength = 0x100u;

    static constexpr BYTE INIT = 0x00;
    static constexpr BYTE INT3 = 0xCC; // trap to debugger interrupt opcode.
    static constexpr BYTE NOP = 0x90;

    static constexpr std::string_view INCLUDE_FLAG = "-i=";
    static constexpr std::string_view DETACH_FLAG = "--detach";
    static constexpr std::string_view NODETACH_FLAG = "--nodetach";
    static constexpr std::string_view NOWAIT_FLAG = "--nowait";
    static constexpr std::string_view HANDSHAKES_FLAG = "--handshakes";

public:
    SyringeDebugger(std::string_view filename, std::vector<std::string> flags = {})
        : exe(filename)
    {
        for (auto const& flag : flags)
        {
            std::string_view const flagView = flag;

            // parse all -i=filename_to_inject from flags
            if (auto const includePos = flagView.find(INCLUDE_FLAG);
                includePos != std::string_view::npos)
            {
                dlls.emplace_back(
                    flagView.begin() + includePos + INCLUDE_FLAG.size(), flagView.end());
            }
            else if (flagView.find(DETACH_FLAG) != std::string_view::npos)
            {
                bDetachWhenDone = true;
            }
            else if (flagView.find(NODETACH_FLAG) != std::string_view::npos)
            {
                bDetachWhenDone = false;
            }
            else if (flagView.find(NOWAIT_FLAG) != std::string_view::npos)
            {
                bWaitForProcessEnd = false;
            }
            else if (flagView.find(HANDSHAKES_FLAG) != std::string_view::npos)
            {
                bHandshakes = true;
            }
            else
            {
                Log::WriteLine(__FUNCTION__ ": Unknown flag \"%.*s\", skipping.", printable(flagView));
            }
        }

        if (dlls.empty())
        {
            bAutoScanDLLs = true;
            dlls.emplace_back("*.dll");
        }

        RetrieveInfo();
    }

    // debugger
    void Run(std::string_view arguments);
    DWORD HandleException(DEBUG_EVENT const& dbgEvent);

    // breakpoints
    bool SetBP(void* address);
    void RemoveBP(LPVOID address, bool restoreOpcode);

    // memory
    VirtualMemoryHandle AllocMem(void* address, size_t size);
    void MakeExecutable(VirtualMemoryHandle const& memory, size_t size);
    bool PatchMem(void* address, void const* buffer, DWORD size);
    bool PatchCode(void* address, void const* buffer, DWORD size);
    bool ReadMem(void const* address, void* buffer, DWORD size);

    // syringe
    void FindDLLs();

private:
    void RetrieveInfo();
    void DebugProcess(std::string_view arguments);

    // helper Functions
    static DWORD __fastcall RelativeOffset(void const* from, void const* to);

#ifdef SYRINGE_TESTING
public:
#endif
    static std::vector<BYTE> RebuildInstructions(
        BYTE const* bytes, size_t size, DWORD originalAddr, DWORD newAddr,
        std::string_view hookLibraries = {});
#ifdef SYRINGE_TESTING
private:
#endif

    template <typename T>
    static void ApplyPatch(void* ptr, T&& data) noexcept
    {
        std::memcpy(ptr, &data, sizeof(data));
    }

    // thread info
    struct ThreadInfo
    {
        ThreadInfo() = default;

        ThreadInfo(HANDLE hThread) noexcept
            : Thread{ hThread }
        {
        }

        ThreadHandle Thread;
        LPVOID lastBP{ nullptr };
    };

    std::map<DWORD, ThreadInfo> Threads;

    // process info
    PROCESS_INFORMATION pInfo;
    HANDLE workingHandle { nullptr };

    // flags
    bool bEntryBP{ true };

    // breakpoints
    struct Hook
    {
        char lib[MaxNameLength];
        char proc[MaxNameLength];
        void* proc_address;

        size_t num_overridden;
    };

    struct BreakpointInfo
    {
        BYTE original_opcode{ 0x0u };
        std::vector<Hook> hooks;
    };

    std::map<void*, BreakpointInfo> Breakpoints;

    std::vector<Hook*> v_AllHooks;

    // caller code for every hook, in one allocation in the target
    VirtualMemoryHandle pCallerCode;

    // patch sites closer together than this are read and written in one go
    static constexpr size_t MaxPatchGap = 0x1000u;

    struct PEExport
    {
        DWORD RVA;
        bool Forwarded;
    };

    // a DLL that hooks live in, and the module the target loaded for it
    struct HookLibrary
    {
        std::string name;
        std::unordered_map<std::string, PEExport> exports;
        void* module{ nullptr };
    };

    std::vector<HookLibrary> v_Libraries;

    // one LoadLibrary/GetProcAddress call run in the target per breakpoint round trip;
    // without hook or flag it only loads the library and records its module
    struct FeatureFlagEntry;
    struct LoaderCall
    {
        size_t library;
        std::string proc;
        Hook* hook{ nullptr };
        FeatureFlagEntry const* flag{ nullptr };
    };

    std::vector<LoaderCall> v_LoaderCalls;
    size_t loaderNext{ 0 };
    bool bLoaderStarted{ false };
    bool bExportsResolved{ false };

    void StartLoaderCall(LoaderCall const& call);
    void FinishLoaderCall(LoaderCall const& call);
    void ResolveFromExports();
    bool ReadModuleExports(HookLibrary& library);
    void ApplyFeatureFlag(FeatureFlagEntry const& flag, void* address);

    // feature flags
    static constexpr std::string_view FeatureFlagNames[] = {
        "ESPModification",
        "ZFPreservation",
        "ReladdrInstructionFixup",
    };

    struct FeatureFlagEntry
    {
        char lib[MaxNameLength];
        char symbol[MaxNameLength];
    };

    std::vector<FeatureFlagEntry> v_FeatureFlags;

    // syringe
    std::string exe;
    std::vector<std::string> dlls{};
    void* pcEntryPoint{ nullptr };
    void* pImLoadLibrary{ nullptr };
    void* pImGetProcAddress{ nullptr };
    VirtualMemoryHandle pLoaderCode;
    VirtualMemoryHandle pExchangeData;
    DWORD dwTimeStamp{ 0u };
    DWORD dwExeSize{ 0u };
    DWORD dwExeCRC{ 0u };

    bool bDetachWhenDone{ false };
    bool bWaitForProcessEnd{ true };
    bool bHandshakes{ false };
    bool bAutoScanDLLs{ false };

    bool bDLLsLoaded{ false };
    bool bHooksCreated{ false };

    bool bAVLogged{ false };

    struct ExchangeData
    {
        void* ModuleBase;
        void* ProcAddress;
        char LibName[MaxNameLength];
        char ProcName[MaxNameLength];
    };

    ExchangeData* GetData() const noexcept
    {
        return reinterpret_cast<ExchangeData*>(pExchangeData.get());
    };

    BYTE* GetLoaderCode() const noexcept
    {
        return pLoaderCode.get();
    };

    struct HookBuffer
    {
        std::map<void*, std::vector<Hook>> hooks;
        CRC32 checksum;
        size_t count{ 0 };

        void add(void* const eip, Hook const& hook)
        {
            auto& h = hooks[eip];
            h.push_back(hook);

            checksum.compute(&eip, sizeof(eip));
            checksum.compute(&hook.num_overridden, sizeof(hook.num_overridden));
            count++;
        }

        void add(
            void* const eip, std::string_view const filename,
            std::string_view const proc, size_t const num_overridden)
        {
            Hook hook;
            hook.lib[filename.copy(hook.lib, std::size(hook.lib) - 1)] = '\0';
            hook.proc[proc.copy(hook.proc, std::size(hook.proc) - 1)] = '\0';
            hook.proc_address = nullptr;
            hook.num_overridden = num_overridden;

            add(eip, hook);
        }
    };

    bool ParseInjFileHooks(std::string_view lib, HookBuffer& hooks);
    bool CanHostDLL(PortableExecutable const& DLL, IMAGE_SECTION_HEADER const& hosts) const;
    bool ParseHooksSection(PortableExecutable const& DLL, IMAGE_SECTION_HEADER const& hooks, HookBuffer& buffer);
    std::optional<bool> Handshake(char const* lib, int hooks, unsigned int crc);
};

// disable "structures padded due to alignment specifier"
#pragma warning(push)
#pragma warning(disable : 4324)
struct alignas(16) hookdecl
{
    unsigned int hookAddr;
    unsigned int hookSize;
    DWORD hookNamePtr;
};

struct alignas(16) hostdecl
{
    unsigned int hostChecksum;
    DWORD hostNamePtr;
};

static_assert(sizeof(hookdecl) == 16);
static_assert(sizeof(hostdecl) == 16);
#pragma warning(pop)

struct SyringeHandshakeInfo
{
    int cbSize;
    int num_hooks;
    unsigned int checksum;
    DWORD exeFilesize;
    DWORD exeTimestamp;
    unsigned int exeCRC;
    int cchMessage;
    char* Message;
};

using SYRINGEHANDSHAKEFUNC = HRESULT(__cdecl*)(SyringeHandshakeInfo*);
