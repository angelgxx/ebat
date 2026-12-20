#define RESOLVER_EXPORTS
#include "resolver.h"

typedef struct _MY_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef struct _MY_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} MY_PEB_LDR_DATA;

typedef struct _MY_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    MY_UNICODE_STRING FullDllName;
    MY_UNICODE_STRING BaseDllName;
} MY_LDR_DATA_TABLE_ENTRY;

typedef struct _MY_PEB {
    BYTE Reserved1[2];
    BYTE BeingDebugged;
    BYTE Reserved2[1];
    PVOID Reserved3[2];
    PVOID Ldr;
    PVOID ProcessParameters;
} MY_PEB;

static DWORD HashString(const char* str) {
    DWORD hash = 5381;
    int c;
    while ((c = *str++)) {
        if (c >= 'A' && c <= 'Z') c += 32;
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

static DWORD HashWString(const wchar_t* str) {
    DWORD hash = 5381;
    int c;
    while ((c = *str++)) {
        if (c >= L'A' && c <= L'Z') c += 32;
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

PVOID GetModuleBaseByHash(DWORD moduleHash, bool searchFullPath) {
    MY_PEB* peb = (MY_PEB*)__readgsqword(0x60);
    MY_PEB_LDR_DATA* ldr = (MY_PEB_LDR_DATA*)peb->Ldr;

    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY* cur  = head->Flink;

    while (cur != head) {
        MY_LDR_DATA_TABLE_ENTRY* entry =
            (MY_LDR_DATA_TABLE_ENTRY*)((BYTE*)cur - offsetof(MY_LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks));

        const wchar_t* fieldBuffer = nullptr;
        if (searchFullPath) {
            if (entry->FullDllName.Buffer) fieldBuffer = entry->FullDllName.Buffer;
        } else {
            if (entry->BaseDllName.Buffer) fieldBuffer = entry->BaseDllName.Buffer;
        }

        if (fieldBuffer) {
            if (HashWString(fieldBuffer) == moduleHash) {
                return entry->DllBase;
            }
        }
        cur = cur->Flink;
    }
    return nullptr;
}

static PVOID ResolveExportRecursive(PVOID moduleBase, DWORD funcHash, int depth) {
    if (!moduleBase || depth > 8) return nullptr;

    BYTE* base = (BYTE*)moduleBase;
    DWORD e_lfanew = *(DWORD*)(base + 0x3C);
    BYTE* ntHeaders = base + e_lfanew;

    if (*(DWORD*)ntHeaders != 0x00004550) return nullptr;

    BYTE* optHeader = ntHeaders + 4 + 20;

    DWORD exportRva = *(DWORD*)(optHeader + 0x70);
    if (exportRva == 0) return nullptr;
    DWORD exportSize = *(DWORD*)(optHeader + 0x74);

    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(base + exportRva);

    DWORD* addressOfFunctions    = (DWORD*)(base + exp->AddressOfFunctions);
    DWORD* addressOfNames        = (DWORD*)(base + exp->AddressOfNames);
    WORD*  addressOfNameOrdinals = (WORD*) (base + exp->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* name = (const char*)(base + addressOfNames[i]);
        if (HashString(name) == funcHash) {
            WORD ord = addressOfNameOrdinals[i];
            DWORD funcRva = addressOfFunctions[ord];
            if (funcRva == 0) return nullptr;

            /* Forwarded export: RVA points inside the export directory to a
             * string "MODULE.Function". Resolve the target module + export. */
            if (exportSize && funcRva >= exportRva && funcRva < exportRva + exportSize) {
                const char* fwd = (const char*)(base + funcRva);
                const char* dot = fwd;
                while (*dot && *dot != '.') ++dot;
                if (*dot != '.') return nullptr;

                char modName[256];
                size_t modLen = (size_t)(dot - fwd);
                if (modLen == 0 || modLen >= sizeof(modName) - 5) return nullptr;
                for (size_t j = 0; j < modLen; ++j) modName[j] = fwd[j];
                bool hasExt = false;
                for (size_t j = 0; j < modLen; ++j) {
                    if (modName[j] == '.') { hasExt = true; break; }
                }
                if (!hasExt) {
                    modName[modLen++] = '.';
                    modName[modLen++] = 'd';
                    modName[modLen++] = 'l';
                    modName[modLen++] = 'l';
                }
                modName[modLen] = '\0';

                const char* fwdFunc = dot + 1;
                if (!*fwdFunc) return nullptr;

                DWORD modHash = HashString(modName);
                PVOID targetBase = GetModuleBaseByHash(modHash, false);
                if (!targetBase) return nullptr;

                return ResolveExportRecursive(targetBase, HashString(fwdFunc), depth + 1);
            }

            return (PVOID)(base + funcRva);
        }
    }
    return nullptr;
}

PVOID GetExportByHash(PVOID moduleBase, DWORD funcHash) {
    return ResolveExportRecursive(moduleBase, funcHash, 0);
}
