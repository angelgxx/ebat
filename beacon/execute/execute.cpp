#include "execute.h"
#include "api_resolver/resolver.h"
#include <windows.h>
#include <stdio.h>
#include "sys/Syscalls.h"

static bool ParseSections(const Vector<BYTE>& data, PeInfo& out) {
    out = {};

    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;

    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    if (static_cast<SIZE_T>(dos->e_lfanew) > data.size()) return false;
    if (data.size() - static_cast<SIZE_T>(dos->e_lfanew) < sizeof(IMAGE_NT_HEADERS)) return false;

    const IMAGE_NT_HEADERS* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    WORD optSize = nt->FileHeader.SizeOfOptionalHeader;
    if (optSize < sizeof(IMAGE_OPTIONAL_HEADER64)) return false;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);

    WORD numberOfSections = nt->FileHeader.NumberOfSections;
    const BYTE* secBegin = reinterpret_cast<const BYTE*>(sec);
    const BYTE* secEnd   = secBegin + (SIZE_T)numberOfSections * sizeof(IMAGE_SECTION_HEADER);
    const BYTE* dataEnd  = data.data() + data.size();

    if (secBegin > dataEnd || secEnd > dataEnd) return false;

    out.dos            = const_cast<IMAGE_DOS_HEADER*>(dos);
    out.nt             = const_cast<IMAGE_NT_HEADERS*>(nt);
    out.sec            = const_cast<IMAGE_SECTION_HEADER*>(sec);
    out.numSections    = numberOfSections;
    out.sizeOfImage    = nt->OptionalHeader.SizeOfImage;
    out.sizeOfHeaders  = nt->OptionalHeader.SizeOfHeaders;
    out.preferredBase  = nt->OptionalHeader.ImageBase;
    out.entryRva       = nt->OptionalHeader.AddressOfEntryPoint;

    for (WORD i = 0; i < numberOfSections; i++) {
        SectionInfo si = {};
        memcpy(si.name, sec[i].Name, 8);
        si.name[8] = 0;

        si.va              = sec[i].VirtualAddress;
        si.vsize           = sec[i].Misc.VirtualSize;
        si.rawOffset       = sec[i].PointerToRawData;
        si.rawSize         = sec[i].SizeOfRawData;
        si.characteristics = sec[i].Characteristics;

        if (si.rawSize != 0) {
            if ((SIZE_T)si.rawOffset > data.size()) return false;
            if ((SIZE_T)si.rawSize > data.size() - (SIZE_T)si.rawOffset) return false;
        }

        if ((SIZE_T)si.va + (SIZE_T)si.vsize > out.sizeOfImage) return false;

        out.sections.push_back(si);
    }

    return true;
}

static bool ApplyRelocations(BYTE* base, const PeInfo& pe, ULONGLONG delta) {
    if (delta == 0) { printf("[reloc] delta=0, skip\n"); return true; }

    const IMAGE_DATA_DIRECTORY& relocDir =
        pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir.VirtualAddress == 0 || relocDir.Size == 0) {
        printf("[reloc] no .reloc, delta=0x%llX -> FAIL\n", delta);
        return false;
    }
    if ((SIZE_T)relocDir.VirtualAddress + (SIZE_T)relocDir.Size > pe.sizeOfImage) return false;

    BYTE* p = base + relocDir.VirtualAddress;
    DWORD done = 0;
    int totalPatches = 0;

    while (done < relocDir.Size) {
        if ((SIZE_T)done + sizeof(IMAGE_BASE_RELOCATION) > relocDir.Size) return false;

        IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)p;
        if (block->SizeOfBlock == 0) break;
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) return false;
        if ((SIZE_T)done + block->SizeOfBlock > relocDir.Size) return false;

        DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* list = (WORD*)(p + sizeof(IMAGE_BASE_RELOCATION));

        for (DWORD i = 0; i < count; i++) {
            WORD entry = list[i];
            WORD type  = entry >> 12;
            WORD off   = entry & 0x0FFF;

            SIZE_T patchRva = (SIZE_T)block->VirtualAddress + off;
            if (patchRva >= (SIZE_T)pe.sizeOfImage) return false;

            BYTE* patch = base + patchRva;

            switch (type) {
                case IMAGE_REL_BASED_ABSOLUTE:
                    break;
                case IMAGE_REL_BASED_DIR64:
                    if (patchRva + 8 > (SIZE_T)pe.sizeOfImage) return false;
                    *(ULONGLONG*)patch += delta;
                    totalPatches++;
                    break;
                case IMAGE_REL_BASED_HIGHLOW:
                    if (patchRva + 4 > (SIZE_T)pe.sizeOfImage) return false;
                    *(DWORD*)patch += (DWORD)delta;
                    totalPatches++;
                    break;
                case IMAGE_REL_BASED_HIGH:
                    if (patchRva + 2 > (SIZE_T)pe.sizeOfImage) return false;
                    *(WORD*)patch += (WORD)((delta >> 16) & 0xFFFF);
                    totalPatches++;
                    break;
                case IMAGE_REL_BASED_LOW:
                    if (patchRva + 2 > (SIZE_T)pe.sizeOfImage) return false;
                    *(WORD*)patch += (WORD)(delta & 0xFFFF);
                    totalPatches++;
                    break;
                default:
                    printf("[reloc] unknown type %d -> FAIL\n", type);
                    return false;
            }
        }

        done += block->SizeOfBlock;
        p += block->SizeOfBlock;
    }

    printf("[reloc] delta=0x%llX, patches=%d\n", delta, totalPatches);
    return true;
}

static bool resolveImports(BYTE* base, const PeInfo& pe) {
    const IMAGE_DATA_DIRECTORY& impDir =
        pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0) { printf("[imports] no imports\n"); return true; }
    if ((SIZE_T)impDir.VirtualAddress + (SIZE_T)impDir.Size > pe.sizeOfImage) return false;

    IMAGE_IMPORT_DESCRIPTOR* imp =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + impDir.VirtualAddress);

    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) { printf("[imports] no k32 -> FAIL\n"); return false; }

    pLoadLibraryA MyLoadLibraryA =
        (pLoadLibraryA)GetExportByHash(k32, H_LOADLIBRARYA);
    pGetProcAddress MyGetProcAddress =
        (pGetProcAddress)GetExportByHash(k32, H_GETPROCADDRESS);

    if (!MyLoadLibraryA || !MyGetProcAddress) {
        printf("[imports] no LoadLibraryA/GetProcAddress -> FAIL (H_LOADLIBRARYA/H_GETPROCADDRESS?)\n");
        return false;
    }

    int dllCount = 0;
    int fnCount  = 0;

    while (imp->Name != 0) {
        if ((SIZE_T)imp->Name >= (SIZE_T)pe.sizeOfImage) return false;

        const char* dllName = (const char*)(base + imp->Name);
        printf("[imports] dll: %s\n", dllName);

        HMODULE hMod = MyLoadLibraryA(dllName);
        if (!hMod) { printf("[imports] LoadLibraryA('%s') -> FAIL\n", dllName); return false; }

        if ((SIZE_T)imp->OriginalFirstThunk >= (SIZE_T)pe.sizeOfImage) return false;
        if ((SIZE_T)imp->FirstThunk >= (SIZE_T)pe.sizeOfImage) return false;

        IMAGE_THUNK_DATA* origFirstThunk =
            (IMAGE_THUNK_DATA*)(base + imp->OriginalFirstThunk);
        IMAGE_THUNK_DATA* firstThunk =
            (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);

        if (imp->OriginalFirstThunk == 0)
            origFirstThunk = firstThunk;

        while (origFirstThunk->u1.AddressOfData != 0) {
            FARPROC fn = nullptr;

            if (IMAGE_SNAP_BY_ORDINAL(origFirstThunk->u1.Ordinal)) {
                WORD ord = (WORD)IMAGE_ORDINAL(origFirstThunk->u1.Ordinal);
                fn = MyGetProcAddress(hMod, (LPCSTR)ord);
                if (!fn) printf("[imports]   ordinal %u -> FAIL\n", ord);
            } else {
                if ((SIZE_T)origFirstThunk->u1.AddressOfData >= (SIZE_T)pe.sizeOfImage) return false;
                IMAGE_IMPORT_BY_NAME* ibn =
                    (IMAGE_IMPORT_BY_NAME*)(base + origFirstThunk->u1.AddressOfData);
                fn = MyGetProcAddress(hMod, (LPCSTR)ibn->Name);
                if (!fn) printf("[imports]   %s -> FAIL\n", (const char*)ibn->Name);
            }

            if (!fn) return false;

            firstThunk->u1.Function = (ULONGLONG)fn;
            fnCount++;
            ++origFirstThunk;
            ++firstThunk;
        }

        dllCount++;
        ++imp;
    }

    printf("[imports] ok: %d dll, %d funcs\n", dllCount, fnCount);
    return true;
}

static void CallTlsCallbacks(BYTE* base, const PeInfo& pe, DWORD reason) {
    const IMAGE_DATA_DIRECTORY& tlsDir =
        pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];

    if (tlsDir.VirtualAddress == 0) { printf("[tls] none\n"); return; }
    if ((SIZE_T)tlsDir.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY) > pe.sizeOfImage) {
        printf("[tls] tlsDir out of image\n");
        return;
    }

    IMAGE_TLS_DIRECTORY* tls =
        (IMAGE_TLS_DIRECTORY*)(base + tlsDir.VirtualAddress);

    if (tls->AddressOfCallBacks == 0) { printf("[tls] no callbacks\n"); return; }

    typedef void (NTAPI* pTlsCb)(PVOID, DWORD, PVOID);
    pTlsCb* cb = (pTlsCb*)tls->AddressOfCallBacks;

    int n = 0;
    while (*cb) {
        printf("[tls] cb[%d] = %p\n", n, *cb);
        (*cb)(base, reason, nullptr);
        ++cb;
        ++n;
    }
    printf("[tls] called %d callbacks\n", n);
}

static DWORD SectProtect(DWORD characteristics) {
    DWORD p = PAGE_NOACCESS;
    bool ex = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    bool rd = (characteristics & IMAGE_SCN_MEM_READ)    != 0;
    bool wr = (characteristics & IMAGE_SCN_MEM_WRITE)   != 0;

    if (ex && wr)      p = PAGE_EXECUTE_READWRITE;
    else if (ex && rd) p = PAGE_EXECUTE_READ;
    else if (ex)       p = PAGE_EXECUTE;
    else if (wr)       p = PAGE_READWRITE;
    else if (rd)       p = PAGE_READONLY;
    return p;
}

static bool ProtectSections(BYTE* base, const PeInfo& pe) {
    HANDLE hProc = (HANDLE)-1;

    for (WORD i = 0; i < pe.numSections; i++) {
        const SectionInfo& s = pe.sections[i];
        DWORD prot = SectProtect(s.characteristics);

        PVOID addr = base + s.va;
        SIZE_T sz = s.vsize;
        if (sz == 0) sz = s.rawSize;

        ULONG oldProt = 0;
        NTSTATUS st = s_NtProtectVirtualMemory(hProc, &addr, &sz, prot, &oldProt);
        if (st != 0) {
            printf("[protect] %s (va=0x%X, sz=0x%X, prot=0x%X) -> FAIL st=0x%X\n",
                   s.name, s.va, (DWORD)sz, prot, st);
            return false;
        }
        printf("[protect] %s -> prot=0x%X\n", s.name, prot);
    }

    PVOID hdr = base;
    SIZE_T hdrSz = (SIZE_T)pe.sizeOfHeaders;
    ULONG oldProt = 0;
    s_NtProtectVirtualMemory(hProc, &hdr, &hdrSz, PAGE_READONLY, &oldProt);
    printf("[protect] headers -> PAGE_READONLY\n");

    return true;
}

static bool PatchExitProcess(BYTE* base, const PeInfo& pe) {
    const IMAGE_DATA_DIRECTORY& impDir =
        pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0) { printf("[patch] no imports\n"); return true; }

    PVOID k32 = GetModuleBaseByHash(H_KERNEL32_DLL, false);
    if (!k32) return false;

    typedef void (WINAPI* pExitThread)(DWORD);
    pExitThread ExitThread =
        (pExitThread)GetExportByHash(k32, H_EXITTHREAD);
    if (!ExitThread) { printf("[patch] no ExitThread -> FAIL (H_EXITTHREAD?)\n"); return false; }

    IMAGE_IMPORT_DESCRIPTOR* imp =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + impDir.VirtualAddress);

    while (imp->Name != 0) {
        if ((SIZE_T)imp->Name >= (SIZE_T)pe.sizeOfImage) return false;

        const char* dllName = (const char*)(base + imp->Name);

        if (_stricmp(dllName, "kernel32.dll") == 0 ||
            _stricmp(dllName, "kernelbase.dll") == 0) {

            if ((SIZE_T)imp->OriginalFirstThunk >= (SIZE_T)pe.sizeOfImage) return false;
            if ((SIZE_T)imp->FirstThunk >= (SIZE_T)pe.sizeOfImage) return false;

            IMAGE_THUNK_DATA* orig = (IMAGE_THUNK_DATA*)(base + imp->OriginalFirstThunk);
            IMAGE_THUNK_DATA* iat  = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
            if (imp->OriginalFirstThunk == 0) orig = iat;

            while (orig->u1.AddressOfData != 0) {
                if (!IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) {
                    if ((SIZE_T)orig->u1.AddressOfData >= (SIZE_T)pe.sizeOfImage) return false;
                    IMAGE_IMPORT_BY_NAME* ibn =
                        (IMAGE_IMPORT_BY_NAME*)(base + orig->u1.AddressOfData);
                    if (strcmp((const char*)ibn->Name, "ExitProcess") == 0) {
                        printf("[patch] ExitProcess found in %s, IAT=%p -> ExitThread=%p\n",
                               dllName, (void*)iat->u1.Function, (void*)ExitThread);
                        iat->u1.Function = (ULONGLONG)ExitThread;
                        return true;
                    }
                }
                ++orig;
                ++iat;
            }
        }
        ++imp;
    }

    printf("[patch] ExitProcess NOT found in IAT\n");
    return true;
}

bool PeMapExecute(const Vector<BYTE>& data) {
    printf("=== PeMapExecute START ===\n");

    if (!EnsureSyscallTable()) { printf("[syscalls] EnsureSyscallTable FAIL\n"); return false; }
    printf("[syscalls] table ok\n");

    PeInfo pe;
    if (!ParseSections(data, pe)) { printf("[parse] FAIL\n"); return false; }
    printf("[parse] ok: image=0x%X headers=0x%X base=0x%llX entry=0x%X sections=%u\n",
           pe.sizeOfImage, pe.sizeOfHeaders, pe.preferredBase, pe.entryRva, pe.numSections);

    PVOID basePtr = nullptr;
    SIZE_T regionSize = pe.sizeOfImage;

    NTSTATUS st = s_NtAllocateVirtualMemory(
        (HANDLE)-1, &basePtr, 0, &regionSize,
        MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (st != 0 || !basePtr) { printf("[alloc] FAIL st=0x%X\n", st); return false; }
    printf("[alloc] base=%p size=0x%llX\n", basePtr, (ULONGLONG)regionSize);

    BYTE* base = (BYTE*)basePtr;

    memcpy(base, data.data(), pe.sizeOfHeaders);
    printf("[copy] headers 0x%X bytes\n", pe.sizeOfHeaders);

    for (WORD i = 0; i < pe.numSections; i++) {
        SectionInfo& s = pe.sections[i];
        if (s.rawSize == 0) { printf("[copy] %s skip (rawSize=0)\n", s.name); continue; }
        SIZE_T copySize = s.rawSize;
        if (s.vsize != 0 && copySize > s.vsize) copySize = s.vsize;
        memcpy(base + s.va, data.data() + s.rawOffset, copySize);
        printf("[copy] %s -> va=0x%X size=0x%X\n", s.name, s.va, (DWORD)copySize);
    }

    ULONGLONG delta = (ULONGLONG)base - pe.preferredBase;
    printf("[reloc] base=%p preferred=0x%llX delta=0x%llX\n",
           base, pe.preferredBase, delta);

    if (!ApplyRelocations(base, pe, delta)) {
        printf("[reloc] FAIL\n");
        PVOID tmp = base; SIZE_T sz = 0;
        s_NtFreeVirtualMemory((HANDLE)-1, &tmp, &sz, MEM_RELEASE);
        return false;
    }
    printf("[reloc] ok\n");

    if (!resolveImports(base, pe)) {
        printf("[imports] FAIL\n");
        PVOID tmp = base; SIZE_T sz = 0;
        s_NtFreeVirtualMemory((HANDLE)-1, &tmp, &sz, MEM_RELEASE);
        return false;
    }
    printf("[imports] ok\n");

    if (!PatchExitProcess(base, pe)) {
        printf("[patch] FAIL\n");
        PVOID tmp = base; SIZE_T sz = 0;
        s_NtFreeVirtualMemory((HANDLE)-1, &tmp, &sz, MEM_RELEASE);
        return false;
    }
    printf("[patch] ok\n");

    CallTlsCallbacks(base, pe, DLL_PROCESS_ATTACH);

    if (!ProtectSections(base, pe)) {
        printf("[protect] FAIL\n");
        PVOID tmp = base; SIZE_T sz = 0;
        s_NtFreeVirtualMemory((HANDLE)-1, &tmp, &sz, MEM_RELEASE);
        return false;
    }
    printf("[protect] ok\n");

    if (pe.entryRva == 0) { printf("[entry] entryRva=0 -> FAIL\n"); return false; }

    PVOID entry = base + pe.entryRva;
    printf("[entry] base=%p entry=%p rva=0x%X\n", base, entry, pe.entryRva);

    HANDLE hThread = nullptr;
    st = s_NtCreateThreadEx(
        &hThread, THREAD_ALL_ACCESS, nullptr, (HANDLE)-1,
        entry, nullptr, 0, 0, 0, 0, nullptr);

    if (st != 0 || !hThread) {
        printf("[thread] s_NtCreateThreadEx FAIL st=0x%X hThread=%p\n", st, hThread);
        return false;
    }
    printf("[thread] created hThread=%p\n", hThread);

    bool isGui = (pe.nt->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI);
    printf("[thread] subsystem=%s\n", isGui ? "GUI (no wait)" : "CUI (wait)");

    if (!isGui) {
        NTSTATUS ws = s_NtWaitForSingleObject(hThread, FALSE, nullptr);
        printf("[thread] wait returned st=0x%X\n", ws);
    }

    s_NtClose(hThread);
    printf("=== PeMapExecute OK ===\n");
    return true;
}