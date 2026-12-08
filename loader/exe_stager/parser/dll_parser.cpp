#include <windows.h>
#include <stdint.h>
#include "crt/vector.h"
#include "crt/Mystring.h"
#include "dll_parser.h"

static DWORD HashString(const char* str) {
    DWORD hash = 5381;
    int c;
    while ((c = *str++)) {
        if (c >= 'A' && c <= 'Z') c += 32;
        hash = ((hash << 5) + hash) + c;
    }
    return hash;
}

static DWORD RvaToFileOffset(PIMAGE_NT_HEADERS ntHeaders, DWORD rva) {
    IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(ntHeaders);
    for (WORD i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
        DWORD va = sections[i].VirtualAddress;
        DWORD vs = sections[i].Misc.VirtualSize;
        if (vs == 0) vs = sections[i].SizeOfRawData;

        if (rva >= va && rva < va + vs) {
            DWORD raw = sections[i].PointerToRawData;
            DWORD rawSize = sections[i].SizeOfRawData;
            DWORD offset = rva - va;

            if (offset >= rawSize) return 0;
            return raw + offset;
        }
    }
    return 0;
}

DWORD FindExportRVA_ByHash(const Vector<BYTE>& dllBuf, DWORD funcHash) {
    if (dllBuf.size() < sizeof(IMAGE_DOS_HEADER)) return 0;

    const BYTE* base = &dllBuf[0];

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;

    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    IMAGE_DATA_DIRECTORY expDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir.VirtualAddress == 0 || expDir.Size == 0) return 0;

    DWORD expOff = RvaToFileOffset(nt, expDir.VirtualAddress);
    if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > dllBuf.size()) return 0;

    PIMAGE_EXPORT_DIRECTORY exp = (PIMAGE_EXPORT_DIRECTORY)(base + expOff);

    DWORD namesOff     = RvaToFileOffset(nt, exp->AddressOfNames);
    DWORD ordinalsOff  = RvaToFileOffset(nt, exp->AddressOfNameOrdinals);
    DWORD funcsOff     = RvaToFileOffset(nt, exp->AddressOfFunctions);

    if (!namesOff || !ordinalsOff || !funcsOff) return 0;

    DWORD* names     = (DWORD*)(base + namesOff);
    WORD*  ordinals  = (WORD*) (base + ordinalsOff);
    DWORD* functions = (DWORD*)(base + funcsOff);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        DWORD nameOff = RvaToFileOffset(nt, names[i]);
        if (nameOff == 0 || nameOff >= dllBuf.size()) continue;

        const char* name = (const char*)(base + nameOff);

        if (HashString(name) == funcHash) {
            WORD ord = ordinals[i];
            DWORD funcRva = functions[ord];
            DWORD fileOffset = RvaToFileOffset(nt, funcRva);
            return fileOffset;
        }
    }
    return 0;
}
