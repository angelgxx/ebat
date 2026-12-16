#ifndef STACKSPOOF_PE_PARSER_H
#define STACKSPOOF_PE_PARSER_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 *  PE header structures (x64 layout, no windows.h)
 *
 *  These are the exact same layout as the real PE structures, but declared
 *  locally to avoid any SDK dependency and to guarantee a consistent ABI
 *  regardless of compiler / toolchain version.
 * ============================================================================ */

#pragma pack(push, 1)

typedef struct {
    uint16_t e_magic;         /* must be 0x5A4D ('MZ')                       */
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;        /* offset to NT headers                        */
} pe_dos_header_t;

typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} pe_file_header_t;

typedef struct {
    uint32_t VirtualAddress;
    uint32_t Size;
} pe_data_directory_t;

typedef struct {
    uint16_t Magic;                       /* 0x20B for PE32+ (x64)            */
    uint8_t  MajorLinkerVersion;
    uint8_t  MinorLinkerVersion;
    uint32_t SizeOfCode;
    uint32_t SizeOfInitializedData;
    uint32_t SizeOfUninitializedData;
    uint32_t AddressOfEntryPoint;
    uint32_t BaseOfCode;
    uint64_t ImageBase;
    uint32_t SectionAlignment;
    uint32_t FileAlignment;
    uint16_t MajorOperatingSystemVersion;
    uint16_t MinorOperatingSystemVersion;
    uint16_t MajorImageVersion;
    uint16_t MinorImageVersion;
    uint16_t MajorSubsystemVersion;
    uint16_t MinorSubsystemVersion;
    uint32_t Win32VersionValue;
    uint32_t SizeOfImage;
    uint32_t SizeOfHeaders;
    uint32_t CheckSum;
    uint16_t Subsystem;
    uint16_t DllCharacteristics;
    uint64_t SizeOfStackReserve;
    uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve;
    uint64_t SizeOfHeapCommit;
    uint32_t LoaderFlags;
    uint32_t NumberOfRvaAndSizes;
    pe_data_directory_t DataDirectory[16];
} pe_optional_header64_t;

typedef struct {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} pe_section_header_t;

typedef struct {
    uint32_t Characteristics;
    uint32_t TimeDateStamp;
    uint16_t MajorVersion;
    uint16_t MinorVersion;
    uint32_t Name;
    uint32_t Base;
    uint32_t NumberOfFunctions;
    uint32_t NumberOfNames;
    uint32_t AddressOfFunctions;      /* RVA → uint32_t[]                      */
    uint32_t AddressOfNames;          /* RVA → uint32_t[]                      */
    uint32_t AddressOfNameOrdinals;   /* RVA → uint16_t[]                      */
} pe_export_directory_t;

#pragma pack(pop)

/* ============================================================================
 *  Validated "PE view" — a parsed module ready for use
 *
 *  After pe_parse() succeeds, this struct holds everything the engine
 *  needs: base, headers, section info, export directory pointers. All
 *  RVA → VA conversions go through the pointers cached here.
 * ============================================================================ */

typedef struct pe_view {
    uint64_t base;                 /* module base address in memory              */

    const pe_dos_header_t*            dos;
    const pe_file_header_t*           file;
    const pe_optional_header64_t*     opt;
    const pe_section_header_t*        sections;   /* array of NumberOfSections  */

    const pe_export_directory_t*      exports;    /* NULL if no exports         */
    uint64_t                          exports_va; /* VA of export directory     */
    uint32_t                          exports_size;

    /* Convenience: cached pointers into the export arrays (NULL if no exports). */
    const uint32_t*  exp_functions;    /* RVA array                                */
    const uint32_t*  exp_names;        /* RVA array of names                       */
    const uint16_t*  exp_name_ordinals; /* WORD array                              */
    uint32_t         exp_base_ordinal;
    uint32_t         exp_num_functions;
    uint32_t         exp_num_names;

    /* Module metadata pulled from headers. */
    uint32_t time_date_stamp;
    uint32_t size_of_image;
} pe_view_t;

/* ============================================================================
 *  Header validation & parsing
 * ============================================================================ */

/**
 * pe_validate — check that `base` points at a structurally valid PE64 image.
 *
 * Performs:
 *   1. base >= 0x10000 and canonical-ish
 *   2. DOS magic == 'MZ', e_lfanew in sane range
 *   3. NT signature == 'PE\0\0'
 *   4. Machine == x64 (0x8664), Magic == PE32+ (0x20B)
 *   5. NumberOfSections in [1, 96], SizeOfOptionalHeader plausible
 *   6. SizeOfImage sane (>= 0x1000, <= 0x40000000)
 *   7. Optional header data directories within bounds
 *   8. Each section's VA/Size is inside SizeOfImage
 *
 * On any failure returns 0; does NOT crash even if `base` points at
 * garbage. Never dereferences an address that fails the previous check.
 *
 * @param base  Candidate module base address.
 *
 * @return 1 if valid PE64, 0 otherwise.
 */
int SPOOF_CALL pe_validate(uint64_t base);

/**
 * pe_parse — parse a PE64 image into a pe_view_t.
 *
 * Runs pe_validate() first. Then fills all cached pointers in pe_view.
 * On any inconsistency returns SPOOF_ERR_BAD_PE_HEADER and the view
 * is left zeroed (do not use it after failure).
 *
 * @param base  Module base address.
 * @param out   Non-NULL, caller-provided pe_view_t.
 *
 * @return SPOOF_OK or SPOOF_ERR_BAD_PE_HEADER.
 */
spoof_status_t SPOOF_CALL pe_parse(uint64_t base, pe_view_t* out);

/**
 * pe_view_reset — zero a pe_view_t.
 *
 * Convenience for callers who want to reuse a view buffer between calls.
 */
SPOOF_INLINE void pe_view_reset(pe_view_t* v) {
    if (!v) return;
    /* Simple byte-zero — the struct has no pointers to free. */
    for (size_t i = 0; i < sizeof(*v); i++) ((uint8_t*)v)[i] = 0;
}

/* ============================================================================
 *  Section lookup
 * ============================================================================ */

/**
 * pe_find_section — find a section by name.
 *
 * Section names are compared with truncation to 8 bytes (PE section names
 * are at most 8 chars, NUL-padded). Caller passes e.g. ".text".
 *
 * @param view        Parsed view (must be SPOOF_OK from pe_parse).
 * @param name        Section name; at most 8 ASCII chars, no NUL required.
 * @param out_va      Optional. Receives section VA (base + section.RVA).
 * @param out_size    Optional. Receives section virtual size.
 *
 * @return 1 if found, 0 otherwise.
 */
int SPOOF_CALL pe_find_section(const pe_view_t* view,
                               const char* name,
                               uint64_t* out_va,
                               uint32_t* out_size);

/**
 * pe_find_section_by_index — get section by ordinal (0-based).
 *
 * @param view     Parsed view.
 * @param index    Section index.
 * @param out_va   Optional. Receives VA.
 * @param out_size Optional. Receives virtual size.
 *
 * @return 1 if index < NumberOfSections, 0 otherwise.
 */
int SPOOF_CALL pe_find_section_by_index(const pe_view_t* view,
                                        uint16_t index,
                                        uint64_t* out_va,
                                        uint32_t* out_size);

/**
 * pe_get_text_section — shortcut for pe_find_section(view, ".text", ...).
 *
 * This is the most common section lookup (the engine scans .text for
 * gadgets and return addresses). Wraps the find, with a fallback:
 * if ".text" not found, tries ".code" (rare, but some older images use it).
 *
 * @param view       Parsed view.
 * @param out_va     Required. Receives .text VA.
 * @param out_size   Required. Receives .text size.
 *
 * @return 1 on success, 0 if neither .text nor .code found.
 */
int SPOOF_CALL pe_get_text_section(const pe_view_t* view,
                                   uint64_t* out_va,
                                   uint32_t* out_size);

/* ============================================================================
 *  Export resolution
 * ============================================================================ */

/**
 * pe_resolve_export — resolve an exported symbol by name hash.
 *
 * Walks the export directory, hashing each name with ROR13 (case-insensitive,
 * ASCII) and comparing against `name_hash`. Returns the resolved address
 * **without** following forwarders — if the export is a forwarder, the
 * returned value points to the forwarder string inside the export directory.
 *
 * Callers that want "real" addresses should use pe_resolve_export_full()
 * which follows forwarders.
 *
 * @param view       Parsed view.
 * @param name_hash  ROR13 hash (e.g. spoof_hash_rtl_user_thread_start()).
 *
 * @return Resolved address (VA), or 0 if not found.
 *
 * Note: the returned address may point to a forwarder string. To distinguish,
 * compare it against view->exports_va and view->exports_va + view->exports_size.
 * If it lies inside → forwarder. Or use pe_resolve_export_full().
 */
uint64_t SPOOF_CALL pe_resolve_export(const pe_view_t* view, uint64_t name_hash);

/**
 * pe_resolve_export_full — resolve an export, following forwarders.
 *
 * Same as pe_resolve_export(), but if the result points inside the export
 * directory (i.e. it's a forwarder string like "KERNELBASE.BaseThreadInitThunk"),
 * parses that string and resolves the target function in the target module.
 *
 * Recursion depth is capped at 8 (forwarders-of-forwarders are rare; a loop
 * implies corruption). If the target module cannot be found, or the target
 * export does not exist, returns 0.
 *
 * @param view       Parsed view.
 * @param name_hash  ROR13 hash of the export name.
 *
 * @return Final resolved address, or 0.
 */
uint64_t SPOOF_CALL pe_resolve_export_full(const pe_view_t* view, uint64_t name_hash);

/**
 * pe_is_forwarder — check whether an address returned by pe_resolve_export
 *                   is a forwarder string inside the export directory.
 *
 * @param view  Parsed view.
 * @param addr  Address to test.
 *
 * @return 1 if forwarder, 0 otherwise.
 */
int SPOOF_CALL pe_is_forwarder(const pe_view_t* view, uint64_t addr);

/**
 * pe_resolve_forwarder_string — parse a forwarder string and return
 *                               (module_name, func_name) as offsets.
 *
 * Forwarder format: "MODULE.FunctionName" (ASCII, NUL-terminated, in memory
 * inside the export directory of the source module).
 *
 * The module name in a forwarder does NOT have a ".dll" suffix — it's just
 * "NTDLL" or "KERNELBASE" (uppercase). To look it up via PEB, we must
 * append ".dll" and normalize case.
 *
 * @param fwd_str       Pointer to forwarder string (validated by caller).
 * @param out_mod_hash  Receives ROR13 hash of "module.dll" (lowercase).
 * @param out_fn_hash   Receives ROR13 hash of function name (lowercase).
 *
 * @return 1 on success, 0 if the string is malformed (no dot, empty parts).
 */
int SPOOF_CALL pe_resolve_forwarder_string(const char* fwd_str,
                                           uint64_t* out_mod_hash,
                                           uint64_t* out_fn_hash);

/* ============================================================================
 *  Module metadata helpers
 * ============================================================================ */

/**
 * pe_get_metadata — extract TimeDateStamp and SizeOfImage from a PE.
 *
 * These are the two fields the anchor cache uses as its invalidation key.
 * The function validates the header (pe_validate) before reading.
 *
 * @param base      Module base address.
 * @param out_ts    Optional. Receives TimeDateStamp.
 * @param out_soi   Optional. Receives SizeOfImage.
 *
 * @return SPOOF_OK on success, SPOOF_ERR_BAD_PE_HEADER if invalid.
 */
spoof_status_t SPOOF_CALL pe_get_metadata(uint64_t base,
                                          uint32_t* out_ts,
                                          uint32_t* out_soi);

/* ============================================================================
 *  Debug
 * ============================================================================ */

/**
 * pe_dump_summary — print a short summary of a parsed PE to stderr.
 *
 * Prints: base, size, timestamp, sections count, export count.
 */
void SPOOF_CALL pe_dump_summary(const pe_view_t* view);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_PE_PARSER_H */
