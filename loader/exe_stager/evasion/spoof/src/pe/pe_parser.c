#include <stackspoof/pe_parser.h>
#include <stackspoof/peb_walk.h>
#include <stackspoof/sphinx_hash.h>
#include <stackspoof/hash_tables.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  Small local helpers (avoid CRT for these)
 * ============================================================================ */

/* Compare up to 8 bytes of a PE section name; stops at NUL or 8 bytes. */
static int section_name_eq(const char name8[8], const char* expected) {
    size_t i = 0;
    while (i < 8 && name8[i] != '\0' && expected[i] != '\0') {
        if (name8[i] != expected[i]) return 0;
        i++;
    }
    return (i == 8 || name8[i] == '\0') && expected[i] == '\0';
}

/* Bounded strlen for forwarder strings and section names. */
static size_t bounded_strlen(const char* s, size_t max_len) {
    size_t i = 0;
    while (i < max_len && s[i]) i++;
    return i;
}

/* Fold ASCII uppercase to lowercase, in-place via returned value. */
static inline uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 0x20) : c;
}

/* ============================================================================
 *  Constants
 * ============================================================================ */

#define PE_MAGIC_DOS            0x5A4Du     /* 'MZ' little-endian */
#define PE_MAGIC_NT             0x00004550u /* 'PE\0\0' */
#define PE_MACHINE_AMD64        0x8664u
#define PE_OPTIONAL_MAGIC_64    0x20Bu
#define PE_MAX_SECTIONS         96u
#define PE_MAX_E_LFANEW         0x1000u     /* e_lfanew cap — reject absurd offsets */
#define PE_MAX_FORWARDER_DEPTH  8u
#define PE_MAX_FORWARDER_LEN    256u

/* ============================================================================
 *  pe_validate — comprehensive structural validation
 * ============================================================================ */

int SPOOF_CALL pe_validate(uint64_t base) {
    /* 1. Canonical user-mode address check (very rough). */
    if (base < 0x10000ULL) return 0;
    if (base > 0x00007FFFFFFFFFFFULL) return 0;

    /* 2. DOS header. */
    const pe_dos_header_t* dos = (const pe_dos_header_t*)base;
    if (dos->e_magic != PE_MAGIC_DOS) return 0;

    int32_t lfanew = dos->e_lfanew;
    if (lfanew < (int32_t)sizeof(pe_dos_header_t) - 4) return 0;
    if (lfanew < 0 || (uint32_t)lfanew > PE_MAX_E_LFANEW) return 0;

    /* 3. NT signature. */
    uint64_t nt_addr = base + (uint64_t)lfanew;
    uint32_t nt_sig = *(const uint32_t*)nt_addr;
    if (nt_sig != PE_MAGIC_NT) return 0;

    /* 4. FILE_HEADER. */
    const pe_file_header_t* fh = (const pe_file_header_t*)(nt_addr + 4);
    if (fh->Machine != PE_MACHINE_AMD64) return 0;
    if (fh->NumberOfSections == 0 || fh->NumberOfSections > PE_MAX_SECTIONS) return 0;
    if (fh->SizeOfOptionalHeader < sizeof(pe_optional_header64_t)) return 0;

    /* 5. OPTIONAL_HEADER64. */
    const pe_optional_header64_t* oh = (const pe_optional_header64_t*)(fh + 1);
    if (oh->Magic != PE_OPTIONAL_MAGIC_64) return 0;
    if (oh->SizeOfImage < 0x1000u) return 0;
    if (oh->SizeOfImage > 0x40000000u) return 0;
    if (oh->NumberOfRvaAndSizes > 16) return 0;

    /* 6. Section table bounds. */
    uint64_t sec_table_addr = (uint64_t)(oh + 1);
    uint64_t sec_table_end  = sec_table_addr +
                              (uint64_t)fh->NumberOfSections * sizeof(pe_section_header_t);
    /* Sections must lie inside SizeOfImage (headers region). */
    if (sec_table_end > base + oh->SizeOfImage) return 0;

    /* 7. Each section's VA+size must be inside SizeOfImage. */
    const pe_section_header_t* secs = (const pe_section_header_t*)sec_table_addr;
    for (uint16_t i = 0; i < fh->NumberOfSections; i++) {
        uint64_t va = secs[i].VirtualAddress;
        uint64_t vs = secs[i].VirtualSize;
        /* VirtualSize can be larger than SizeOfRawData; we check VirtualSize
         * against SizeOfImage because that's what matters for in-memory. */
        if (va >= oh->SizeOfImage) return 0;
        if (vs > oh->SizeOfImage - va) return 0; /* avoid overflow + overrun */
    }

    return 1;
}

/* ============================================================================
 *  pe_parse
 * ============================================================================ */

spoof_status_t SPOOF_CALL pe_parse(uint64_t base, pe_view_t* out) {
    if (!out) return SPOOF_ERR_INVALID_ARG;
    pe_view_reset(out);

    if (!pe_validate(base)) {
        SPOOF_LOG_WARN("pe_parse: validation failed for base=0x%016llx",
                       (unsigned long long)base);
        return SPOOF_ERR_BAD_PE_HEADER;
    }

    out->base = base;

    const pe_dos_header_t* dos = (const pe_dos_header_t*)base;
    uint64_t nt_addr = base + (uint64_t)dos->e_lfanew;
    const pe_file_header_t* fh = (const pe_file_header_t*)(nt_addr + 4);
    const pe_optional_header64_t* oh = (const pe_optional_header64_t*)(fh + 1);
    const pe_section_header_t* secs = (const pe_section_header_t*)(oh + 1);

    out->dos      = dos;
    out->file     = fh;
    out->opt      = oh;
    out->sections = secs;
    out->time_date_stamp = fh->TimeDateStamp;
    out->size_of_image   = oh->SizeOfImage;

    /* Export directory — DataDirectory[0]. */
    if (oh->NumberOfRvaAndSizes > 0 &&
        oh->DataDirectory[0].VirtualAddress != 0 &&
        oh->DataDirectory[0].Size >= sizeof(pe_export_directory_t)) {

        uint64_t exp_va = base + oh->DataDirectory[0].VirtualAddress;
        /* Sanity: export directory must be inside the image. */
        if (exp_va + oh->DataDirectory[0].Size <= base + oh->SizeOfImage) {
            const pe_export_directory_t* ed = (const pe_export_directory_t*)exp_va;
            out->exports      = ed;
            out->exports_va   = exp_va;
            out->exports_size = oh->DataDirectory[0].Size;

            /* Cache the array pointers (all inside the image). */
            out->exp_functions     = (const uint32_t*)(base + ed->AddressOfFunctions);
            out->exp_names         = (const uint32_t*)(base + ed->AddressOfNames);
            out->exp_name_ordinals = (const uint16_t*)(base + ed->AddressOfNameOrdinals);
            out->exp_base_ordinal  = ed->Base;
            out->exp_num_functions = ed->NumberOfFunctions;
            out->exp_num_names     = ed->NumberOfNames;
        }
    }

    SPOOF_LOG_VERBOSE("pe_parse: base=0x%016llx ts=0x%08x soi=0x%08x nsect=%u exp_names=%u",
                      (unsigned long long)base,
                      out->time_date_stamp,
                      out->size_of_image,
                      (unsigned)fh->NumberOfSections,
                      (unsigned)out->exp_num_names);
    return SPOOF_OK;
}

/* ============================================================================
 *  Section lookup
 * ============================================================================ */

int SPOOF_CALL pe_find_section(const pe_view_t* view,
                               const char* name,
                               uint64_t* out_va,
                               uint32_t* out_size) {
    if (!view || !name) return 0;
    if (!view->sections || !view->file) return 0;
    for (uint16_t i = 0; i < view->file->NumberOfSections; i++) {
        if (section_name_eq(view->sections[i].Name, name)) {
            if (out_va)   *out_va   = view->base + view->sections[i].VirtualAddress;
            if (out_size) *out_size = view->sections[i].VirtualSize;
            return 1;
        }
    }
    return 0;
}

int SPOOF_CALL pe_find_section_by_index(const pe_view_t* view,
                                        uint16_t index,
                                        uint64_t* out_va,
                                        uint32_t* out_size) {
    if (!view || !view->sections || !view->file) return 0;
    if (index >= view->file->NumberOfSections) return 0;
    if (out_va)   *out_va   = view->base + view->sections[index].VirtualAddress;
    if (out_size) *out_size = view->sections[index].VirtualSize;
    return 1;
}

int SPOOF_CALL pe_get_text_section(const pe_view_t* view,
                                   uint64_t* out_va,
                                   uint32_t* out_size) {
    if (pe_find_section(view, ".text", out_va, out_size)) return 1;
    /* Fallback: some very old images use ".code". */
    if (pe_find_section(view, ".code", out_va, out_size)) return 1;
    return 0;
}

/* ============================================================================
 *  Forwarder detection
 * ============================================================================ */

int SPOOF_CALL pe_is_forwarder(const pe_view_t* view, uint64_t addr) {
    if (!view || !view->exports_va) return 0;
    if (addr < view->exports_va) return 0;
    if (addr >= view->exports_va + view->exports_size) return 0;
    return 1;
}

/* ============================================================================
 *  Export resolution
 * ============================================================================ */

uint64_t SPOOF_CALL pe_resolve_export(const pe_view_t* view, uint64_t name_hash) {
    if (!view || !view->exports || name_hash == 0) return 0;
    if (!view->exp_names || !view->exp_name_ordinals || !view->exp_functions) return 0;
    if (view->exp_num_names == 0) return 0;

    /* Bounds: all arrays must lie within the image. */
    uint64_t image_end = view->base + view->size_of_image;

    for (uint32_t i = 0; i < view->exp_num_names; i++) {
        uint64_t name_rva = view->exp_names[i];
        uint64_t name_va  = view->base + name_rva;
        if (name_va < view->base || name_va >= image_end) continue;

        const char* name = (const char*)name_va;
        size_t len = bounded_strlen(name, 512);
        if (len == 0) continue;

        /* Compute ROR13 hash, case-insensitive. */
        uint64_t h = 0;
        for (size_t k = 0; k < len; k++) {
            h = sphinx_ror13_step(h, ascii_lower((uint8_t)name[k]));
        }

        if (h != name_hash) continue;

        uint16_t ord_index = view->exp_name_ordinals[i];
        if (ord_index >= view->exp_num_functions) continue;

        uint32_t func_rva = view->exp_functions[ord_index];
        uint64_t func_va  = view->base + func_rva;
        if (func_va < view->base || func_va >= image_end) continue;

        return func_va;
    }
    return 0;
}

/* ============================================================================
 *  Forwarder string parsing
 * ============================================================================ */

/* Forwarder format: "MODULE.FunctionName" — MODULE is uppercase ASCII,
 * no ".dll" suffix, function name is mixed case. We hash the module name
 * as "module.dll" (lowercase) and the function name as-is (case-insensitive
 * ROR13 handles folding). */
int SPOOF_CALL pe_resolve_forwarder_string(const char* fwd_str,
                                           uint64_t* out_mod_hash,
                                           uint64_t* out_fn_hash) {
    if (!fwd_str || !out_mod_hash || !out_fn_hash) return 0;

    size_t len = bounded_strlen(fwd_str, PE_MAX_FORWARDER_LEN);
    if (len < 3) return 0;  /* "A.B" is minimum */

    /* Find the '.' separator. */
    const char* dot = NULL;
    for (size_t i = 0; i < len; i++) {
        if (fwd_str[i] == '.') { dot = fwd_str + i; break; }
    }
    if (!dot) return 0;
    if (dot == fwd_str) return 0;            /* empty module name */
    if (dot + 1 == fwd_str + len) return 0;  /* empty function name */

    /* Hash module: "MODULE" + ".dll", lowercased. */
    uint64_t h_mod = 0;
    for (const char* p = fwd_str; p < dot; p++) {
        h_mod = sphinx_ror13_step(h_mod, ascii_lower((uint8_t)*p));
    }
    h_mod = sphinx_ror13_step(h_mod, '.');
    h_mod = sphinx_ror13_step(h_mod, 'd');
    h_mod = sphinx_ror13_step(h_mod, 'l');
    h_mod = sphinx_ror13_step(h_mod, 'l');

    /* Hash function name: as-is (ROR13 step does case folding). */
    uint64_t h_fn = 0;
    for (const char* p = dot + 1; p < fwd_str + len; p++) {
        h_fn = sphinx_ror13_step(h_fn, ascii_lower((uint8_t)*p));
    }

    *out_mod_hash = h_mod;
    *out_fn_hash  = h_fn;
    return 1;
}

/* ============================================================================
 *  Recursive export resolution (follows forwarders)
 * ============================================================================ */

static uint64_t resolve_export_internal(const pe_view_t* view,
                                        uint64_t name_hash,
                                        uint32_t depth) {
    if (depth > PE_MAX_FORWARDER_DEPTH) {
        SPOOF_LOG_WARN("resolve_export: forwarder depth exceeded");
        return 0;
    }

    uint64_t addr = pe_resolve_export(view, name_hash);
    if (!addr) return 0;

    if (!pe_is_forwarder(view, addr)) {
        /* Real function address. */
        return addr;
    }

    /* Forwarder. Parse the string. */
    const char* fwd = (const char*)addr;
    uint64_t mod_hash = 0, fn_hash = 0;
    if (!pe_resolve_forwarder_string(fwd, &mod_hash, &fn_hash)) {
        SPOOF_LOG_WARN("resolve_export: malformed forwarder '%s'", fwd);
        return 0;
    }

    /* Find the target module by PEB walk. */
    uint64_t target_base = peb_find_module_by_hash(mod_hash);
    if (!target_base) {
        SPOOF_LOG_WARN("resolve_export: forwarder target module not found (hash=0x%016llx)",
                       (unsigned long long)mod_hash);
        return 0;
    }

    /* Parse the target module and recurse. */
    pe_view_t target_view;
    if (pe_parse(target_base, &target_view) != SPOOF_OK) {
        SPOOF_LOG_WARN("resolve_export: failed to parse target module base=0x%016llx",
                       (unsigned long long)target_base);
        return 0;
    }

    return resolve_export_internal(&target_view, fn_hash, depth + 1);
}

uint64_t SPOOF_CALL pe_resolve_export_full(const pe_view_t* view, uint64_t name_hash) {
    return resolve_export_internal(view, name_hash, 0);
}

/* ============================================================================
 *  Metadata extraction
 * ============================================================================ */

spoof_status_t SPOOF_CALL pe_get_metadata(uint64_t base,
                                          uint32_t* out_ts,
                                          uint32_t* out_soi) {
    if (!pe_validate(base)) return SPOOF_ERR_BAD_PE_HEADER;

    const pe_dos_header_t* dos = (const pe_dos_header_t*)base;
    uint64_t nt_addr = base + (uint64_t)dos->e_lfanew;
    const pe_file_header_t* fh = (const pe_file_header_t*)(nt_addr + 4);
    const pe_optional_header64_t* oh = (const pe_optional_header64_t*)(fh + 1);

    if (out_ts)  *out_ts  = fh->TimeDateStamp;
    if (out_soi) *out_soi = oh->SizeOfImage;
    return SPOOF_OK;
}

/* ============================================================================
 *  Debug
 * ============================================================================ */

void SPOOF_CALL pe_dump_summary(const pe_view_t* view) {
    if (!view || !view->base) {
        SPOOF_LOG_FN("[spoof][pe] <empty view>\n");
        return;
    }
    SPOOF_LOG_FN("[spoof][pe] base=0x%016llx size=0x%08x ts=0x%08x sections=%u exports=%u\n",
                 (unsigned long long)view->base,
                 view->size_of_image,
                 view->time_date_stamp,
                 view->file ? (unsigned)view->file->NumberOfSections : 0u,
                 view->exp_num_names);

    if (view->sections && view->file) {
        for (uint16_t i = 0; i < view->file->NumberOfSections; i++) {
            char nm[9] = {0};
            for (int j = 0; j < 8 && view->sections[i].Name[j]; j++)
                nm[j] = view->sections[i].Name[j];
            SPOOF_LOG_FN("[spoof][pe]   sec[%u] %-8s va=0x%08x vs=0x%08x\n",
                         (unsigned)i, nm,
                         view->sections[i].VirtualAddress,
                         view->sections[i].VirtualSize);
        }
    }
}
