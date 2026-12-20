#include <stackspoof/peb_walk.h>
#include <stackspoof/sphinx_hash.h>
#include <stackspoof/hash_tables.h>
#include <stackspoof/spoof_config.h>

/* ============================================================================
 *  Local definitions of PEB / LDR structures (x64 layout, no windows.h)
 * ============================================================================ */



typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    uint64_t Buffer;
} UNICODE_STRING_LOCAL;

typedef struct {
    uint32_t Length;
    uint8_t  Initialized;
    uint8_t  Pad0[3];
    uint64_t SsHandle;
    /* InLoadOrderModuleList @ +0x10 */
    /* The actual list is here; we access it via offset arithmetic. */
} PEB_LDR_DATA_LOCAL;

typedef struct {
    /* InLoadOrderLinks @ +0x00 (LIST_ENTRY, 16 bytes) */
    uint64_t Flink;
    uint64_t Blink;
    /* InMemoryOrderLinks @ +0x10 (LIST_ENTRY, 16 bytes) */
    uint64_t MemFlink;
    uint64_t MemBlink;
    /* InInitializationOrderLinks @ +0x20 (LIST_ENTRY, 16 bytes) */
    uint64_t InitFlink;
    uint64_t InitBlink;
    /* DllBase @ +0x30 */
    uint64_t DllBase;
    /* EntryPoint @ +0x38 */
    uint64_t EntryPoint;
    /* SizeOfImage @ +0x40 */
    uint32_t SizeOfImage;
    uint32_t Pad1;
    /* FullDllName @ +0x48 (UNICODE_STRING, 16 bytes) */
    UNICODE_STRING_LOCAL FullDllName;
    /* BaseDllName @ +0x58 (UNICODE_STRING, 16 bytes) */
    UNICODE_STRING_LOCAL BaseDllName;
} LDR_DATA_TABLE_ENTRY_LOCAL;

/* Hard-coded offsets — documented and verified at compile time. */
#define PEB_OFFSET_LDR                0x18u
#define PEB_LDR_OFFSET_INLOADORDER    0x10u
#define LDR_ENTRY_OFFSET_DLLBASE      0x30u
#define LDR_ENTRY_OFFSET_ENTRYPOINT   0x38u
#define LDR_ENTRY_OFFSET_SIZEOFIMAGE  0x40u
#define LDR_ENTRY_OFFSET_FULLNAME     0x48u
#define LDR_ENTRY_OFFSET_BASENAME     0x58u

/* Compile-time verification of the local struct layout — ensures our
 * hard-coded offsets match the struct definition. */
SPOOF_STATIC_ASSERT(offsetof(LDR_DATA_TABLE_ENTRY_LOCAL, DllBase)     == LDR_ENTRY_OFFSET_DLLBASE,     "DllBase offset mismatch");
SPOOF_STATIC_ASSERT(offsetof(LDR_DATA_TABLE_ENTRY_LOCAL, EntryPoint)  == LDR_ENTRY_OFFSET_ENTRYPOINT,  "EntryPoint offset mismatch");
SPOOF_STATIC_ASSERT(offsetof(LDR_DATA_TABLE_ENTRY_LOCAL, SizeOfImage) == LDR_ENTRY_OFFSET_SIZEOFIMAGE, "SizeOfImage offset mismatch");
SPOOF_STATIC_ASSERT(offsetof(LDR_DATA_TABLE_ENTRY_LOCAL, FullDllName) == LDR_ENTRY_OFFSET_FULLNAME,    "FullDllName offset mismatch");
SPOOF_STATIC_ASSERT(offsetof(LDR_DATA_TABLE_ENTRY_LOCAL, BaseDllName) == LDR_ENTRY_OFFSET_BASENAME,    "BaseDllName offset mismatch");

/* ============================================================================
 *  PEB access — x64 gs:[0x60] read
 * ============================================================================ */

/* Reading the PEB pointer. On Windows x64, TEB is at gs:[0x30]... actually
 * no — TEB is at gs:[0x00] (Self pointer) and PEB is at TEB+0x60 via the
 * ProcessEnvironmentBlock field. But the well-known shortcut is:
 *   gs:[0x60] == current PEB pointer.
 * This works because TEB layout has ProcessEnvironmentBlock at +0x60 on x64.
 * (Confirmed: TEB.ProcessEnvironmentBlock is at offset 0x60 on x64.) */
static inline uint64_t read_peb_gs(void) {
    uint64_t peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

uint64_t SPOOF_CALL peb_get_base(void) {
    return read_peb_gs();
}

uint64_t SPOOF_CALL peb_get_ldr(void) {
    uint64_t peb = peb_get_base();
    if (!peb) return 0;
    /* Basic sanity: PEB.Ldr should be a canonical user-mode address. */
    uint64_t ldr = *(uint64_t*)(peb + PEB_OFFSET_LDR);
    if (ldr < 0x10000ULL) return 0;
    return ldr;
}

/* ============================================================================
 *  Module list traversal
 * ============================================================================ */

/* Extract a peb_module_info_t from an LDR_DATA_TABLE_ENTRY_LOCAL.
 * Does not validate the entry (caller trusts the loader list). */
static void fill_module_info(const LDR_DATA_TABLE_ENTRY_LOCAL* e, peb_module_info_t* out) {
    out->base             = e->DllBase;
    out->entry_point      = e->EntryPoint;
    out->size_of_image    = e->SizeOfImage;
    out->time_date_stamp  = 0;  /* filled by pe_parser, not here — PEB doesn't carry it */
    out->name_len         = e->BaseDllName.Length;
    out->reserved         = 0;
    out->name_buffer      = e->BaseDllName.Buffer;
}

/* Hash the module name from an LDR entry. Returns the ROR13 hash. */
static uint64_t hash_entry_name(const LDR_DATA_TABLE_ENTRY_LOCAL* e) {
    if (!e->BaseDllName.Buffer || e->BaseDllName.Length < 2) return 0;
    return sphinx_hash_utf16((const uint16_t*)e->BaseDllName.Buffer,
                             e->BaseDllName.Length);
}

/* ============================================================================
 *  Lookup
 * ============================================================================ */

uint64_t SPOOF_CALL peb_find_module_by_hash(uint64_t name_hash) {
    if (name_hash == 0) return 0;

    uint64_t ldr = peb_get_ldr();
    if (!ldr) return 0;

    /* InLoadOrderModuleList: head is at ldr + 0x10. */
    const uint64_t head = ldr + PEB_LDR_OFFSET_INLOADORDER;
    uint64_t cur = *(uint64_t*)head;

    /* Guard against malformed / corrupted list — cap iterations. */
    int guard = 0;
    while (cur != head && cur != 0 && ++guard < 1024) {
        /* Entry address == address of InLoadOrderLinks (which is at offset 0)
         * inside LDR_DATA_TABLE_ENTRY_LOCAL. So we can cast directly. */
        const LDR_DATA_TABLE_ENTRY_LOCAL* e = (const LDR_DATA_TABLE_ENTRY_LOCAL*)cur;

        /* Skip entries with no base (dummy entries at the head of the list). */
        if (e->DllBase == 0) {
            cur = e->Flink;
            continue;
        }

        uint64_t h = hash_entry_name(e);
        if (h == name_hash) {
            SPOOF_LOG_VERBOSE("peb_find_module: hit hash=0x%016llx base=0x%llx",
                              (unsigned long long)name_hash,
                              (unsigned long long)e->DllBase);
            return e->DllBase;
        }

        cur = e->Flink;
    }
    SPOOF_LOG_VERBOSE("peb_find_module: miss hash=0x%016llx (visited %d)",
                      (unsigned long long)name_hash, guard);
    return 0;
}

int SPOOF_CALL peb_find_module_by_base(uint64_t base, peb_module_info_t* out) {
    if (base == 0) return 0;

    uint64_t ldr = peb_get_ldr();
    if (!ldr) return 0;

    const uint64_t head = ldr + PEB_LDR_OFFSET_INLOADORDER;
    uint64_t cur = *(uint64_t*)head;
    int guard = 0;

    while (cur != head && cur != 0 && ++guard < 1024) {
        const LDR_DATA_TABLE_ENTRY_LOCAL* e = (const LDR_DATA_TABLE_ENTRY_LOCAL*)cur;
        if (e->DllBase == base) {
            if (out) fill_module_info(e, out);
            return 1;
        }
        cur = e->Flink;
    }
    return 0;
}

/* ============================================================================
 *  Enumeration
 * ============================================================================ */

size_t SPOOF_CALL peb_enum_modules(peb_enum_callback_t callback, void* user_data) {
    if (!callback) return 0;

    uint64_t ldr = peb_get_ldr();
    if (!ldr) return 0;

    const uint64_t head = ldr + PEB_LDR_OFFSET_INLOADORDER;
    uint64_t cur = *(uint64_t*)head;
    size_t count = 0;
    int guard = 0;

    while (cur != head && cur != 0 && ++guard < 1024) {
        const LDR_DATA_TABLE_ENTRY_LOCAL* e = (const LDR_DATA_TABLE_ENTRY_LOCAL*)cur;
        if (e->DllBase != 0) {
            peb_module_info_t info;
            fill_module_info(e, &info);
            count++;
            if (callback(&info, user_data) != 0) break;
        }
        cur = e->Flink;
    }
    return count;
}

/* ============================================================================
 *  Convenience accessors
 * ============================================================================ */

uint64_t SPOOF_CALL peb_get_ntdll_base(void) {
    return peb_find_module_by_hash(spoof_hash_ntdll());
}

uint64_t SPOOF_CALL peb_get_kernel32_base(void) {
    return peb_find_module_by_hash(spoof_hash_kernel32());
}

uint64_t SPOOF_CALL peb_get_kernelbase_base(void) {
    return peb_find_module_by_hash(spoof_hash_kernelbase());
}

/* ============================================================================
 *  Debug dump
 * ============================================================================ */

/* Copy UTF-16 name to a local ASCII buffer (for printing). Truncates. */
static void utf16_to_ascii(const uint16_t* src, uint16_t byte_len,
                           char* dst, size_t dst_size) {
    size_t n = (size_t)(byte_len / 2);
    if (n >= dst_size) n = dst_size - 1;
    for (size_t i = 0; i < n; i++) {
        uint16_t c = src[i];
        dst[i] = (c < 0x80) ? (char)c : '?';
    }
    dst[n] = '\0';
}

static int dump_callback(const peb_module_info_t* info, void* user_data) {
    size_t* idx = (size_t*)user_data;
    char name_buf[64] = {0};
    if (info->name_buffer && info->name_len) {
        utf16_to_ascii((const uint16_t*)info->name_buffer,
                       info->name_len,
                       name_buf, sizeof(name_buf));
    }
    SPOOF_LOG_FN("[spoof][mod %2zu] base=0x%016llx size=0x%08x name=%s\n",
                 *idx,
                 (unsigned long long)info->base,
                 info->size_of_image,
                 name_buf[0] ? name_buf : "<unnamed>");
    (*idx)++;
    return 0;
}

void SPOOF_CALL peb_dump_modules(void) {
    SPOOF_LOG_FN("[spoof] PEB=%p LDR=%p\n",
                 (void*)peb_get_base(), (void*)peb_get_ldr());
    size_t idx = 0;
    peb_enum_modules(dump_callback, &idx);
    SPOOF_LOG_FN("[spoof] total: %zu modules\n", idx);
}
