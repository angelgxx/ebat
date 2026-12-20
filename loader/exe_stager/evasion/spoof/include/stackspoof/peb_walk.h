#ifndef STACKSPOOF_PEB_WALK_H
#define STACKSPOOF_PEB_WALK_H

#include <stackspoof/spoof_types.h>

#ifdef __cplusplus
extern "C" {
#endif


typedef struct peb_module_info {
    uint64_t base;            /* DllBase                                          */
    uint64_t entry_point;     /* AddressOfEntryPoint (if PE is well-formed)       */
    uint32_t size_of_image;   /* SizeOfImage from optional header                 */
    uint32_t time_date_stamp; /* TimeDateStamp from file header                   */
    uint16_t name_len;        /* Length of BaseDllName in bytes (UTF-16)          */
    uint16_t reserved;
    uint64_t name_buffer;     /* Pointer to UTF-16 name buffer (in-process memory) */
} peb_module_info_t;

/* ============================================================================
 *  PEB access
 * ============================================================================ */

/**
 * peb_get_base — return the address of the current thread's PEB.
 *
 * Reads gs:[0x60] on x64. This is the standard way to get the PEB without
 * any API call.
 *
 * @return PEB address. Never NULL on a valid Windows process.
 */
uint64_t SPOOF_CALL peb_get_base(void);

/**
 * peb_get_ldr — return the address of the PEB_LDR_DATA structure.
 *
 * Equivalent to: *(uint64_t*)(peb_get_base() + 0x18).
 *
 * @return LDR address, or 0 if the PEB looks malformed.
 */
uint64_t SPOOF_CALL peb_get_ldr(void);

/* ============================================================================
 *  Module lookup
 * ============================================================================ */

/**
 * peb_find_module_by_hash — find a module by its ROR13-hashed name.
 *
 * Walks the InLoadOrderModuleList, hashing each module's BaseDllName
 * (UTF-16) with sphinx_hash_utf16, and returns the first match.
 *
 * The hash function is the same one used by sphinx_hash_ascii for ASCII
 * module names — so `sphinx_hash_ascii("ntdll.dll")` == the hash that
 * peb_find_module_by_hash expects for ntdll.
 *
 * @param name_hash  ROR13 hash of the module name (e.g. spoof_hash_ntdll()).
 *
 * @return Module base address (DllBase), or 0 if not found.
 *
 * Performance: the InLoadOrderModuleList typically has 40-80 entries on
 * a modern Windows desktop; each hash is ~10 iterations of ROR13 over
 * a short name. Total cost is a few microseconds.
 *
 * Thread safety: reads process-private data structures that are not
 * concurrently modified after process startup. Safe to call from any
 * thread (though the module list can technically be modified by LdrLoadDll
 * on other threads — the worst case is a missed lookup, not corruption).
 */
uint64_t SPOOF_CALL peb_find_module_by_hash(uint64_t name_hash);

/**
 * peb_find_module_by_base — find a module descriptor by its base address.
 *
 * Useful when you already have a base address (e.g. from the ELF-style
 * scan) and want the full info (size, timestamp, name).
 *
 * @param base  Module base address.
 * @param out   Optional. If non-NULL, receives the full module info.
 *
 * @return 1 if found, 0 if not.
 */
int SPOOF_CALL peb_find_module_by_base(uint64_t base, peb_module_info_t* out);

/* ============================================================================
 *  Enumeration
 * ============================================================================ */

/**
 * peb_enum_modules — enumerate all loaded modules.
 *
 * Calls `callback` for each module in InLoadOrderModuleList, in load order
 * (which is roughly: exe, ntdll, kernel32, kernelbase, ...). Stops early
 * if the callback returns non-zero.
 *
 * @param callback  Called for each module. Return non-zero to stop.
 * @param user_data Passed through to callback unchanged.
 *
 * @return Number of modules visited (including the one that stopped the
 *         enumeration, if the callback returned non-zero).
 */
typedef int (*peb_enum_callback_t)(const peb_module_info_t* info, void* user_data);
size_t SPOOF_CALL peb_enum_modules(peb_enum_callback_t callback, void* user_data);

/* ============================================================================
 *  Convenience accessors
 * ============================================================================ */

/**
 * peb_get_ntdll_base — shortcut for peb_find_module_by_hash(spoof_hash_ntdll()).
 *
 * @return ntdll.dll base address, or 0 if not found.
 */
uint64_t SPOOF_CALL peb_get_ntdll_base(void);

/**
 * peb_get_kernel32_base — shortcut for peb_find_module_by_hash(spoof_hash_kernel32()).
 *
 * @return kernel32.dll base address, or 0 if not found.
 */
uint64_t SPOOF_CALL peb_get_kernel32_base(void);

/**
 * peb_get_kernelbase_base — shortcut for peb_find_module_by_hash(spoof_hash_kernelbase()).
 *
 * @return kernelbase.dll base address, or 0 if not found.
 */
uint64_t SPOOF_CALL peb_get_kernelbase_base(void);

/* ============================================================================
 *  Debug
 * ============================================================================ */

/**
 * peb_dump_modules — print all loaded modules to stderr.
 *
 * Diagnostic helper. Prints index, base, size, timestamp, and name of
 * each module in the InLoadOrderModuleList. Useful during bring-up to
 * confirm the PEB walk works and the hash comparison finds the expected
 * modules.
 */
void SPOOF_CALL peb_dump_modules(void);

#ifdef __cplusplus
}
#endif

#endif /* STACKSPOOF_PEB_WALK_H */
