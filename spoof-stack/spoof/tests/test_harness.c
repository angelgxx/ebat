#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <stackspoof/stackspoof.h>
#include <stackspoof/spoof_config.h>
#include <stackspoof/peb_walk.h>
#include <stackspoof/module_info.h>
#include <stackspoof/pe_parser.h>
#include <stackspoof/hash_tables.h>

typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef void*    PVOID;
typedef ULONG*   PULONG;

typedef USHORT (__stdcall *RtlCaptureStackBackTrace_t)(
    ULONG  FramesToSkip,
    ULONG  FramesToCapture,
    PVOID* BackTrace,
    PULONG BackTraceHash
);

static RtlCaptureStackBackTrace_t g_capture = NULL;

/* Resolve RtlCaptureStackBackTrace from ntdll. Returns 1 on success. */
static int resolve_capture_function(void) {
    if (g_capture) return 1;

    uint64_t ntdll_base = peb_get_ntdll_base();
    if (!ntdll_base) {
        fprintf(stderr, "[harness] ntdll not found via PEB\n");
        return 0;
    }

    pe_view_t view;
    if (pe_parse(ntdll_base, &view) != SPOOF_OK) {
        fprintf(stderr, "[harness] failed to parse ntdll\n");
        return 0;
    }

    /* Use the engine's own hash for RtlCaptureStackBackTrace. */
    uint64_t hash = spoof_hash_get(HASH_ID_RTL_CAPTURE_STACK_BACK_TRACE);
    if (!hash) {
        /* Fallback: compute the hash ourselves via the same ROR13. */
        extern uint64_t sphinx_hash_ascii(const char* s);
        hash = sphinx_hash_ascii("RtlCaptureStackBackTrace");
    }

    uint64_t addr = pe_resolve_export_full(&view, hash);
    if (!addr) {
        fprintf(stderr, "[harness] RtlCaptureStackBackTrace not resolved\n");
        return 0;
    }

    g_capture = (RtlCaptureStackBackTrace_t)addr;
    printf("[harness] RtlCaptureStackBackTrace @ 0x%016llx (ntdll + 0x%llx)\n",
           (unsigned long long)addr,
           (unsigned long long)(addr - ntdll_base));
    return 1;
}


static int g_capture_count = 0;

static void capture_and_print(const char* label) {
    if (!g_capture) {
        printf("  [%s] capture function not resolved\n", label);
        return;
    }

    PVOID frames[32];
    ULONG hash = 0;

    USHORT n = g_capture(0, 32, frames, &hash);

    printf("  [%s] captured %u frames (hash=0x%08x):\n", label, n, hash);
    for (USHORT i = 0; i < n; i++) {
        printf("    frame[%2u] = 0x%016llx\n",
               i, (unsigned long long)(uintptr_t)frames[i]);
    }
}


static uint64_t __attribute__((noinline))
test_target(uint64_t a, uint64_t b, uint64_t c,
            uint64_t d, uint64_t e, uint64_t f) {
    /* We call a helper to capture — this adds one frame to the stack,
     * which we'll see in the output. That's intentional: we want to
     * observe the frames around the call. */
    capture_and_print(g_capture_count == 0 ? "direct" : "spoofed");
    g_capture_count++;

    return a + b + c + d + e + f;
}

static int run_scenario(const char* name, void* target,
                        uint32_t arg_count, const uint64_t* args) {
    printf("\n===== %s =====\n", name);
    printf("  target = 0x%016llx, arg_count = %u\n",
           (unsigned long long)(uintptr_t)target, arg_count);

    uint64_t result = 0;
    spoof_status_t st = spoof_call(target, arg_count, args, &result);

    printf("  spoof_call returned status=%d (SPOOF_OK=%d), result=%llu\n",
           (int)st, (int)SPOOF_OK, (unsigned long long)result);

    return st == SPOOF_OK ? 0 : 1;
}

/* ============================================================================
 *  Main
 * ============================================================================ */

int main(void) {
    printf("stackspoof test harness\n");
    printf("engine version: %s (abi v%u)\n",
           spoof_engine_version_string(), spoof_engine_abi_version());

    /* ---- 1. Resolve RtlCaptureStackBackTrace manually ---- */
    if (!resolve_capture_function()) {
        fprintf(stderr, "FATAL: cannot resolve capture function\n");
        return 1;
    }

    /* ---- 2. Init engine ---- */
    printf("\n[harness] spoof_engine_init()...\n");
    spoof_init_params_t params = SPOOF_INIT_PARAMS_DEFAULT;
    spoof_status_t st = spoof_engine_init(&params);
    printf("[harness] init status = %d\n", (int)st);
    if (st != SPOOF_OK) {
        fprintf(stderr, "FATAL: init failed (status=0x%x)\n", (int)st);
        return 1;
    }

    /* ---- 3. Dump anchors ---- */
    printf("\n[harness] anchor dump:\n");
    spoof_debug_dump_anchors();

    /* ---- 4. Test 1: direct call (no spoof) ---- */
    printf("\n[harness] ---- Test 1: DIRECT call (baseline) ----\n");
    g_capture_count = 0;

    uint64_t args[6] = {1, 2, 3, 4, 5, 6};
    uint64_t direct_result = test_target(1, 2, 3, 4, 5, 6);
    printf("  direct call returned %llu\n",
           (unsigned long long)direct_result);

    /* ---- 5. Test 2: spoofed call, 6 args (2 on stack) ---- */
    printf("\n[harness] ---- Test 2: SPOOFED call with 6 args ----\n");
    g_capture_count = 1;  /* triggers "spoofed" label in target */
    run_scenario("spoofed-6-args", (void*)test_target, 6, args);

    /* ---- 6. Test 3: spoofed call, 4 args (no stack args) ---- */
    printf("\n[harness] ---- Test 3: SPOOFED call with 4 args ----\n");
    g_capture_count = 1;
    uint64_t args4[4] = {10, 20, 30, 40};
    run_scenario("spoofed-4-args", (void*)test_target, 4, args4);

    /* ---- 7. Test 4: spoofed call, 0 args ---- */
    printf("\n[harness] ---- Test 4: SPOOFED call with 0 args ----\n");
    g_capture_count = 1;
    run_scenario("spoofed-0-args", (void*)test_target, 0, NULL);

    /* ---- 8. Test 5: spoofed call, 16 args (max) ---- */
    printf("\n[harness] ---- Test 5: SPOOFED call with 16 args (max) ----\n");
    g_capture_count = 1;
    uint64_t args16[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    run_scenario("spoofed-16-args", (void*)test_target, 16, args16);

    /* ---- 9. Test 6: repeated spoof calls (stability) ---- */
    printf("\n[harness] ---- Test 6: repeated spoofed calls (stability) ----\n");
    g_capture_count = 1;
    int failures = 0;
    for (int i = 0; i < 1000; i++) {
        uint64_t r = 0;
        uint64_t a[6] = {i, i+1, i+2, i+3, i+4, i+5};
        spoof_status_t s = spoof_call((void*)test_target, 6, a, &r);
        if (s != SPOOF_OK || r != (uint64_t)(i + i+1 + i+2 + i+3 + i+4 + i+5)) {
            failures++;
            if (failures <= 5) {
                printf("  iter %d: FAIL st=%d r=%llu\n",
                       i, (int)s, (unsigned long long)r);
            }
        }
    }
    printf("  1000 iterations, %d failures\n", failures);

    /* ---- 10. Cleanup ---- */
    spoof_engine_shutdown();
    printf("\n[harness] done.\n");
    return failures == 0 ? 0 : 1;
}
