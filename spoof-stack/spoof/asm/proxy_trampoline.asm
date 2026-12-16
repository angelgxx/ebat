; ============================================================================
;  stackspoof — single-file stack spoofing engine for Windows x64
;
;  File:      proxy_trampoline.asm
;  Syntax:    NASM (Win64 PE)
;  Build:     nasm -f win64 proxy_trampoline.asm -o proxy_trampoline.obj
;             (link with the rest of the engine via x86_64-w64-mingw32-ld
;              or any Win64 linker that understands COFF objects)
;
;  Purpose:
;    The naked assembly trampoline that:
;      1. Saves all callee-saved registers on the REAL stack.
;      2. Builds a fake call stack above `ctx->fake_stack_top`:
;           - zeroed shadow space (0x20 bytes)
;           - stack args (arg5+) at [fake_top + 0x20 + (i-5)*8]
;           - retaddr_base / retaddr_rtl above them
;           - jmp [rbx] gadget at [fake_top - 8]
;      3. Loads args 0..3 into RCX, RDX, R8, R9.
;      4. Switches RSP to the fake stack.
;      5. Jumps to target (not CALL — the fake stack already has the
;         return address; a CALL would re-push and corrupt RSP).
;      6. On return from target, execution resumes at the jmp [rbx] gadget,
;         which dispatches to .fixup via RBX.
;      7. .fixup restores the real RSP, optionally writes out_result,
;         restores callee-saved registers, and RETs to the C caller.
;
;  Calling convention (Windows x64 / Microsoft ABI):
;    On entry:
;      RCX = SpoofContext*       (ctx)
;      RDX = void*               (target)
;      R8  = uint32_t            (arg_count)
;      R9  = const uint64_t*     (args)
;      [RSP + 0x28] = const uint64_t*  (float_args)   — unused in CALL mode
;      [RSP + 0x30] = uint32_t         (float_count)  — unused in CALL mode
;      [RSP + 0x38] = uint64_t*        (out_result)
;
;    After `push rbp; mov rbp, rsp`:
;      [RBP + 0x30] = float_args
;      [RBP + 0x38] = float_count
;      [RBP + 0x40] = out_result
;
;  SpoofContext field offsets (verified by _Static_assert in spoof_types.h):
;      +0x00  fake_stack_top    (uint64_t)
;      +0x08  retaddr_rtl       (uint64_t)   — read below for validation only
;      +0x10  retaddr_base      (uint64_t)
;      +0x18  jmp_rbx_gadget    (uint64_t)
;      +0x20  syscall_gadget    (uint64_t)
;      +0x28  mode              (uint32_t)
;      +0x2C  syscall_number    (uint32_t)
;      +0x30  arg_count         (uint32_t)
;      +0x34  float_count       (uint32_t)
;      +0x38  fixup_addr        (uint64_t)   — unused; .fixup found via LEA
;      +0x40  flags             (uint32_t)
;
;  Register usage after prologue:
;      r12 = ctx              (preserved across target call)
;      r13 = target address   (reused after target returns to hold RAX)
;      r14 = arg_count
;      r15 = real RSP snapshot (after prologue, before fake stack switch)
;      rbx = fixup address    (for the jmp [rbx] gadget)
;
;    All of r12..r15, rbx, rsi, rdi, rbp are callee-saved; we push them
;    at entry and pop them at exit. The target is expected to preserve
;    them too (per ABI), which is what makes r15 = real_rsp survive.
;
;  Why we use `jmp target` instead of `call target`:
;    A `call` would push the return address onto the current RSP — which
;    is the fake stack. But we've already placed `jmp_rbx_gadget` at
;    [fake_top - 8], and `call` would push *another* address at
;    [fake_top - 0x10], corrupting the layout. Instead we simulate the
;    effect of `call` manually:
;       mov rsp, fake_top
;       sub rsp, 8              ; makes [RSP] == [fake_top - 8]
;       jmp target              ; target sees RSP == fake_top - 8
;    That is exactly what a `call target` would have done (push return
;    address, then jump) — except that the "return address" we
;    "pushed" is jmp_rbx_gadget, placed manually before the switch.
;
;  Why jmp [rbx] and not jmp [rax] or something else:
;    RBX is callee-saved, so the target preserves it across the call.
;    When target does `ret`, control goes to jmp_rbx_gadget, and at
;    that point RBX still holds our fixup address. A `jmp [rbx]`
;    instruction then lands us in .fixup. If we used a caller-saved
;    register (rax/rcx/rdx/etc.), the target would have clobbered it.
;
;  The .fixup handler:
;    At .fixup, RAX holds the target's return value. R15 holds the real
;    RSP snapshot. We:
;      1. mov rsp, r15                 ; restore real RSP
;      2. mov r13, rax                 ; save target return
;      3. store r13 into *out_result   ; if out_result != NULL
;      4. add rsp, 0x40                ; skip local area
;      5. pop r15..rbx, rbp            ; restore callee-saved
;      6. mov rax, r13                 ; put return value back in RAX
;      7. ret                          ; return to C caller
; ============================================================================

default rel

section .text

global asm_proxy

; ----------------------------------------------------------------------------
; void asm_proxy(SpoofContext* ctx, void* target, uint32_t arg_count,
;                const uint64_t* args, const uint64_t* float_args,
;                uint32_t float_count, uint64_t* out_result)
; ----------------------------------------------------------------------------
asm_proxy:
    ; ---- Prologue: save callee-saved registers and reserve local space ----
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 0x40

    ; r15 = real RSP snapshot (post-prologue, pre-fake-stack).
    ; We'll restore it in .fixup. Because r15 is callee-saved, the
    ; target function will preserve it across the call.
    mov     r15, rsp

    ; ---- Save incoming parameters into callee-saved regs / locals ----
    mov     r12, rcx                    ; ctx
    mov     r13, rdx                    ; target
    mov     r14, r8                     ; arg_count
    mov     [rbp - 0x40], r9            ; args_ptr (local)

    mov     rax, [rbp + 0x30]           ; float_args (5th incoming arg)
    mov     [rbp - 0x48], rax
    mov     rax, [rbp + 0x38]           ; float_count (6th incoming arg)
    mov     [rbp - 0x50], rax
    mov     rax, [rbp + 0x40]           ; out_result (7th incoming arg)
    mov     [rbp - 0x58], rax

    ; ---- Zero the shadow space on the fake stack ----
    ;
    ; Layout (all offsets relative to fake_top):
    ;   [fake_top + 0x00 .. +0x1F]   = shadow space (zeroed here)
    ;   [fake_top + 0x20 .. +0x20+N] = stack args 5+ (copied below)
    ;   [fake_top - 8]               = jmp_rbx_gadget (written below)
    ;
    mov     rax, [r12]                  ; rax = fake_top
    xor     rcx, rcx
    mov     [rax + 0x00], rcx
    mov     [rax + 0x08], rcx
    mov     [rax + 0x10], rcx
    mov     [rax + 0x18], rcx

    ; ---- Copy stack args (arg5+) into [fake_top + 0x20 .. ] ----
    ;
    ; args_ptr = [rbp - 0x40]
    ; stack_arg_count = arg_count - 4 (if positive)
    ;
    mov     rsi, [rbp - 0x40]           ; rsi = args_ptr
    lea     rdi, [rax + 0x20]           ; rdi = fake_top + 0x20 (dest)
    mov     rcx, r14
    sub     rcx, 4
    jle     .no_stack_args              ; skip if arg_count <= 4

    xor     rbx, rbx                    ; i = 0
.copy_loop:
    mov     rdx, [rsi + rbx*8 + 0x20]   ; args[4 + i]
    mov     [rdi + rbx*8], rdx          ; dest[i] = args[4 + i]
    inc     rbx
    cmp     rbx, rcx
    jl      .copy_loop
.no_stack_args:

    ; ---- Write the jmp [rbx] gadget address at [fake_top - 8] ----
    ;
    ; This simulates the return address that a `call target` would push.
    ; It lives *below* the fake_top (at fake_top - 8), which is where
    ; RSP will be after the proxy does `mov rsp, fake_top; sub rsp, 8`.
    ;
    mov     rax, [r12]                  ; rax = fake_top
    mov     rdx, [r12 + 0x18]           ; rdx = jmp_rbx_gadget
    mov     [rax - 8], rdx

    ; ---- Load args[0..3] into RCX, RDX, R8, R9 ----
    ;
    ; Per Windows x64 ABI, the first four integer/pointer arguments go
    ; into these registers. Anything beyond index 3 is already on the
    ; fake stack (copied above).
    ;
    mov     rsi, [rbp - 0x40]           ; rsi = args_ptr
    xor     rcx, rcx
    xor     rdx, rdx
    xor     r8,  r8
    xor     r9,  r9

    cmp     r14, 1
    jb      .g0
    mov     rcx, [rsi + 0x00]           ; args[0]
.g0:
    cmp     r14, 2
    jb      .g1
    mov     rdx, [rsi + 0x08]           ; args[1]
.g1:
    cmp     r14, 3
    jb      .g2
    mov     r8,  [rsi + 0x10]           ; args[2]
.g2:
    cmp     r14, 4
    jb      .g3
    mov     r9,  [rsi + 0x18]           ; args[3]
.g3:

    ; ---- Set RBX to the fixup label (for the jmp [rbx] gadget) ----
    ;
    ; `lea rbx, [.fixup]` produces a RIP-relative address of the label.
    ; Since RBX is callee-saved, the target will preserve it across the
    ; call; when we eventually reach the jmp [rbx] gadget, RBX still
    ; points at .fixup.
    ;
    lea     rbx, [.fixup]

    ; ---- Switch RSP to the fake stack ----
    ;
    ; We do `mov rsp, fake_top` then `sub rsp, 8`. Now RSP == fake_top - 8,
    ; and [RSP] == jmp_rbx_gadget (written above). Inside target, the
    ; processor sees this layout as if it had been called from a
    ; legitimate frame whose return address was jmp_rbx_gadget.
    ;
    mov     rsp, [r12]
    sub     rsp, 8

    ; ---- Jump to target (NOT call) ----
    ;
    ; A `call` would push another return address on the fake stack,
    ; shifting RSP and corrupting the layout. We've already arranged
    ; the stack as if a `call` had occurred, so `jmp` is correct.
    ;
    jmp     r13

    ; ------------------------------------------------------------------------
    ; .fixup — landing pad after target returns via jmp [rbx]
    ;
    ; At this point:
    ;   - RAX = target's return value
    ;   - R13 = target address (still, because target preserved it)
    ;   - R15 = real RSP snapshot (target preserved it)
    ;   - R12 = ctx (preserved)
    ;   - R14 = arg_count (preserved)
    ;   - RBX = fixup label (preserved, that's how we got here)
    ;   - RSP = fake stack pointer (still pointing at fake_top - 8)
    ; ------------------------------------------------------------------------
.fixup:
    ; Restore the real RSP. The fake stack is discarded.
    mov     rsp, r15

    ; Save target's return value — we'll put it back in RAX at the end.
    mov     r13, rax

    ; Optionally store the return value to *out_result.
    mov     rax, [rbp - 0x58]           ; rax = out_result
    test    rax, rax
    jz      .no_out
    mov     [rax], r13                  ; *out_result = target's RAX
.no_out:

    ; ---- Epilogue: restore callee-saved and return ----
    add     rsp, 0x40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp

    ; Put target's return value into RAX (as the C caller expects).
    mov     rax, r13

    ; Return to C caller. The original return address (pushed by the
    ; C caller's `call asm_proxy`) is now at [RSP], so this RET takes
    ; us back to spoof_call().
    ret

; ============================================================================
;  Note on .fixup reachability
;
;  Control reaches .fixup NOT via a `ret` from the target (the target's
;  `ret` pops jmp_rbx_gadget from [RSP] and jumps to it; that gadget then
;  does `jmp [rbx]` which lands at .fixup). So we never see a standard
;  "return from call" here — we're jumped to.
;
;  The address of .fixup is loaded via `lea rbx, [.fixup]` at the
;  appropriate moment (just before switching RSP), and RBX is callee-saved
;  so it survives the target call.
;
;  This file has no `.note.GNU-stack` directive because we're targeting
;  Win64 PE/COFF, not ELF. NASM will emit a plain .text section — no
;  exec-stack warning issues on Windows.
; ============================================================================
