; ============================================================================
;  stackspoof — single-file stack spoofing engine for Windows x64
;
;  File:      proxy_trampoline.asm   (MASM syntax, assembled by ml64 / llvm-ml64)
;
;  void asm_proxy(SpoofContext* ctx, void* target, uint32_t arg_count,
;                 const uint64_t* args, const uint64_t* float_args,
;                 uint32_t float_count, uint64_t* out_result)
;
;  Builds a fake call stack above ctx->fake_stack_top, loads args 0..3 into
;  RCX/RDX/R8/R9, switches RSP to the fake stack and jumps to target. On
;  return from target, the `jmp rbx`/`call rbx` gadget placed at
;  [fake_top - 8] transfers control to .fixup (via RBX, which is callee-saved
;  and therefore preserved by the target). .fixup restores the real RSP,
;  stores the target's RAX to *out_result, restores callee-saved registers and
;  returns to the C caller.
;
;  SpoofContext field offsets:
;      +0x00  fake_stack_top
;      +0x08  retaddr_rtl
;      +0x10  retaddr_base
;      +0x18  jmp_rbx_gadget
;      +0x20  syscall_gadget
;      +0x28  mode
;      +0x2C  syscall_number
;      +0x30  arg_count
;      +0x34  float_count
;      +0x38  fixup_addr
;      +0x40  flags
; ============================================================================

.code

PUBLIC asm_proxy

asm_proxy PROC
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
    sub     rsp, 64

    mov     r15, rsp                    ; r15 = real RSP snapshot

    ; ---- Save incoming parameters into callee-saved regs / locals ----
    mov     r12, rcx                    ; ctx
    mov     r13, rdx                    ; target
    mov     r14, r8                     ; arg_count
    mov     [rbp - 64], r9              ; args_ptr

    mov     rax, [rbp + 48]             ; float_args  (5th incoming arg)
    mov     [rbp - 72], rax
    mov     rax, [rbp + 56]             ; float_count (6th incoming arg)
    mov     [rbp - 80], rax
    mov     rax, [rbp + 64]             ; out_result  (7th incoming arg)
    mov     [rbp - 88], rax

    ; ---- Zero the shadow space on the fake stack ----
    mov     rax, [r12]                  ; rax = fake_top
    xor     rcx, rcx
    mov     [rax], rcx
    mov     [rax + 8], rcx
    mov     [rax + 16], rcx
    mov     [rax + 24], rcx

    ; ---- Copy stack args (arg5+) into [fake_top + 0x20 ..] ----
    mov     rsi, [rbp - 64]             ; rsi = args_ptr
    lea     rdi, [rax + 32]             ; rdi = fake_top + 0x20
    mov     rcx, r14
    sub     rcx, 4
    jle     no_stack_args

    xor     rbx, rbx
copy_loop:
    mov     rdx, [rsi + rbx*8 + 32]     ; args[4 + i]
    mov     [rdi + rbx*8], rdx
    inc     rbx
    cmp     rbx, rcx
    jl      copy_loop
no_stack_args:

    ; ---- Write the return gadget address at [fake_top - 8] ----
    mov     rax, [r12]
    mov     rdx, [r12 + 24]             ; jmp_rbx_gadget
    mov     [rax - 8], rdx

    ; ---- Load args[0..3] into RCX, RDX, R8, R9 ----
    mov     rsi, [rbp - 64]
    xor     rcx, rcx
    xor     rdx, rdx
    xor     r8, r8
    xor     r9, r9

    cmp     r14, 1
    jb      g0
    mov     rcx, [rsi]
g0:
    cmp     r14, 2
    jb      g1
    mov     rdx, [rsi + 8]
g1:
    cmp     r14, 3
    jb      g2
    mov     r8, [rsi + 16]
g2:
    cmp     r14, 4
    jb      g3
    mov     r9, [rsi + 24]
g3:

    ; ---- RBX = address of fixup (callee-saved, preserved by target) ----
    mov     rbx, [r12 + 38h]            ; ctx->fixup_addr

    ; ---- Switch RSP to the fake stack and jump to target ----
    mov     rsp, [r12]
    sub     rsp, 8
    jmp     r13

asm_proxy ENDP

    ; ------------------------------------------------------------------------
    ; fixup — landing pad after target returns via the jmp/call-rbx gadget.
    ; Kept outside asm_proxy PROC so it is a module-level PUBLIC symbol that
    ; both ml64 (MASM) and llvm-ml64 can resolve.
    ; ------------------------------------------------------------------------
spoof_fixup:
PUBLIC spoof_fixup
    mov     rsp, r15                    ; restore real RSP
    mov     r13, rax                    ; save target return value

    mov     rax, [rbp - 88]             ; out_result
    test    rax, rax
    jz      no_out
    mov     [rax], r13
no_out:

    ; ---- Epilogue: restore callee-saved and return ----
    add     rsp, 64
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp

    mov     rax, r13                    ; target's return value
    ret

END
