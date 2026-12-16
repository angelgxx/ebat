.intel_syntax noprefix

.text
.globl SpoofCall
.def SpoofCall; .scl 2; .type 32; .endef

// SpoofCall(target=rcx, argc=rdx, fakeRet=r8,
//           arg0=r9, arg1=[S+0x28], arg2=[S+0x30], arg3=[S+0x38],
//           arg4=[S+0x40], arg5=[S+0x48], ...)
//
// Builds a fake stack frame at [rsp]:
//   [fake+0x00] = fakeRet   (target's fake return address, a `ret` gadget)
//   [fake+0x08] = .thunk    (continuation, entered after fakeRet's ret)
//   [fake+0x28] = arg4, [fake+0x30] = arg5, ...  (target's stack args)
// then jumps to target with rsp = fake. When target returns:
//   target -> fakeRet (ret) -> .thunk -> restores regs/rsp -> returns to main.

SpoofCall:
    push rbx
    push rbp
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    // rsp = S - 0x40
    mov r15, rsp            // r15 = S - 0x40 (restore base, preserved by callee)
    mov r12, rcx            // target
    mov r13, rdx            // argc
    mov r14, r8             // fakeRet (ret gadget)
    mov rbx, r9             // arg0 (save before we clobber r9)

    xor eax, eax
    cmp r13, 4
    jbe 1f
    lea rax, [r13 - 4]      // n = argc - 4 (number of stack args)
1:
    // frame size = align16(0x28 + n*8); leaves rsp 8 mod 16 (as at a call entry)
    lea r10, [rax*8 + 0x28]
    add r10, 0x0F
    and r10, -16
    sub rsp, r10            // rsp = fake

    mov [rsp], r14          // [fake+0x00] = fakeRet
    lea r11, [rip + .thunk]
    mov [rsp + 8], r11      // [fake+0x08] = continuation
    mov qword ptr [rsp + 0x10], 0
    mov qword ptr [rsp + 0x18], 0
    mov qword ptr [rsp + 0x20], 0

    // copy stack args arg[4..] to [fake+0x28...]
    test rax, rax
    jz 3f
    xor ecx, ecx
2:
    mov rdx, [r15 + 0x80 + rcx*8]
    mov [rsp + 0x28 + rcx*8], rdx
    inc rcx
    cmp rcx, rax
    jb 2b
3:
    // register args
    mov rcx, rbx            // arg0
    mov rdx, [r15 + 0x68]   // arg1
    mov r8,  [r15 + 0x70]   // arg2
    mov r9,  [r15 + 0x78]   // arg3

    jmp r12

.thunk:
    // entered via fakeRet's ret; r15 (preserved by target) = S - 0x40
    mov rsp, r15
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    ret
