.code

PUBLIC RGSyscall

RGSyscall PROC
    mov     r10, rcx
    mov     eax, dword ptr [rsp+60h]
    mov     r11, qword ptr [rsp+68h]
    jmp     r11
RGSyscall ENDP

END