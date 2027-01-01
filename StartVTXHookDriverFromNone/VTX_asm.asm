extern VmExitHandler : Proc
extern FillMachineFrame: Proc

.code

BACKUP_REGISTERS Macro baseAddrReg
	movaps xmmword ptr [baseAddrReg + 000h], xmm0
	movaps xmmword ptr [baseAddrReg + 010h], xmm1
	movaps xmmword ptr [baseAddrReg + 020h], xmm2
	movaps xmmword ptr [baseAddrReg + 030h], xmm3
	movaps xmmword ptr [baseAddrReg + 040h], xmm4
	movaps xmmword ptr [baseAddrReg + 050h], xmm5
	movaps xmmword ptr [baseAddrReg + 060h], xmm6
	movaps xmmword ptr [baseAddrReg + 070h], xmm7
	movaps xmmword ptr [baseAddrReg + 080h], xmm8
	movaps xmmword ptr [baseAddrReg + 090h], xmm9
	movaps xmmword ptr [baseAddrReg + 0A0h], xmm10
	movaps xmmword ptr [baseAddrReg + 0B0h], xmm11
	movaps xmmword ptr [baseAddrReg + 0C0h], xmm12
	movaps xmmword ptr [baseAddrReg + 0D0h], xmm13
	movaps xmmword ptr [baseAddrReg + 0E0h], xmm14
	movaps xmmword ptr [baseAddrReg + 0F0h], xmm15
	mov [baseAddrReg + 100h], r15
	mov [baseAddrReg + 108h], r14
	mov [baseAddrReg + 110h], r13
	mov [baseAddrReg + 118h], r12
	mov [baseAddrReg + 120h], r11
	mov [baseAddrReg + 128h], r10
	mov [baseAddrReg + 130h], r9
	mov [baseAddrReg + 138h], r8
	mov [baseAddrReg + 140h], rbp
	mov [baseAddrReg + 148h], rsi
	mov [baseAddrReg + 150h], rdi
	mov [baseAddrReg + 158h], rdx
	mov [baseAddrReg + 160h], rcx
	mov [baseAddrReg + 168h], rbx
Endm

RESTORE_REGISTERS Macro baseAddrReg
	movaps xmm0, xmmword ptr [baseAddrReg + 000h]
	movaps xmm1, xmmword ptr [baseAddrReg + 010h]
	movaps xmm2, xmmword ptr [baseAddrReg + 020h]
	movaps xmm3, xmmword ptr [baseAddrReg + 030h]
	movaps xmm4, xmmword ptr [baseAddrReg + 040h]
	movaps xmm5, xmmword ptr [baseAddrReg + 050h]
	movaps xmm6, xmmword ptr [baseAddrReg + 060h]
	movaps xmm7, xmmword ptr [baseAddrReg + 070h]
	movaps xmm8, xmmword ptr [baseAddrReg + 080h]
	movaps xmm9, xmmword ptr [baseAddrReg + 090h]
	movaps xmm10, xmmword ptr [baseAddrReg + 0A0h]
	movaps xmm11, xmmword ptr [baseAddrReg + 0B0h] 
	movaps xmm12, xmmword ptr [baseAddrReg + 0C0h] 
	movaps xmm13, xmmword ptr [baseAddrReg + 0D0h]
	movaps xmm14, xmmword ptr [baseAddrReg + 0E0h]
	movaps xmm15, xmmword ptr [baseAddrReg + 0F0h]
	mov r15, [baseAddrReg + 100h]
	mov r14, [baseAddrReg + 108h]
	mov r13, [baseAddrReg + 110h]
	mov r12, [baseAddrReg + 118h]
	mov r11, [baseAddrReg + 120h]
	mov r10, [baseAddrReg + 128h]
	mov r9, [baseAddrReg + 130h] 
	mov r8, [baseAddrReg + 138h]
	mov rbp, [baseAddrReg + 140h]
	mov rsi, [baseAddrReg + 148h] 
	mov rdi, [baseAddrReg + 150h]
	mov rdx, [baseAddrReg + 158h]
	mov rcx, [baseAddrReg + 160h]
	mov rbx, [baseAddrReg + 168h]
Endm

ALLOC_STACK_AND_CALL Macro functionName, stackSize

sub rsp, stackSize
call functionName
add rsp, stackSize

Endm

_mylgdt Proc
sub rsp, 10h
mov word ptr [rsp], dx
mov qword ptr [rsp + 2], rcx
lgdt fword ptr [rsp]
add rsp, 10h
ret
_mylgdt Endp

_mylidt Proc
sub rsp, 10h
mov word ptr [rsp], dx
mov qword ptr [rsp + 2], rcx
lidt fword ptr [rsp]
add rsp, 10h
ret
_mylidt Endp

_mysgdt Proc
	;执行存储寄存器数据只需要10个字节，这里方便一点
	sub rsp, 10h
	sgdt [rsp]
	;取limit
	mov ax, [rsp]
	mov word ptr [rdx], ax
	;取base
	mov rax, [rsp + 2]
	mov qword ptr [rcx], rax
	;还原栈
	add rsp, 10h
	ret
_mysgdt Endp

_mysidt Proc
;执行存储寄存器数据只需要10个字节，这里方便一点
	sub rsp, 10h
	sidt [rsp]
	;取limit
	mov ax, [rsp]
	mov word ptr [rdx], ax
	;取base
	mov rax, [rsp + 2]
	mov qword ptr [rcx], rax
	;还原栈
	add rsp, 10h
	ret
_mysidt Endp
	
_mysldt Proc
	sldt ax
	mov word ptr [rcx], ax
	ret
_mysldt Endp

_mystr Proc
	str ax
	mov word ptr [rcx], ax
	ret
_mystr Endp

_cs_selector Proc
	mov ax,cs
	ret
_cs_selector Endp

_ds_selector Proc
	mov ax,ds
	ret
_ds_selector Endp

_es_selector Proc
	mov ax,es
	ret
_es_selector Endp

_fs_selector Proc
	mov ax,fs
	ret
_fs_selector Endp

_gs_selector Proc
	mov ax,gs
	ret
_gs_selector Endp

_ss_selector Proc
	mov ax,ss
	ret
_ss_selector Endp

_save_or_load_regs Proc	
	BACKUP_REGISTERS rcx
	
	;取当前Rflags
	pushfq
	mov rax, [rsp]
	mov [rcx + 178h], rax
	popfq

	;把rip指向判断是否load寄存器的位置
	mov rax, offset if_load_regs
	mov [rcx + 180h], rax
	
	;取函数返回之后的第一条地址
	;如果是进入虚拟化之后执行到if_load_regs时，这个会作为load寄存器之后的执行地址
	mov rax, [rsp]
	mov [rcx + 190h], rax

	;取函数返回之后的rsp，加8抵消call压入的返回地址
	;如果是进入虚拟化之后执行到if_load_regs时，这个会作为最后还原的rsp
	mov rax, rsp
	add rax, 8h
	mov [rcx + 188h], rax

	push 0
if_load_regs:
	pop rax
	test rax, rax
	jz return

	RESTORE_REGISTERS rax

	;rax 不还原
	;mov rax, [rcx + 170h]

	;还原rflags
	push qword ptr [rcx + 178h]
	popfq
	;还原rsp
	mov rsp, [rax + 188h]
	;还原rax
	mov rax, [rax + 170h]
	jmp qword ptr [rcx + 190h]

return:
	;还原rax
	mov rax, [rcx + 170h]
	ret
_save_or_load_regs Endp

VmEntry Proc Frame
    ; Reserve a fixed stack frame. The top of stack1 (top - 0x50) is a
    ; MACHINE_FRAME updated by FillMachineFrame on every VM exit; the
    ; unwind entry below lets WinDbg unwind from the VMM back to the guest.
    .pushframe
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    ; Save guest RAX in the local frame before using it as a base pointer.
    mov [rsp + 20h], rax
    mov rax, [rsp + 68h]
    BACKUP_REGISTERS rax
    mov rcx, [rsp + 20h]
    mov [rax + 170h], rcx

    ; Fill the machine frame with the current guest RIP/RSP/RFLAGS.
    lea rcx, [rsp + 40h]
    mov rdx, [rsp + 68h]
    mov r8, [rsp + 78h]
    call FillMachineFrame

    ; Dispatch the VM exit.
    mov rcx, [rsp + 78h]
    mov rdx, [rsp + 68h]
    call VmExitHandler

    ; Restore guest general-purpose and XMM registers.
    mov rax, [rsp + 68h]
    RESTORE_REGISTERS rax

    ; Non-zero extraInfo1 asks VmEntry to leave virtualization.
    mov rax, [rsp + 68h]
    mov rax, [rax + 190h]
    test rax, rax
    jnz exit_virtualization

    ; Restore guest RAX and resume the guest.
    mov rax, [rsp + 68h]
    mov rax, [rax + 170h]
    vmresume

exit_virtualization:
    ; Switch to the guest stack, restore RFLAGS/RAX, and return to guest RIP.
    mov rax, [rsp + 68h]
    mov rsp, [rax + 188h]
    push [rax + 198h]
    push [rax + 170h]
    push [rax + 178h]
    popfq
    pop rax
    ret
VmEntry Endp

_invvpid Proc
    invvpid rcx, OWORD PTR [rdx]
    ret
_invvpid Endp

_invept Proc
    invept rcx, OWORD PTR [rdx]
    ret
_invept Endp

VmExitHandler_Cpuid_asm Proc
;mov r9, rcx
mov r10, rdx
mov ecx, [r10 + 160h]
mov eax, [r10 + 170h]
push rax
cpuid
mov [r10 + 170h], eax
mov [r10 + 168h], ebx
mov [r10 + 160h], ecx
mov [r10 + 158h], edx
pop rax
cmp eax,1
jne return
mov eax, [r10 + 160h]
and eax, 0FFFFFFDFh
mov [r10 + 160h], eax
return:
ret
VmExitHandler_Cpuid_asm Endp

_vmread Proc
vmread rax, rcx
ret
_vmread Endp

_vmwrite Proc
vmwrite rcx, rdx
ret
_vmwrite Endp

End