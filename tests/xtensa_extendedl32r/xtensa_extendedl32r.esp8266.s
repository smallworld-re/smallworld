    .text
    # Xtensa Extended L32R option: with LITBASE's low bit set, L32R loads
    # from a negative offset from LITBASE instead of from the instruction.
    # a2 holds the argument on entry and the result on exit.
    j       l32r_base
    .align  4
constant:
    .long   0x12345678
l32r_base:
    # Put the argument at LITBASE - 4, below the 4 KiB-aligned base under
    # the stack pointer.
    srli    a4, a1, 12
    slli    a4, a4, 12
    addi    a5, a4, -4
    s32i    a2, a5, 0
    addi    a6, a4, 1
    wsr     a6, litbase
    isync
    # l32r a3, LITBASE - 4: the assembler can't express an offset from
    # LITBASE.
    .byte   0x31, 0xff, 0xff
    movi    a6, 0
    wsr     a6, litbase
    isync
    l32r    a7, constant
    addi    a2, a3, 1
    xor     a2, a2, a7
