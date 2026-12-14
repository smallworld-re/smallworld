    .text
    # Xtensa Windowed Register option: CALL4, CALL8, CALL12, CALLX4, CALLX8
    # and CALLX12, each to one callee that returns 2 * a2 + 1 in a2 and its
    # own a0, whose top two bits are the call's window increment, in a3.
    # After each call the result and those two bits are folded into a2, as
    # three times the fold so far plus the value; and so are registers the
    # caller set before it that the call must keep: a0-a3 survive every
    # call, a4-a7 also a call8 or call12, and a8-a11 also a call12. a0
    # holds the callee's address, a3 the stack pointer, which must come
    # back unchanged; the word at the stack pointer holds x.
    # a2 holds the argument, x, on entry and the result on exit.
    j       main

    # These tests load at an address the assembler doesn't know, so the
    # callee follows a call0, which leaves its address in a0, for the CALLX
    # forms. ENTRY must be 4-byte aligned: after the alignment, three 3-byte
    # instructions put the call0 9 bytes on, and the callee 12. The
    # alignment is jumped over, as an assembler may fill it with something
    # other than instructions.
main:
    j       1f
    .align  4
1:
    or      a5, a5, a5
    or      a5, a5, a5
    or      a5, a5, a5
    call0   with_callee

callee:
    entry   a1, 32
    slli    a4, a2, 1
    addi    a2, a4, 1
    mov     a3, a0
    retw

    .align  4
with_callee:
    s32i    a2, a1, 0
    mov     a3, a1
    movi    a2, 0

    l32i    a6, a1, 0
    addi    a6, a6, 1
    call4   callee
    addx2   a2, a2, a2
    add     a2, a2, a6
    extui   a7, a7, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a7

    l32i    a5, a1, 0
    movi    a6, 0x555
    xor     a5, a5, a6
    l32i    a10, a1, 0
    addi    a10, a10, 2
    call8   callee
    addx2   a2, a2, a2
    add     a2, a2, a10
    extui   a11, a11, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a11
    addx2   a2, a2, a2
    add     a2, a2, a5

    l32i    a5, a1, 0
    movi    a6, 0x555
    xor     a5, a5, a6
    l32i    a9, a1, 0
    movi    a6, 0x699
    xor     a9, a9, a6
    l32i    a14, a1, 0
    addi    a14, a14, 3
    call12  callee
    addx2   a2, a2, a2
    add     a2, a2, a14
    extui   a15, a15, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a15
    addx2   a2, a2, a2
    add     a2, a2, a5
    addx2   a2, a2, a2
    add     a2, a2, a9

    l32i    a6, a1, 0
    addi    a6, a6, 4
    callx4  a0
    addx2   a2, a2, a2
    add     a2, a2, a6
    extui   a7, a7, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a7

    l32i    a5, a1, 0
    movi    a6, 0x555
    xor     a5, a5, a6
    l32i    a10, a1, 0
    addi    a10, a10, 5
    callx8  a0
    addx2   a2, a2, a2
    add     a2, a2, a10
    extui   a11, a11, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a11
    addx2   a2, a2, a2
    add     a2, a2, a5

    l32i    a5, a1, 0
    movi    a6, 0x555
    xor     a5, a5, a6
    l32i    a9, a1, 0
    movi    a6, 0x699
    xor     a9, a9, a6
    l32i    a14, a1, 0
    addi    a14, a14, 6
    callx12 a0
    addx2   a2, a2, a2
    add     a2, a2, a14
    extui   a15, a15, 30, 2
    addx2   a2, a2, a2
    add     a2, a2, a15
    addx2   a2, a2, a2
    add     a2, a2, a5
    addx2   a2, a2, a2
    add     a2, a2, a9

    # The stack pointer, less what it was: 0.
    sub     a4, a1, a3
    addx2   a2, a2, a2
    add     a2, a2, a4
