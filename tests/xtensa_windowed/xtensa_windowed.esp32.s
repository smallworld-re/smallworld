    .text
    # Xtensa Windowed Register option. Two recursive sums, one through call8
    # and one through callx12, deep enough that their frames don't fit in
    # the 64 physical registers and must be spilled to the stack and back.
    # a2 holds the argument on entry and the result on exit. Callers keep it
    # small: it is the recursion depth.
    j       main

    .align  4
sum8:
    entry   a1, 32
    beqz    a2, 1f
    addi    a10, a2, -1
    call8   sum8
    add     a2, a2, a10
1:
    retw

    .align  4
main:
    # This is the outermost frame. Spilling it reads its caller's stack
    # pointer from 12 bytes below its own, so put one there, as an RTOS
    # does when it starts a task.
    addi    a3, a1, 64
    addi    a4, a1, -16
    s32i    a3, a4, 4
    mov     a10, a2
    call8   sum8
    # These tests load at an address the assembler doesn't know, so sum12
    # follows a call0, which leaves its address in a0. ENTRY must be 4-byte
    # aligned, and GNU as checks: after any 4-byte alignment, three 3-byte
    # instructions no assembler narrows put the call0 9 bytes on, and sum12
    # 12. The alignment is jumped over, as an assembler may fill it with
    # something other than instructions.
    j       2f
    .align  4
2:
    or      a5, a5, a5
    or      a5, a5, a5
    or      a5, a5, a5
    call0   with_sum12

sum12:
    # The frame's top 16 bytes take the caller's caller's a0-a3 if it is
    # spilled, and the 32 below them this frame's a4-a11. Its own address,
    # for the next callx12, goes in the 16 at the bottom.
    entry   a1, 64
    mov     a3, a2
    beqz    a2, 1f
    addi    a14, a2, -1
    l32i    a4, a1, 64
    s32i    a4, a1, 0
    callx12 a4
    add     a3, a3, a14
    add     a3, a3, a2
1:
    mov     a2, a3
    retw.n

    .align  4
with_sum12:
    s32i    a0, a1, 0
    mov     a14, a2
    callx12 a0
    slli    a14, a14, 16
    or      a2, a10, a14
