    .text
    # Windowed Register option: MOVSP, as alloca uses it. The outermost frame
    # call8s g, whose calls go as deep as the argument says, then return;
    # 6 or deeper, they spill the outermost frame, whose a0-a3 the spill
    # leaves below g's stack pointer. g then moves its stack pointer 64
    # bytes down with MOVSP, and overwrites where they were, and returns.
    # The outermost frame's registers must come back as they were.
    # a2 holds the argument on entry. The result folds the outermost
    # frame's a0, a2, a3, a5, a6 and a7, and how far its stack pointer
    # moved, into a2 as three times the fold so far plus the next.
    j       main

    .align  4
deep:
    entry   a1, 32
    beqz    a2, 1f
    addi    a10, a2, -1
    call8   deep
1:
    retw

    .align  4
g:
    entry   a1, 32
    mov     a10, a2
    call8   deep
    addi    a8, a1, -64
    movsp   a1, a8
    movi    a9, 0
    s32i    a9, a1, 48
    s32i    a9, a1, 52
    s32i    a9, a1, 56
    s32i    a9, a1, 60
    retw

    .align  4
main:
    # This is the outermost frame. Spilling it reads its caller's stack
    # pointer from 12 bytes below its own, so put one there, as an RTOS
    # does when it starts a task.
    addi    a3, a1, 64
    addi    a4, a1, -16
    s32i    a3, a4, 4
    movi    a0, 0x7a0
    movi    a3, 0x333
    mov     a4, a1
    movi    a5, 0x555
    movi    a6, 0x666
    movi    a7, 0x777
    mov     a10, a2
    call8   g
    sub     a4, a1, a4
    mov     a8, a0
    addx2   a8, a8, a8
    add     a8, a8, a2
    addx2   a8, a8, a8
    add     a8, a8, a3
    addx2   a8, a8, a8
    add     a8, a8, a5
    addx2   a8, a8, a8
    add     a8, a8, a6
    addx2   a8, a8, a8
    add     a8, a8, a7
    addx2   a8, a8, a8
    add     a2, a8, a4
