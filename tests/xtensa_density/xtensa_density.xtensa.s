    .text
    # Xtensa Code Density option: the 16-bit narrow instructions.
    # a2 holds the argument on entry and the result on exit.
    j       main
    .align  4
add_one:
    addi.n  a2, a2, 1
    ret.n
    .align  4
main:
    movi.n  a3, 7
    add.n   a4, a2, a3
    addi.n  a4, a4, -1
    mov.n   a5, a4
    addi    a1, a1, -16
    s32i.n  a5, a1, 4
    l32i.n  a6, a1, 4
    addi    a1, a1, 16
    movi.n  a7, 0
    beqz.n  a2, 1f
    movi.n  a7, 1
1:
    bnez.n  a7, 2f
    addi.n  a6, a6, 3
2:
    add.n   a2, a6, a7
    call0   add_one
    nop.n
