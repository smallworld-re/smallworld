    .text
    # Xtensa Loop option: zero-overhead loops.
    # a2 holds the argument on entry and the result on exit. Callers keep it
    # small: it is a loop count.
loops:
    movi    a3, 0
    loopnez a2, 1f
    addi    a3, a3, 3
1:
    movi    a4, 0
    movi    a5, 5
    loop    a5, 2f
    addi    a4, a4, 1
    addi    a4, a4, 1
2:
    neg     a6, a2
    movi    a7, 0
    loopgtz a6, 3f
    addi    a7, a7, 1
3:
    rsr     a8, lcount
    slli    a3, a3, 8
    or      a2, a3, a4
    slli    a7, a7, 16
    or      a2, a2, a7
    slli    a8, a8, 24
    or      a2, a2, a8
