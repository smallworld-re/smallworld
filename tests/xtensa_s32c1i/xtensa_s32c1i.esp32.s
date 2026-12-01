    .text
    # Xtensa Conditional Store option: a store that succeeds and one that
    # fails.
    # a2 holds the argument on entry and the result on exit. Callers keep it
    # below 0x100 and not 0x4d.
cas:
    addi    a1, a1, -16
    s32i    a2, a1, 0
    wsr     a2, scompare1
    movi    a3, 0x4d
    s32c1i  a3, a1, 0
    l32i    a4, a1, 0
    movi    a5, 0x63
    s32c1i  a5, a1, 0
    l32i    a6, a1, 0
    addi    a1, a1, 16
    slli    a4, a4, 8
    slli    a5, a5, 16
    slli    a6, a6, 24
    or      a2, a3, a4
    or      a2, a2, a5
    or      a2, a2, a6
