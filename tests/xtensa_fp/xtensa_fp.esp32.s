    .text
    # Xtensa Floating-Point Coprocessor option (single precision), with
    # Boolean results for its comparisons.
    # a2 holds the argument on entry and the result on exit. Callers keep it
    # small enough that every intermediate is exact.
fp:
    float.s f0, a2, 0
    movi    a3, 3
    float.s f1, a3, 1
    mul.s   f2, f0, f1
    madd.s  f2, f1, f1
    sub.s   f3, f2, f0
    neg.s   f4, f3
    abs.s   f5, f4
    trunc.s a4, f2, 0
    round.s a5, f2, 1
    utrunc.s a6, f5, 2
    olt.s   b0, f0, f1
    movi    a7, 0
    movi    a8, 5
    movt    a7, a8, b0
    addi    a1, a1, -16
    ssi     f2, a1, 0
    l32i    a9, a1, 0
    addi    a1, a1, 16
    rfr     a10, f4
    slli    a5, a5, 8
    slli    a6, a6, 16
    slli    a7, a7, 28
    add     a2, a4, a5
    add     a2, a2, a6
    add     a2, a2, a7
    xor     a2, a2, a9
    xor     a2, a2, a10
