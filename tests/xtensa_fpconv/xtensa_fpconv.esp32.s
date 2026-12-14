    .text
    # Floating-Point Coprocessor option conversions to integer: FLOOR.S,
    # CEIL.S, ROUND.S, TRUNC.S and UTRUNC.S at scale 0, then ROUND.S and
    # UTRUNC.S at scale 1, of values that tie, are negative, are out of
    # range, are infinite or are NaN.
    # a2 holds the bits of a single-precision value on entry, and the
    # results on exit, folded as three times the fold so far plus the next.
fpconv:
    wfr      f0, a2
    floor.s  a3, f0, 0
    ceil.s   a4, f0, 0
    round.s  a5, f0, 0
    trunc.s  a6, f0, 0
    utrunc.s a7, f0, 0
    round.s  a8, f0, 1
    utrunc.s a9, f0, 1
    mov      a2, a3
    addx2    a2, a2, a2
    add      a2, a2, a4
    addx2    a2, a2, a2
    add      a2, a2, a5
    addx2    a2, a2, a2
    add      a2, a2, a6
    addx2    a2, a2, a2
    add      a2, a2, a7
    addx2    a2, a2, a2
    add      a2, a2, a8
    addx2    a2, a2, a2
    add      a2, a2, a9
