    .text
    # Xtensa Boolean option: the boolean registers, their reductions, and
    # the branches and moves that test them. ALL8 runs first, as ANY8
    # replaces b8; each reads its registers before writing its result.
    # a2 holds the argument on entry and the result on exit.
bools:
    wsr     a2, br
    all8    b11, b8
    any4    b4, b0
    all4    b5, b0
    any8    b8, b8
    andb    b7, b4, b5
    andbc   b12, b4, b5
    orb     b13, b1, b6
    xorb    b9, b1, b6
    orbc    b10, b2, b3
    rsr     a3, br
    movi    a4, 0
    bt      b4, 1f
    movi    a4, 1
1:
    movi    a5, 7
    movt    a4, a5, b7
    movi    a6, 9
    movf    a4, a6, b10
    movi    a7, 0
    bf      b5, 2f
    movi    a7, 1
2:
    slli    a4, a4, 16
    slli    a7, a7, 24
    xor     a2, a3, a4
    xor     a2, a2, a7
