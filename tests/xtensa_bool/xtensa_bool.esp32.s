    .text
    # Xtensa Boolean option: the boolean registers, their reductions, and
    # the branches and moves that test them.
    # a2 holds the argument on entry and the result on exit.
bools:
    wsr     a2, br
    any4    b4, b0
    all4    b5, b0
    any8    b8, b8
    andb    b7, b4, b5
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
    slli    a4, a4, 16
    xor     a2, a3, a4
