    .text
    # The Floating-Point Coprocessor option's conditional moves. Each moves
    # x over ~x when its condition on x holds: x zero, nonzero, negative or
    # not, and for MOVT.S and MOVF.S, x's bit 0 in b0 set or clear.
    # a2 holds the argument on entry and the result on exit.
fp_move:
    wfr         f0, a2
    movi        a3, -1
    xor         a3, a2, a3
    movi        a4, 1
    and         a4, a2, a4
    wsr         a4, br
    wfr         f1, a3
    moveqz.s    f1, f0, a2
    rfr         a5, f1
    wfr         f1, a3
    movnez.s    f1, f0, a2
    rfr         a6, f1
    wfr         f1, a3
    movltz.s    f1, f0, a2
    rfr         a7, f1
    wfr         f1, a3
    movgez.s    f1, f0, a2
    rfr         a8, f1
    wfr         f1, a3
    movt.s      f1, f0, b0
    rfr         a9, f1
    wfr         f1, a3
    movf.s      f1, f0, b0
    rfr         a10, f1
    addx2       a2, a5, a5
    add         a2, a2, a6
    addx2       a2, a2, a2
    add         a2, a2, a7
    addx2       a2, a2, a2
    add         a2, a2, a8
    addx2       a2, a2, a2
    add         a2, a2, a9
    addx2       a2, a2, a2
    add         a2, a2, a10
