    .text
    # The Floating-Point Coprocessor option's rounding modes. Under each of
    # FCR's four, in turn: ADD.S, SUB.S, MUL.S, MADD.S, MSUB.S, FLOAT.S and
    # UFLOAT.S on x, MKDADJ.S's x / 3, MKSADJ.S's sqrt(|x|), and x + -x, an
    # exact zero. 2**-23 * 1.5 and 1.25 + 2**-22 make most results inexact.
    # a2 holds the argument on entry and the result on exit.
fp_round:
    mov         a3, a2
    movi        a2, 0
    movi        a4, 0
    movi        a5, 0x33c
    slli        a5, a5, 20
    wfr         f1, a5
    movi        a5, 0x3fa
    slli        a5, a5, 20
    addi        a5, a5, 1
    wfr         f3, a5
    movi        a5, 0x404
    slli        a5, a5, 20
    wfr         f6, a5
1:
    wur         a4, fcr
    wfr         f0, a3
    add.s       f2, f0, f1
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    sub.s       f2, f0, f1
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    mul.s       f2, f0, f3
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    mov.s       f2, f1
    madd.s      f2, f0, f3
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    mov.s       f2, f1
    msub.s      f2, f0, f3
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    float.s     f2, a3, 0
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    ufloat.s    f2, a3, 3
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    mov.s       f2, f6
    mkdadj.s    f2, f0
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    abs.s       f4, f0
    mksadj.s    f2, f4
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    neg.s       f5, f0
    add.s       f2, f0, f5
    rfr         a6, f2
    addx2       a2, a2, a2
    add         a2, a2, a6
    addi        a4, a4, 1
    beqi        a4, 4, 2f
    j           1b
2:
    movi        a4, 0
    wur         a4, fcr
