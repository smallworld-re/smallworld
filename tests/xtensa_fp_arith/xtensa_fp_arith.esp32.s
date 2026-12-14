    .text
    # The Floating-Point Coprocessor option's ADD.S and UFLOAT.S, rounding
    # to nearest, and its control and status registers, FCR and FSR.
    # a2 holds the argument on entry and the result on exit.
fp_arith:
    ufloat.s    f0, a2, 0
    ufloat.s    f1, a2, 15
    float.s     f2, a2, 0
    add.s       f3, f0, f2
    neg.s       f4, f0
    add.s       f5, f0, f4
    rfr         a3, f0
    rfr         a4, f1
    rfr         a5, f3
    rfr         a6, f5
    # FCR keeps its rounding mode and exception enables, and FSR its flags.
    wur         a2, fcr
    rur         a7, fcr
    wur         a2, fsr
    rur         a8, fsr
    movi        a9, 0
    wur         a9, fcr
    wur         a9, fsr
    addx2       a2, a3, a3
    add         a2, a2, a4
    addx2       a2, a2, a2
    add         a2, a2, a5
    addx2       a2, a2, a2
    add         a2, a2, a6
    addx2       a2, a2, a2
    add         a2, a2, a7
    addx2       a2, a2, a2
    add         a2, a2, a8
