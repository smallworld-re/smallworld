    .text
    # The Floating-Point Coprocessor option's comparisons, ordered and
    # unordered, of x with 1.0, 1.0 with x, x with itself and x with -x,
    # each into its own Boolean register.
    # a2 holds the argument on entry and the result on exit.
fp_cmp:
    wfr         f0, a2
    movi        a3, 0x3f8
    slli        a3, a3, 20
    wfr         f1, a3
    neg.s       f2, f0
    movi        a3, 0
    wsr         a3, br
    oeq.s       b0, f0, f1
    olt.s       b1, f0, f1
    ole.s       b2, f0, f1
    ueq.s       b3, f0, f1
    ult.s       b4, f0, f1
    ule.s       b5, f0, f1
    un.s        b6, f0, f1
    oeq.s       b7, f1, f0
    olt.s       b8, f1, f0
    ole.s       b9, f1, f0
    ueq.s       b10, f1, f0
    ult.s       b11, f1, f0
    ule.s       b12, f1, f0
    un.s        b13, f1, f0
    rsr         a4, br
    wsr         a3, br
    oeq.s       b0, f0, f0
    olt.s       b1, f0, f0
    ole.s       b2, f0, f0
    ueq.s       b3, f0, f0
    ult.s       b4, f0, f0
    ule.s       b5, f0, f0
    un.s        b6, f0, f0
    oeq.s       b7, f0, f2
    olt.s       b8, f0, f2
    ole.s       b9, f0, f2
    ueq.s       b10, f0, f2
    ult.s       b11, f0, f2
    ule.s       b12, f0, f2
    un.s        b13, f0, f2
    rsr         a5, br
    slli        a5, a5, 16
    or          a2, a4, a5
