    .text
    # Floating-Point Coprocessor option: MADD.S and MSUB.S, which round once,
    # after adding the exact product. With a the single whose bits are the
    # argument, they compute a * a - round(a * a) and round(a * a) - a * a,
    # which are exact; a * a + 2**-70, where rounding the sum to double
    # precision first would round a tie the wrong way for a = 1 + 2**-12;
    # and -0 + (+0 * a) and -0 - (+0 * a), whose zeros have signs. Each
    # result, any NaN as 0x7fc00000, is folded into a2 as three times the
    # fold so far plus the result.
fp_fused:
    movi     a9, 0x7fc
    slli     a9, a9, 20
    wfr      f1, a2
    mul.s    f2, f1, f1
    neg.s    f3, f2
    madd.s   f3, f1, f1
    mov.s    f4, f2
    msub.s   f4, f1, f1
    movi     a3, 0x1c8
    slli     a3, a3, 20
    wfr      f5, a3
    madd.s   f5, f1, f1
    movi     a3, 1
    slli     a3, a3, 31
    wfr      f6, a3
    movi     a3, 0
    wfr      f0, a3
    mov.s    f7, f6
    madd.s   f7, f0, f1
    msub.s   f6, f0, f1
    rfr      a2, f3
    un.s     b0, f3, f3
    movt     a2, a9, b0
    rfr      a4, f4
    un.s     b0, f4, f4
    movt     a4, a9, b0
    addx2    a2, a2, a2
    add      a2, a2, a4
    rfr      a4, f5
    un.s     b0, f5, f5
    movt     a4, a9, b0
    addx2    a2, a2, a2
    add      a2, a2, a4
    rfr      a4, f7
    un.s     b0, f7, f7
    movt     a4, a9, b0
    addx2    a2, a2, a2
    add      a2, a2, a4
    rfr      a4, f6
    un.s     b0, f6, f6
    movt     a4, a9, b0
    addx2    a2, a2, a2
    add      a2, a2, a4
