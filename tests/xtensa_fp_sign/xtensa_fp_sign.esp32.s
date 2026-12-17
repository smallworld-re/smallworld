    .text
    # Floating-Point Coprocessor option: NEG.S and ABS.S, which flip and
    # clear the sign bit and leave the rest alone, even a NaN's payload.
    # a2 holds the bits of a single-precision value on entry, and on exit
    # three times NEG.S's result plus ABS.S's.
fp_sign:
    wfr     f1, a2
    neg.s   f2, f1
    abs.s   f3, f1
    rfr     a3, f2
    rfr     a4, f3
    addx2   a2, a3, a3
    add     a2, a2, a4
