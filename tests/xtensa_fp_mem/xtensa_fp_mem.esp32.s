    .text
    # The Floating-Point Coprocessor option's loads and stores: SSI, SSIP,
    # SSX and SSXP store x, x + 1, x + 2 and x + 3 to a buffer on the stack,
    # and LSI, LSIP, LSX and LSXP load them back. SSIP, SSXP, LSIP and LSXP
    # access the base address, then add the offset to the base register.
    # a2 holds the argument on entry and the result on exit.
fp_mem:
    addi        a3, a1, -64
    mov         a10, a3
    wfr         f0, a2
    addi        a4, a2, 1
    wfr         f1, a4
    addi        a4, a2, 2
    wfr         f2, a4
    addi        a4, a2, 3
    wfr         f3, a4
    movi        a5, 4
    movi        a6, 8
    # [12] = x; [0] = x + 1, then a3 = 4; [8] = x + 2; [4] = x + 3, then
    # a3 = 12.
    ssi         f0, a3, 12
    ssip        f1, a3, 4
    ssx         f2, a3, a5
    ssxp        f3, a3, a6
    # f4 = [8]; f5 = [0], then a4 = 4; f6 = [8]; f7 = [4], then a4 = 8.
    mov         a4, a10
    lsi         f4, a4, 8
    lsip        f5, a4, 4
    lsx         f6, a4, a5
    lsxp        f7, a4, a5
    l32i        a7, a10, 12
    rfr         a8, f4
    rfr         a9, f5
    rfr         a11, f6
    rfr         a12, f7
    sub         a3, a3, a10
    sub         a4, a4, a10
    addx2       a2, a8, a8
    add         a2, a2, a9
    addx2       a2, a2, a2
    add         a2, a2, a11
    addx2       a2, a2, a2
    add         a2, a2, a12
    addx2       a2, a2, a2
    add         a2, a2, a7
    addx2       a2, a2, a2
    add         a2, a2, a3
    addx2       a2, a2, a2
    add         a2, a2, a4
