    .text
    # The Floating-Point Coprocessor option's division and square root steps:
    # a division and a square root in the shape the toolchain's sequences
    # have, and the four constants CONST.S loads. The hardware gives each
    # step an approximation or partial result, but the sequence ends with
    # the correctly rounded quotient or root, which is what this checks.
    # a2 holds the argument on entry and the result on exit.
fp_divsqrt:
    float.s     f1, a2, 0
    movi        a3, 3
    float.s     f2, a3, 0
    div0.s      f3, f2
    nexp01.s    f4, f2
    const.s     f5, 1
    maddn.s     f5, f4, f3
    mov.s       f7, f2
    nexp01.s    f2, f1
    maddn.s     f3, f5, f3
    mkdadj.s    f7, f1
    const.s     f0, 0
    maddn.s     f0, f2, f3
    addexpm.s   f0, f7
    addexp.s    f3, f7
    divn.s      f0, f2, f3
    rfr         a4, f0

    sqrt0.s     f2, f1
    const.s     f3, 0
    maddn.s     f3, f2, f2
    nexp01.s    f4, f1
    const.s     f0, 3
    addexp.s    f4, f0
    maddn.s     f0, f3, f4
    mksadj.s    f2, f1
    addexpm.s   f0, f2
    divn.s      f0, f3, f4
    rfr         a5, f0

    const.s     f0, 0
    rfr         a6, f0
    const.s     f0, 1
    rfr         a7, f0
    const.s     f0, 2
    rfr         a8, f0
    const.s     f0, 3
    rfr         a9, f0

    xor         a2, a4, a5
    add         a2, a2, a6
    xor         a2, a2, a7
    add         a2, a2, a8
    xor         a2, a2, a9
