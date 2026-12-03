    .text
    # The Floating-Point Coprocessor option's division and square root steps,
    # as ESP32 firmware runs them: the bodies of libgcc's __divsf3 and
    # __ieee754_sqrtf (GCC 14.4.0's libgcc for the ESP32, _divsf3.o and
    # _sqrtf.o), instruction for instruction, computing x / 3 and sqrt(x).
    # The hardware's steps give approximations and partial results, which
    # the sequences refine into the correctly rounded quotient and root.
    # SmallWorld models the steps as QEMU does (MKDADJ.S divides, MKSADJ.S
    # takes the square root, ADDEXPM.S moves the result to f0, and the other
    # steps do nothing), so the sequences end with the same results.
    # Then the four constants CONST.S loads, and RECIP0.S and RSQRT0.S
    # alone, whose results are SmallWorld's model (the exact reciprocal and
    # reciprocal square root, rounded), not the hardware's approximations.
    # a2 holds the argument on entry and the result on exit.
fp_divsqrt:
    mov         a12, a2

    # __divsf3, with f1 = x and f2 = 3.
    float.s     f1, a12, 0
    movi        a3, 3
    float.s     f2, a3, 0
    div0.s      f3, f2
    nexp01.s    f4, f2
    const.s     f5, 1
    maddn.s     f5, f4, f3
    mov.s       f6, f3
    mov.s       f7, f2
    nexp01.s    f2, f1
    maddn.s     f6, f5, f6
    const.s     f5, 1
    const.s     f0, 0
    neg.s       f8, f2
    maddn.s     f5, f4, f6
    maddn.s     f0, f8, f3
    mkdadj.s    f7, f1
    maddn.s     f6, f5, f6
    maddn.s     f8, f4, f0
    const.s     f3, 1
    maddn.s     f3, f4, f6
    maddn.s     f0, f8, f6
    neg.s       f2, f2
    maddn.s     f6, f3, f6
    maddn.s     f2, f4, f0
    addexpm.s   f0, f7
    addexp.s    f6, f7
    divn.s      f0, f2, f6
    rfr         a4, f0

    # __ieee754_sqrtf, with f1 = x.
    float.s     f1, a12, 0
    sqrt0.s     f2, f1
    const.s     f3, 0
    maddn.s     f3, f2, f2
    nexp01.s    f4, f1
    const.s     f0, 3
    addexp.s    f4, f0
    maddn.s     f0, f3, f4
    nexp01.s    f3, f1
    neg.s       f5, f3
    maddn.s     f2, f0, f2
    const.s     f0, 0
    const.s     f6, 0
    const.s     f7, 0
    maddn.s     f0, f5, f2
    maddn.s     f6, f2, f4
    const.s     f4, 3
    maddn.s     f7, f4, f2
    maddn.s     f3, f0, f0
    maddn.s     f4, f6, f2
    neg.s       f2, f7
    maddn.s     f0, f3, f2
    maddn.s     f7, f4, f7
    mksadj.s    f2, f1
    nexp01.s    f1, f1
    maddn.s     f1, f0, f0
    neg.s       f3, f7
    addexpm.s   f0, f2
    addexp.s    f3, f2
    divn.s      f0, f1, f3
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

    float.s     f1, a12, 0
    recip0.s    f0, f1
    rfr         a10, f0
    rsqrt0.s    f0, f1
    rfr         a11, f0
    add         a2, a2, a10
    xor         a2, a2, a11
