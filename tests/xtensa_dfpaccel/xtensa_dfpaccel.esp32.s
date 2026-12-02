    .text
    # The ESP32's double-precision floating-point acceleration (dfpaccel): its
    # user registers, F64R_LO and F64R_HI, the halves of a 64-bit result,
    # and F64S, 32 bits, written and read back. SmallWorld doesn't decode the
    # option's instructions.
    # a2 holds the argument on entry and the result on exit.
dfpaccel:
    wur     a2, f64r_lo
    addi    a3, a2, 1
    wur     a3, f64r_hi
    wur     a3, f64s
    movi    a2, 0
    rur     a4, f64r_lo
    rur     a5, f64r_hi
    rur     a6, f64s
    addx2   a2, a4, a4
    add     a2, a2, a5
    addx2   a2, a2, a2
    add     a2, a2, a6
