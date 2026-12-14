    .text
    # Xtensa 32-bit Integer Divide option.
    # a2 holds the argument on entry and the result on exit.
div32:
    movi    a3, 7
    neg     a4, a2
    quou    a5, a2, a3
    quos    a6, a4, a3
    remu    a7, a2, a3
    rems    a8, a4, a3
    slli    a6, a6, 8
    slli    a7, a7, 16
    slli    a8, a8, 24
    add     a2, a5, a6
    xor     a2, a2, a7
    xor     a2, a2, a8
