    .text
    # Xtensa 16-bit Integer Multiply option.
    # a2 holds the argument on entry and the result on exit.
mul16:
    srli    a3, a2, 7
    mul16u  a4, a2, a3
    mul16s  a5, a2, a3
    slli    a5, a5, 1
    xor     a2, a4, a5
