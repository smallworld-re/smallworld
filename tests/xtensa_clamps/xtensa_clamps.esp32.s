    .text
    # Xtensa Signed Clamp option.
    # a2 holds the argument on entry and the result on exit.
clamps:
    clamps  a3, a2, 7
    clamps  a4, a2, 15
    slli    a4, a4, 8
    xor     a2, a3, a4
