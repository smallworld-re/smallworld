    .text
    # Xtensa Miscellaneous Operations option: minimum and maximum.
    # a2 holds the argument on entry and the result on exit.
minmax:
    movi    a3, 100
    min     a4, a2, a3
    max     a5, a2, a3
    minu    a6, a2, a3
    maxu    a7, a2, a3
    slli    a5, a5, 1
    slli    a6, a6, 2
    slli    a7, a7, 3
    xor     a2, a4, a5
    xor     a2, a2, a6
    xor     a2, a2, a7
