    .text
    # Xtensa Miscellaneous Operations option: normalization shift amounts.
    # a2 holds the argument on entry and the result on exit.
nsa:
    nsau    a3, a2
    nsa     a4, a2
    slli    a3, a3, 8
    or      a2, a3, a4
