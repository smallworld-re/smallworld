    .text
    # Xtensa Sign Extend option.
    # a2 holds the argument on entry and the result on exit.
sext:
    sext    a3, a2, 7
    sext    a4, a2, 15
    slli    a4, a4, 1
    add     a2, a3, a4
