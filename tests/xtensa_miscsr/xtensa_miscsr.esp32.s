    .text
    # Xtensa Miscellaneous Special Registers option.
    # a2 holds the argument on entry and the result on exit.
miscsr:
    wsr     a2, misc0
    addi    a3, a2, 1
    wsr     a3, misc1
    addi    a3, a2, 2
    wsr     a3, misc2
    addi    a3, a2, 3
    wsr     a3, misc3
    rsr     a4, misc0
    rsr     a5, misc1
    rsr     a6, misc2
    rsr     a7, misc3
    add     a2, a4, a5
    xor     a2, a2, a6
    add     a2, a2, a7
