    .text
    # The ESP8266's special registers narrower than 32 bits, as its core's
    # configuration gives their widths, written with every bit set: each
    # keeps only its fields' bits. PS and EPS2 have no window fields, and
    # INTENABLE has a bit for each of the 15 interrupts.
    # a2 holds the argument on entry. The result folds the argument and each
    # value read back into a2 as three times the fold so far plus the next.
sr8266:
    movi    a4, -1
    wsr     a4, vecbase
    rsr     a3, vecbase
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, ps
    rsr     a3, ps
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, eps2
    rsr     a3, eps2
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, exccause
    rsr     a3, exccause
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, intenable
    rsr     a3, intenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, litbase
    rsr     a3, litbase
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, dbreakc0
    rsr     a3, dbreakc0
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, ibreakenable
    rsr     a3, ibreakenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    # MMID: written, to no effect; CONFIGID0: written, to no effect, and
    # read with CONFIGID1. The assemblers don't know MMID, and lx106's
    # doesn't know CONFIGID0 or CONFIGID1, so these are encoded by hand.
    .byte   0x40, 0x59, 0x13        # wsr a4, mmid
    .byte   0x40, 0xb0, 0x13        # wsr a4, configid0
    .byte   0x30, 0xb0, 0x03        # rsr a3, configid0
    addx2   a2, a2, a2
    add     a2, a2, a3
    .byte   0x30, 0xd0, 0x03        # rsr a3, configid1
    addx2   a2, a2, a2
    add     a2, a2, a3
