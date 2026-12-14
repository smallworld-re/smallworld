    .text
    # The ESP32's special registers beyond those of xtensa_sr: interrupt
    # levels 4 to 7, a second and third timer, a second instruction and data
    # breakpoint, and the Coprocessor and Conditional Store options'. Last,
    # PS, WINDOWBASE, WINDOWSTART, CPENABLE, ATOMCTL, VECBASE, EXCCAUSE,
    # EPS2, DBREAKC0 and IBREAKENABLE are written with every bit set, and
    # keep only their fields' bits. MEMCTL, the dcache option's register (the
    # core has no caches), is written 1 and read back.
    # a2 holds the argument on entry and the result on exit.
sr32:
    wsr     a2, epc4
    addi    a3, a2, 1
    wsr     a3, epc5
    addi    a3, a2, 2
    wsr     a3, epc6
    addi    a3, a2, 3
    wsr     a3, epc7
    addi    a3, a2, 4
    wsr     a3, excsave4
    addi    a3, a2, 5
    wsr     a3, excsave5
    addi    a3, a2, 6
    wsr     a3, excsave6
    addi    a3, a2, 7
    wsr     a3, excsave7
    addi    a3, a2, 8
    wsr     a3, ccompare1
    addi    a3, a2, 9
    wsr     a3, ccompare2
    addi    a3, a2, 10
    wsr     a3, ibreaka1
    addi    a3, a2, 11
    wsr     a3, dbreaka1
    movi    a3, 0x24
    wsr     a3, eps4
    movi    a3, 0x25
    wsr     a3, eps5
    movi    a3, 0x26
    wsr     a3, eps6
    movi    a3, 0x27
    wsr     a3, eps7
    movi    a3, 3
    wsr     a3, cpenable
    movi    a3, 0x28
    wsr     a3, atomctl

    movi    a2, 0
    rsr     a3, epc4
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, epc5
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, epc6
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, epc7
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave4
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave5
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave6
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave7
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ccompare1
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ccompare2
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ibreaka1
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, dbreaka1
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps4
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps5
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps6
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps7
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, cpenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, atomctl
    addx2   a2, a2, a2
    add     a2, a2, a3
    movi    a4, -1
    wsr     a4, ps
    rsr     a3, ps
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, windowbase
    rsr     a3, windowbase
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, windowstart
    rsr     a3, windowstart
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, cpenable
    rsr     a3, cpenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, atomctl
    rsr     a3, atomctl
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, vecbase
    rsr     a3, vecbase
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, exccause
    rsr     a3, exccause
    addx2   a2, a2, a2
    add     a2, a2, a3
    wsr     a4, eps2
    rsr     a3, eps2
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
    movi    a4, 1
    wsr     a4, memctl
    rsr     a3, memctl
    addx2   a2, a2, a2
    add     a2, a2, a3
    # MMID: written, to no effect; CONFIGID0: written, to no effect, and
    # read with CONFIGID1. (wsr a4, mmid: the assemblers don't know MMID.)
    .byte   0x40, 0x59, 0x13
    wsr     a4, configid0
    rsr     a3, configid0
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, configid1
    addx2   a2, a2, a2
    add     a2, a2, a3
    # EXPSTATE, written and read back. (wur a3, expstate and rur a3,
    # expstate: the assemblers don't know EXPSTATE.)
    movi    a3, 0x5a5
    .byte   0x30, 0xe6, 0xf3
    movi    a3, 0
    .byte   0x60, 0x3e, 0xe3
    addx2   a2, a2, a2
    add     a2, a2, a3
