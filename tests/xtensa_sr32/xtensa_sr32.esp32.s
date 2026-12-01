    .text
    # The ESP32's special registers beyond those of xtensa_sr: interrupt
    # levels 4 to 7, a second and third timer, a second instruction and data
    # breakpoint, and the Coprocessor and Conditional Store options'.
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
