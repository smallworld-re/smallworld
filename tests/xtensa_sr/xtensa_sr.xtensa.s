    .text
    # Special registers every Xtensa SmallWorld names a processor for has:
    # the Exception, Interrupt, High-Priority Interrupt (levels 2 and 3),
    # Timer, Debug, Relocatable Vector and Processor ID options'. SmallWorld
    # holds what is written to them, without the hardware's side effects;
    # the values written fit each register's fields, so the hardware holds
    # them too. PRID is read-only, and the harness sets it.
    # a2 holds the argument on entry and the result on exit.
sr:
    wsr     a2, epc1
    addi    a3, a2, 1
    wsr     a3, excsave1
    addi    a3, a2, 2
    wsr     a3, excvaddr
    addi    a3, a2, 3
    wsr     a3, depc
    addi    a3, a2, 4
    wsr     a3, epc2
    addi    a3, a2, 5
    wsr     a3, excsave2
    addi    a3, a2, 6
    wsr     a3, epc3
    addi    a3, a2, 7
    wsr     a3, excsave3
    addi    a3, a2, 8
    wsr     a3, ccompare0
    addi    a3, a2, 9
    wsr     a3, ibreaka0
    addi    a3, a2, 10
    wsr     a3, dbreaka0
    movi    a3, 0x200
    addi    a3, a3, 0x3c
    slli    a3, a3, 4
    wsr     a3, vecbase
    movi    a3, 5
    wsr     a3, exccause
    movi    a3, 0x22
    wsr     a3, eps2
    movi    a3, 0x23
    wsr     a3, eps3
    movi    a3, 6
    wsr     a3, intenable
    movi    a3, -1
    wsr     a3, intclear
    movi    a3, 6
    wsr     a3, intset
    movi    a3, 2
    wsr     a3, intclear
    movi    a3, 1
    wsr     a3, ibreakenable
    movi    a3, 2
    wsr     a3, ps
    rsil    a5, 5
    movi    a4, 0x77
    xsr     a4, epc1

    movi    a2, 0
    rsr     a3, epc1
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave1
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excvaddr
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, depc
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, epc2
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave2
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, epc3
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, excsave3
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ccompare0
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ibreaka0
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, dbreaka0
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, vecbase
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, exccause
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps2
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, eps3
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, intenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, interrupt
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ibreakenable
    addx2   a2, a2, a2
    add     a2, a2, a3
    rsr     a3, ps
    addx2   a2, a2, a2
    add     a2, a2, a3
    addx2   a2, a2, a2
    add     a2, a2, a5
    addx2   a2, a2, a2
    add     a2, a2, a4
    rsr     a3, prid
    addx2   a2, a2, a2
    add     a2, a2, a3
