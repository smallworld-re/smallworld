    .text
    # MAC16 option: every multiply, multiply/accumulate and multiply/subtract,
    # each operand form and halves, then the multiply/accumulates with a load
    # and LDINC and LDDEC, then the accumulator's 40-bit wraparound and
    # ACCHI's width. After each instruction, ACCLO is folded into a2 as three
    # times the fold so far plus ACCLO; after each group of four, ACCHI too.
    # The table in tests/harness/scenarios/xtensa_isa.py, _MAC16_FORMS, lists
    # the instructions in order.
    # a2 holds the argument, x, on entry and the result on exit.
mac16_forms:
    # a3 = x, a4 = x ^ x << 5; m0 = x, m1 = a4, m2 = ~x, m3 = x ^ 0xffff0000.
    mov         a3, a2
    slli        a4, a2, 5
    xor         a4, a4, a2
    movi        a6, -1
    xor         a7, a2, a6
    slli        a6, a6, 16
    xor         a8, a2, a6
    wsr         a3, m0
    wsr         a4, m1
    wsr         a7, m2
    wsr         a8, m3
    # A buffer of 12 words below the stack, word i holding x + i; a11
    # starts at word 4.
    addi        a10, a1, -64
    addi        a6, a3, 0
    s32i        a6, a10, 0
    addi        a6, a3, 1
    s32i        a6, a10, 4
    addi        a6, a3, 2
    s32i        a6, a10, 8
    addi        a6, a3, 3
    s32i        a6, a10, 12
    addi        a6, a3, 4
    s32i        a6, a10, 16
    addi        a6, a3, 5
    s32i        a6, a10, 20
    addi        a6, a3, 6
    s32i        a6, a10, 24
    addi        a6, a3, 7
    s32i        a6, a10, 28
    addi        a6, a3, 8
    s32i        a6, a10, 32
    addi        a6, a3, 9
    s32i        a6, a10, 36
    addi        a6, a3, 10
    s32i        a6, a10, 40
    addi        a6, a3, 11
    s32i        a6, a10, 44
    addi        a11, a10, 16
    movi        a2, 0
    mul.aa.ll   a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.aa.hl   a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.aa.lh   a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.aa.hh   a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.ad.ll   a3, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.ad.hl   a4, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.ad.lh   a3, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.ad.hh   a4, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.da.ll   m0, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.da.hl   m0, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.da.lh   m1, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.da.hh   m1, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.dd.ll   m0, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.dd.hl   m1, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.dd.lh   m0, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mul.dd.hh   m1, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.aa.ll  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.aa.hl  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.aa.lh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.aa.hh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.ad.ll  a3, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.ad.hl  a4, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.ad.lh  a3, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.ad.hh  a4, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.ll  m0, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hl  m0, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.lh  m1, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hh  m1, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.ll  m0, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hl  m1, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.lh  m0, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hh  m1, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.aa.ll  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.aa.hl  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.aa.lh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.aa.hh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.ad.ll  a3, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.ad.hl  a4, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.ad.lh  a3, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.ad.hh  a4, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.da.ll  m0, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.da.hl  m0, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.da.lh  m1, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.da.hh  m1, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.dd.ll  m0, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.dd.hl  m1, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.dd.lh  m0, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.dd.hh  m1, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    umul.aa.ll  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    umul.aa.hl  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    umul.aa.lh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    umul.aa.hh  a3, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.ll.ldinc m0, a11, m0, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hl.ldinc m1, a11, m0, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.lh.ldinc m2, a11, m1, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hh.ldinc m3, a11, m1, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.ll.lddec m0, a11, m0, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hl.lddec m1, a11, m0, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.lh.lddec m2, a11, m1, a4
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.da.hh.lddec m3, a11, m1, a3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.ll.ldinc m0, a11, m0, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hl.ldinc m1, a11, m1, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.lh.ldinc m2, a11, m0, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hh.ldinc m3, a11, m1, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.ll.lddec m0, a11, m0, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hl.lddec m1, a11, m1, m2
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.lh.lddec m2, a11, m0, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    mula.dd.hh.lddec m3, a11, m1, m3
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    ldinc       m1, a11
    lddec       m2, a11
    # The M registers, and how far a11 moved.
    rsr         a5, m0
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, m1
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, m2
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, m3
    addx2       a2, a2, a2
    add         a2, a2, a5
    sub         a5, a11, a10
    addx2       a2, a2, a2
    add         a2, a2, a5
    # The accumulator wraps at 40 bits: 0x7f_ffffffff + 1, then back with
    # 0x80_00000000 - 1.
    movi        a6, -1
    wsr         a6, acclo
    movi        a6, 0x7f
    wsr         a6, acchi
    movi        a6, 1
    mula.aa.ll  a6, a6
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    muls.aa.ll  a6, a6
    rsr         a5, acclo
    addx2       a2, a2, a2
    add         a2, a2, a5
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    # ACCHI keeps 8 bits, which RSR sign-extends.
    movi        a6, 0x1ff
    wsr         a6, acchi
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
    movi        a6, 0x123
    slli        a6, a6, 8
    addi        a6, a6, 0x45
    wsr         a6, acchi
    rsr         a5, acchi
    addx2       a2, a2, a2
    add         a2, a2, a5
