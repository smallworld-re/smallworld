    .text
    # MAC16 option: the operand halves the .HL and .LH multiplies take,
    # across the DA and DD forms and the multiply/accumulates with a load.
    # .HL multiplies the first operand's high half by the second's low half.
    # a2 holds the argument, x, on entry. y is x with its halves swapped, so
    # .HL squares x's high half and .LH its low half. Each result, then the
    # M registers loaded and the address register's change, is folded into
    # a2 as three times the fold so far plus the result.
mac16_halves:
    ssai     16
    src      a3, a2, a2
    addi     a1, a1, -16
    s32i     a2, a1, 0
    s32i     a3, a1, 4
    wsr      a2, m0
    wsr      a3, m2
    movi     a6, 0
    mul.da.hl m0, a3
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    mul.da.lh m0, a3
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    mul.dd.hl m0, m2
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    addi     a4, a1, 4
    mula.da.hl.lddec m1, a4, m0, a3
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    mula.dd.lh.ldinc m3, a4, m0, m2
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    muls.da.lh m0, a3
    rsr      a5, acclo
    addx2    a6, a6, a6
    add      a6, a6, a5
    rsr      a5, m1
    addx2    a6, a6, a6
    add      a6, a6, a5
    rsr      a5, m3
    addx2    a6, a6, a6
    add      a6, a6, a5
    sub      a5, a4, a1
    addx2    a6, a6, a6
    add      a6, a6, a5
    addi     a1, a1, 16
    mov      a2, a6
