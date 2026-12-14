    .text
    # Xtensa core ISA: arithmetic, logic, shifts, the conditional moves,
    # loads and stores, a bit-test branch, and the synchronization barriers.
    # a2 holds the argument on entry and the result on exit.
core:
    movi    a3, 0x5a5
    add     a4, a2, a3
    addx4   a4, a4, a2
    subx8   a4, a4, a2
    neg     a5, a2
    abs     a5, a5
    xor     a4, a4, a5
    ssai    5
    src     a6, a2, a4
    extui   a7, a6, 3, 9
    ssl     a7
    sll     a8, a6
    srai    a9, a4, 7
    srli    a10, a4, 9
    or      a9, a9, a10
    movi    a10, 0
    moveqz  a10, a9, a7
    movgez  a10, a8, a9
    addi    a1, a1, -16
    s32i    a4, a1, 0
    s32i    a2, a1, 4
    l16si   a11, a1, 0
    l8ui    a12, a1, 3
    s8i     a12, a1, 5
    s16i    a2, a1, 6
    l32i    a13, a1, 4
    addi    a1, a1, 16
    memw
    isync
    rsync
    esync
    dsync
    extw
    movi    a14, 1
    bbci    a2, 3, 1f
    movi    a14, 2
1:
    add     a2, a8, a10
    xor     a2, a2, a6
    add     a2, a2, a11
    xor     a2, a2, a13
    slli    a14, a14, 28
    add     a2, a2, a14
