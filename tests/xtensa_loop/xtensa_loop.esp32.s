    .text
    # Xtensa Loop option: zero-overhead loops. LOOPNEZ counts the argument,
    # LOOP 5, and LOOPGTZ the argument less 2, which skips the loop for an
    # argument of 2 or less and runs it otherwise. The fourth loop's last
    # instruction branches to LEND on its third pass, which leaves the loop,
    # though LEND is also where it would fall through. The last loop ends
    # where the program does, so its LEND is where the harness stops.
    # a2 holds the argument on entry and the result on exit. Callers keep it
    # small: it is a loop count.
loops:
    movi    a3, 0
    loopnez a2, 1f
    addi    a3, a3, 3
1:
    movi    a4, 0
    movi    a5, 5
    loop    a5, 2f
    addi    a4, a4, 1
    addi    a4, a4, 1
2:
    addi    a6, a2, -2
    movi    a7, 0
    loopgtz a6, 3f
    addi    a7, a7, 1
3:
    rsr     a8, lcount
    slli    a3, a3, 8
    or      a2, a3, a4
    slli    a7, a7, 16
    or      a2, a2, a7
    slli    a8, a8, 24
    or      a2, a2, a8
    movi    a10, 0
    movi    a11, 4
    loop    a11, 4f
    addi    a10, a10, 1
    bgei    a10, 3, 4f
4:
    slli    a10, a10, 4
    or      a2, a2, a10
    movi    a9, 3
    loop    a9, 5f
    addi    a2, a2, 1
5:
