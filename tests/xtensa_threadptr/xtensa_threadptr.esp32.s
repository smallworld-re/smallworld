    .text
    # Xtensa Thread Pointer option.
    # a2 holds the argument on entry and the result on exit.
threadptr:
    wur     a2, threadptr
    movi    a2, 0
    rur     a3, threadptr
    addi    a2, a3, 1
