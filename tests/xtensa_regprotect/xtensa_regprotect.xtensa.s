    .text
    # Xtensa Region Protection option: writing and invalidating the
    # protection entries, which SmallWorld runs as no-ops, since it models
    # no protection, as a startup routine does.
    # a2 holds the argument on entry and the result on exit.
regprotect:
    movi    a3, 0
    movi    a4, 2
    witlb   a4, a3
    wdtlb   a4, a3
    iitlb   a3
    idtlb   a3
    isync
    dsync
    addi    a2, a2, 1
