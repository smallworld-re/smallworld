    .text
    # Xtensa 32-bit Integer Multiply option (high half).
    # a2 holds the argument on entry and the result on exit.
mulhigh:
    slli    a3, a2, 13
    xor     a3, a3, a2
    muluh   a4, a2, a3
    mulsh   a5, a2, a3
    slli    a5, a5, 1
    xor     a2, a4, a5
