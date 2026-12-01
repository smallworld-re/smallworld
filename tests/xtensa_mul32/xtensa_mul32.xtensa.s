    .text
    # Xtensa 32-bit Integer Multiply option (low half).
    # a2 holds the argument on entry and the result on exit.
mul32:
    mull    a3, a2, a2
    movi    a4, -1234
    mull    a5, a2, a4
    slli    a5, a5, 3
    add     a2, a3, a5
