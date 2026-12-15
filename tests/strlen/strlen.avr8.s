    ; r25:r24 = strlen(r25:r24)
    .text
test:
    movw    r30, r24
    clr     r24
    clr     r25
.Lloop:
    ld      r18, Z+
    tst     r18
    breq    .Ldone
    adiw    r24, 1
    rjmp    .Lloop
.Ldone:
    nop
