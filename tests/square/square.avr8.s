    ; Square r25:r24 into r25:r24, modulo 0x10000, as avr-gcc passes and
    ; returns a 16-bit value.
    ;
    ; With r25:r24 = H:L, (256H + L)^2 = 65536H^2 + 512HL + L^2, so modulo
    ; 0x10000 the square is L*L plus twice the low byte of L*H, shifted into
    ; the high byte.  MUL leaves its 16-bit product in r1:r0.
    .text
_start:
    mul     r24, r24        ; r1:r0 = L*L
    movw    r18, r0
    mul     r24, r25        ; r0 = low byte of L*H
    add     r0, r0          ; doubled
    add     r19, r0
    movw    r24, r18
    clr     r1              ; avr-gcc keeps r1 zero
    nop
