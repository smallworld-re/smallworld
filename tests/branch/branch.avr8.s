    ; r25:r24 = (r25:r24 == 100)
    .text
_start:
    clr     r1              ; avr-gcc keeps r1 zero
    cpi     r24, 100
    cpc     r25, r1
    brne    .L2
    ldi     r24, 1
    rjmp    .L3

.L2:
    ldi     r24, 0

.L3:
    ldi     r25, 0
    nop
