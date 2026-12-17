    ; McCarthy's 91 function on a signed 16-bit value in r25:r24.
    .text
mc91:
    cpi     r24, 101
    cpc     r25, r1
    brlt    .Lrecurse
    sbiw    r24, 10
    ret
.Lrecurse:
    adiw    r24, 11
    rcall   mc91
    rcall   mc91
    ret
main:
    clr     r1              ; avr-gcc keeps r1 zero
    rcall   mc91
