    ; basic function call, on 16-bit values in r25:r24, as avr-gcc passes
    ; them: foo(x) = bar(x - 1) + 1, bar(x) = x >= 101 (signed) ? 32 : x * 8.
    ; Like the other per-arch versions, foo never returns: it runs off the end
    ; of the blob into the harness exit point.
    .text
_start:
    ; Put SREG and r1, which avr-gcc keeps zero, into a known state before
    ; anything reads them.  A symbolic backend would otherwise start them
    ; unconstrained.
    clr     r1
    out     0x3f, r1
    rjmp    foo
bar:
    cpi     r24, 101
    cpc     r25, r1
    brge    .Lbig
    lsl     r24             ; r25:r24 <<= 3
    rol     r25
    lsl     r24
    rol     r25
    lsl     r24
    rol     r25
    ret
.Lbig:
    ldi     r24, 32
    ldi     r25, 0
    ret
foo:
    sbiw    r24, 1
    rcall   bar
    adiw    r24, 1
