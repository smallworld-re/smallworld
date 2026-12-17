    ; Divide r25:r24 by r23:r22 with the memory-mapped divider the harness
    ; models.  The divider sits in data memory at 0x5000 with four 16-bit
    ; little-endian registers: numerator, denominator, quotient, remainder.
    ; The quotient comes back in r25:r24.
    .text
divide:
    ldi     r30, 0x00
    ldi     r31, 0x50
    st      Z+, r24         ; MMIO[0] = first argument
    st      Z+, r25
    st      Z+, r22         ; MMIO[2] = second argument
    st      Z+, r23
    ld      r24, Z+         ; result = MMIO[4]
    ld      r25, Z
    nop
