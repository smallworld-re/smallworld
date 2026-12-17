    ; Sum the first and third register arguments (r25:r24 and r21:r20) and
    ; the argument on top of the stack into r25:r24.  SP points at the first
    ; free byte, so the argument is just above it.
    .text
manyargs:
    in      r30, 0x3d       ; Z = SP
    in      r31, 0x3e
    ldd     r18, Z+1
    ldd     r19, Z+2
    add     r24, r20
    adc     r25, r21
    add     r24, r18
    adc     r25, r19
    nop
