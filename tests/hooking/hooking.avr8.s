    ; Fake the PLT: the harness hooks gets at offset 0 and puts at offset 2.
    ; The buffer is 64 bytes of data memory at 0x3000, well below the stack,
    ; passed in r25:r24 as avr-gcc passes a pointer.
    .text
gets:
    nop
puts:
    nop
test:
    ldi     r24, 0x00
    ldi     r25, 0x30
    rcall   gets
    ldi     r24, 0x00
    ldi     r25, 0x30
    rcall   puts
    nop
