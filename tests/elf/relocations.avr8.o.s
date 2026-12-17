    ; Every relocation avr-as emits for the classic AVR8, against undefined
    ; symbols, for tests/unit.py to compare with what avr-ld writes:
    ;   avr-ld -m avr5 -Ttext=0x1000 --defsym d=0x800123 --defsym f=0x1040 \
    ;       --defsym q=0x15 --defsym port=0x1f -e 0x1000
    .extern d
    .extern f
    .extern q
    .extern port
    .text
    ldi r16, lo8(d)
    ldi r16, hi8(d)
    ldi r16, hh8(d)
    ldi r16, hhi8(d)
    ldi r16, lo8(-(d))
    ldi r16, hi8(-(d))
    ldi r16, hh8(-(d))
    ldi r16, hhi8(-(d))
    ldi r16, pm_lo8(f)
    ldi r16, pm_hi8(f)
    ldi r16, pm_hh8(f)
    ldi r16, pm_lo8(-(f))
    ldi r16, pm_hi8(-(f))
    ldi r16, pm_hh8(-(f))
    ldi r16, lo8(gs(f))
    ldi r16, hi8(gs(f))
    ldi r16, q
    ldd r24, Y+q
    adiw r24, q
    in r24, port
    sbi port, 1
    call f
    rjmp f
    brne f
    .word d
    .word pm(f)
    .word gs(f)
    .byte q
    .byte lo8(d)
    .byte hi8(d)
    .byte hlo8(d)
    .long d
    .long d - .
