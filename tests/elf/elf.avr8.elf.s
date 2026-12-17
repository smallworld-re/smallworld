    .text
    ; The loader takes an entry point of 0 to mean none, and 0 is where AVR
    ; code starts, so start _start one instruction in.
    nop
    .globl _start
    .type _start, @function
_start:
    ; Return strlen(argv[1]) if argc is 2, and -1 otherwise.  The return
    ; address is on top of the stack, then argc, then argv; SP points at the
    ; first free byte, just below them.
    clr     r1              ; avr-gcc keeps r1 zero
    in      r30, 0x3d       ; Z = SP
    in      r31, 0x3e
    ldd     r24, Z+3        ; argc
    ldd     r25, Z+4
    cpi     r24, 2
    cpc     r25, r1
    brne    .Lfail
    ldd     r26, Z+5        ; X = argv
    ldd     r27, Z+6
    adiw    r26, 2
    ld      r30, X+         ; Z = argv[1]
    ld      r31, X
    clr     r24
    clr     r25
.Lloop:
    ld      r18, Z+
    tst     r18
    breq    .Ldone
    adiw    r24, 1
    rjmp    .Lloop
.Lfail:
    ldi     r24, 0xff
    ldi     r25, 0xff
.Ldone:
    ret
    .size _start, .-_start

    ; EEPROM and fuse settings, as avr-gcc writes EEMEM and FUSES: GNU's
    ; tools put them past data memory, where the CPU doesn't reach, and the
    ; loader keeps them aside rather than mapping them.
    .section .eeprom,"aw",@progbits
    .byte   7
    .section .fuse,"aw",@progbits
    .byte   0xff, 0xde, 0xfd
