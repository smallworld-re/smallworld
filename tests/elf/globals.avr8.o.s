    ; A function using global data, as avr-gcc lays it out in an object
    ; file: counter in .data, buf in .bss and table in .rodata, which avr-gcc
    ; keeps in RAM, and bias in .progmem.data, which stays in flash.
    ;
    ; int bump(int n): counter += n; buf[0] = counter; return counter +
    ; table[2] + bias, reaching table through a negated address as avr-gcc
    ; does for &table[k - i].
    .text
    .globl bump
    .type bump, @function
bump:
    lds     r18, counter
    lds     r19, counter+1
    add     r18, r24
    adc     r19, r25
    sts     counter, r18
    sts     counter+1, r19
    sts     buf, r18
    ldi     r30, lo8(-(table))      ; Z = -table
    ldi     r31, hi8(-(table))
    com     r31                     ; Z = table
    neg     r30
    sbci    r31, 0xff
    ldd     r20, Z+2
    ldi     r30, lo8(bias)
    ldi     r31, hi8(bias)
    lpm     r21, Z
    movw    r24, r18
    add     r24, r20
    adc     r25, r1
    add     r24, r21
    adc     r25, r1
    ret
    .size bump, .-bump

    .data
    .globl counter
counter:
    .word   5

    .section .bss
    .globl buf
buf:
    .space  4

    .section .rodata
    .globl table
table:
    .byte   0x10, 0x20, 0x30

    .section .progmem.data,"a",@progbits
    .globl bias
bias:
    .byte   0x01
