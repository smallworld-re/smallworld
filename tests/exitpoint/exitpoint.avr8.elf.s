    .text
    .globl _start
    .globl main
    .type _start, @function
    .type main, @function
_start:
main:
    ldi     r24, 42
    ldi     r25, 0
    ret
    .size main, .-main
    .size _start, .-_start
