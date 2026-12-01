    ; AVR8 stand-in for unmapped.elf.c: the harness enters each of
    ; read_unmapped, write_unmapped and fetch_unmapped in turn and expects the
    ; backend to report the matching unmapped-access failure; it checks the
    ; kind of failure, not its address. 0x8000 is the address the C version
    ; uses: data address 0x8000 for the load and store, and program address
    ; 0x8000 - word address 0x4000, as ijmp takes it - for the fetch.
    .text
    .globl _start
    .type _start, @function
_start:
    ; Never entered by the harness; present only so ld finds an entry symbol.
    ret
    .size _start, .-_start

    .globl read_unmapped
    .type read_unmapped, @function
read_unmapped:
    ldi     r30, 0x00
    ldi     r31, 0x80
    ld      r24, Z
    ret
    .size read_unmapped, .-read_unmapped

    .globl write_unmapped
    .type write_unmapped, @function
write_unmapped:
    ldi     r30, 0x00
    ldi     r31, 0x80
    ldi     r24, 10
    st      Z, r24
    ret
    .size write_unmapped, .-write_unmapped

    .globl fetch_unmapped
    .type fetch_unmapped, @function
fetch_unmapped:
    ldi     r30, 0x00
    ldi     r31, 0x40
    ijmp
    .size fetch_unmapped, .-fetch_unmapped
