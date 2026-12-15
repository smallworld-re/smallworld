    ; Jump to a null pointer.  Code is loaded at 0x1000, so address 0 is
    ; unmapped.
    .text
test:
    clr     r30
    clr     r31
    ijmp
    nop
