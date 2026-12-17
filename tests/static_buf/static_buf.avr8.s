    ; The harness hooks foobar with a model that writes 0x000004A1
    ; (little-endian) to a buffer in data memory and returns its address in
    ; r25:r24.  Read the low 16 bits back into r25:r24.
    .text
foobar:
    nop                     ; placeholder for the model; test is at offset 2
test:
    rcall   foobar
    movw    r30, r24        ; load through the address the model returned
    ld      r24, Z+
    ld      r25, Z
    nop
