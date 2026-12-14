    ; One access through each of the AVR's ways to reach memory, and the
    ; instructions that depend on how SmallWorld lays out its address spaces
    ; or that nix/patches/ghidra-avr8.patch fixes.  See
    ; tests/harness/scenarios/avr8.py for the values checked.
    .text
_start:
    clr     r1
    out     0x3f, r1        ; SREG = 0
    ldi     r16, 0xff       ; SP = 0x08ff, through the I/O space
    out     0x3d, r16
    ldi     r16, 0x08
    out     0x3e, r16

    ; lds and sts: direct data addresses.
    ldi     r16, 0x5a
    sts     0x0100, r16
    lds     r2, 0x0100

    ; st and ld through X, Y+q and -Z.
    ldi     r26, 0x10
    ldi     r27, 0x01
    ldi     r16, 0x11
    st      X+, r16         ; data[0x110] = 0x11, X = 0x111
    ldi     r28, 0x20
    ldi     r29, 0x01
    ldi     r16, 0x22
    std     Y+3, r16        ; data[0x123] = 0x22
    ldd     r3, Y+3
    ldi     r30, 0x40
    ldi     r31, 0x01
    ldi     r16, 0x23
    st      -Z, r16         ; data[0x13f] = 0x23, Z = 0x13f

    ; The general registers are data memory: data[5] is r5.
    ldi     r16, 0x33
    mov     r5, r16
    ldi     r30, 5
    ldi     r31, 0
    ld      r4, Z

    ; I/O: GPIOR0 is I/O register 0x1e, data address 0x3e.
    ldi     r16, 0x44
    out     0x1e, r16
    in      r6, 0x1e

    ; lpm reads program memory by byte address.
    ldi     r30, lo8(table + 1)
    ldi     r31, hi8(table + 1)
    lpm     r7, Z
    movw    r22, r30        ; r23:r22 = table + 1, where read hooks see lpm read

    ; lpm reads one byte, so it reads the last byte of program memory too.
    ldi     r30, 0xff
    ldi     r31, 0xff
    lpm                     ; r0 = flash[0xffff]
    sts     0x0147, r0

    ; spm does what SPMCSR selects, and SmallWorld doesn't model
    ; self-programming: flash stays as it is.  The language once stored
    ; R1:R0 at 2·Z, which here is _start.
    ldi     r30, 0x00
    ldi     r31, 0x08
    ldi     r16, 0xef
    mov     r0, r16
    ldi     r16, 0xbe
    mov     r1, r16
    spm
    clr     r1

    ; push and pop.
    ldi     r16, 0x66
    push    r16
    pop     r8

    ; A call pushes its return address, a word address, low byte first, so
    ; it lies in memory high byte first, as code that reads it (avr-libc's
    ; setjmp) expects.
    ldi     r24, pm_lo8(after)
    ldi     r25, pm_hi8(after)
    rcall   peek
after:

    ; cpse skips a one-word instruction, sbrs a two-word one.
    ldi     r16, 7
    ldi     r17, 7
    cpse    r16, r17
    ldi     r16, 0x99
    mov     r9, r16
    sbrs    r16, 0
    sts     0x0130, r16

    ; A skip applies only straight after the skip instruction: reached again
    ; by a branch, the instruction it skipped runs.
    clr     r18
    ldi     r19, 3
    cpse    r18, r18
skipped:
    inc     r18             ; skipped once, then run twice: r18 = 2
    dec     r19
    brne    skipped

    ; fmul and fmuls shift their product left one bit.
    ldi     r16, 0x40
    ldi     r17, 0x40
    fmul    r16, r17
    movw    r10, r0         ; r11:r10 = 0x2000
    ldi     r16, 0xc0
    fmuls   r16, r17
    movw    r12, r0         ; r13:r12 = 0xe000
    clr     r1

    ; C is bit 15 of the product before the shift, and Z whether the
    ; shifted result is 0; fmulsu multiplies a signed Rd by an unsigned Rr.
    ; R1:R0 and SREG after each land at data[0x148+], three bytes apiece.
    out     0x3f, r1
    ldi     r16, 0xff
    ldi     r17, 0xff
    fmul    r16, r17        ; 0xff * 0xff = 0xfe01: 0xfc02, C
    in      r16, 0x3f
    sts     0x0148, r0
    sts     0x0149, r1
    sts     0x014a, r16
    clr     r1
    out     0x3f, r1
    ldi     r16, 0xff
    fmulsu  r16, r17        ; -1 * 255 = 0xff01: 0xfe02, C
    in      r16, 0x3f
    sts     0x014b, r0
    sts     0x014c, r1
    sts     0x014d, r16
    clr     r1
    out     0x3f, r1
    ldi     r16, 0x80
    ldi     r17, 0x80
    fmuls   r16, r17        ; -128 * -128 = 0x4000: 0x8000
    in      r16, 0x3f
    sts     0x014e, r0
    sts     0x014f, r1
    sts     0x0150, r16
    clr     r1
    out     0x3f, r1
    ldi     r16, 0x80
    ldi     r17, 0
    fmul    r16, r17        ; 0x80 * 0 = 0: Z
    in      r16, 0x3f
    sts     0x0151, r0
    sts     0x0152, r1
    sts     0x0153, r16
    clr     r1

    ; SREG through in.
    out     0x3f, r1
    sec
    sez
    in      r14, 0x3f

    ; adc's V depends on the carry in, and adiw's on its operand; H is the
    ; carry or borrow from bit 3.  SREG after each lands at data[0x140+].
    out     0x3f, r1
    ldi     r16, 0xff
    ldi     r17, 0x80
    adc     r16, r17        ; 0xff + 0x80: C, V, S
    in      r16, 0x3f
    sts     0x0140, r16
    out     0x3f, r1
    sec
    ldi     r16, 0x7f
    ldi     r17, 0
    adc     r16, r17        ; 0x7f + 0 + 1: H, V, N
    in      r16, 0x3f
    sts     0x0141, r16
    out     0x3f, r1
    ldi     r28, 0xff
    ldi     r29, 0x7f
    adiw    r28, 1          ; 0x7fff + 1: V, N
    in      r16, 0x3f
    sts     0x0142, r16
    out     0x3f, r1
    ldi     r16, 0x10
    subi    r16, 1          ; 0x10 - 1: H
    in      r16, 0x3f
    sts     0x0143, r16
    out     0x3f, r1
    sec
    ldi     r16, 0x1f
    ldi     r17, 0x0f
    cpc     r16, r17        ; 0x1f - 0x0f - 1: H, from the carry in
    in      r16, 0x3f
    sts     0x0144, r16
    out     0x3f, r1
    ldi     r16, 1
    neg     r16             ; 0 - 1: H, S, N, C
    in      r16, 0x3f
    sts     0x0145, r16
    out     0x3f, r1
    ldi     r16, 0x08
    ldi     r17, 0x08
    add     r16, r17        ; 0x08 + 0x08: H
    in      r16, 0x3f
    sts     0x0146, r16

    ; sbi and cbi read I/O memory, change a bit and write it back; sbis and
    ; sbic read it to decide whether to skip.  Ghidra runs them as ops on
    ; memory itself, which hooks must still see.  PORTB (data 0x25) starts
    ; at 1, and a read hook makes PINB (data 0x23) read 0x04.
    ldi     r16, 0x01
    out     0x05, r16       ; PORTB = 0x01
    sbi     0x05, 3         ; PORTB = 0x09
    cbi     0x05, 0         ; PORTB = 0x08
    clr     r19
    sbis    0x03, 2         ; skips, if the hook supplies bit 2
    ori     r19, 1
    sbic    0x03, 2         ; doesn't skip
    ori     r19, 2

    ; icall jumps to the word address in Z.
    ldi     r30, pm_lo8(set_r15)
    ldi     r31, pm_hi8(set_r15)
    icall
    rjmp    done

peek:
    pop     r21             ; the return address, high byte first
    pop     r20
    push    r20
    push    r21
    ret

set_r15:
    ldi     r16, 0x77
    mov     r15, r16
    ret

table:
    .byte   0x12, 0x34

done:
    nop
