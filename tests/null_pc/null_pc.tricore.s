    .text
test:
    call    zero_return
    nop
zero_return:
    # ret jumps to a11, so with a saved context to restore it returns to NULL.
    mov %d0, 0
    mov.a %a11, %d0
    ret
    nop
