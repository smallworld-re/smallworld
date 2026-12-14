    .text
    # Xtensa MAC16 option: the 40-bit accumulator, the m registers, and the
    # multiply and multiply-accumulate forms.
    # a2 holds the argument on entry and the result on exit.
mac16:
    slli    a3, a2, 5
    xor     a3, a3, a2
    mul.aa.ll  a2, a3
    mula.aa.hh a2, a3
    rsr     a4, acclo
    rsr     a5, acchi
    wsr     a2, m0
    wsr     a3, m2
    mula.dd.lh m0, m2
    muls.ad.hl a3, m2
    rsr     a6, acclo
    umul.aa.ll a2, a3
    rsr     a7, acclo
    rsr     a8, acchi
    slli    a5, a5, 24
    xor     a2, a4, a5
    xor     a2, a2, a6
    slli    a7, a7, 3
    add     a2, a2, a7
    slli    a8, a8, 16
    xor     a2, a2, a8
