"""Generate nix/patches/ghidra-xtensa.patch and nix/patches/pypcode-xtensa.patch.

Both patches make the same fixes to Ghidra's Xtensa SLEIGH language, which
gets several instructions wrong for emulation: one to Ghidra's own copy, for
the Ghidra emulator, and one to the older copy pypcode bundles, for angr,
whose fields are named differently. Make changes to the fixes here and
regenerate both patches, rather than editing either patch.

Usage:

    python nix/patches/make-xtensa-patches.py GHIDRA PYPCODE

GHIDRA is the root of a Ghidra installation (the directory holding Ghidra/)
and PYPCODE pypcode's package directory (the one holding processors/), both
with their stock, unpatched Xtensa language. Each fix asserts what it
changes, so the script fails, rather than writing a wrong patch, if either
language has changed.
"""

import argparse
import difflib
import pathlib
import re
import typing

LANGUAGES = "Ghidra/Processors/Xtensa/data/languages"
FILES = ("xtensaArch.sinc", "xtensaInstructions.sinc", "xtensaMain.sinc")

# The fixes are written with Ghidra's field names; pypcode's copy names
# these fields differently.
PYPCODE_NAMES = {
    "op_t": "u4_4_7",
    "op_s": "u4_8_11",
    "ri16_i16": "u16_8_23",
    "srel_oex_sh2": "srel_8_23_oex_sb2",
}


class Language:
    """One copy of the language's sources, being fixed."""

    def __init__(self, files: typing.Dict[str, str], names: typing.Dict[str, str]):
        self.files = dict(files)
        self.names = names

    def rename(self, text: str) -> str:
        for ghidra, other in self.names.items():
            text = re.sub(rf"\b{ghidra}\b", other, text)
        return text

    def sub(self, file: str, old: str, new: str, count: int = 1) -> None:
        old, new = self.rename(old), self.rename(new)
        found = self.files[file].count(old)
        assert found == count, (old, found)
        self.files[file] = self.files[file].replace(old, new)

    def replace_constructor(self, name: str, new: str) -> None:
        """Replace the floating-point conversion constructor ``name``."""
        text = self.files["xtensaInstructions.sinc"]
        head = self.rename(f":{name} ar, fs, op_t is ")
        assert text.count(head) == 1, name
        start = text.index(head)
        end = text.index("\n}", start) + 2
        self.files["xtensaInstructions.sinc"] = (
            text[:start] + self.rename(new) + text[end:]
        )


NSA = """:nsa at, as is op2 = 0b0100 & op1 = 0 & ar = 0b1110 & as & at & op0 = 0 {
    at = lzcount(~as);
}"""
FIXED_NSA = """:nsa at, as is op2 = 0b0100 & op1 = 0 & ar = 0b1110 & as & at & op0 = 0 {
    # Leading bits equal to the sign bit, less the sign bit itself.
    local sign:4 = zext(as s< 0) * 0xffffffff;
    at = lzcount(as ^ sign) - 1;
}"""

# FLOOR.S, CEIL.S, ROUND.S, TRUNC.S and UTRUNC.S, as QEMU's ftoi_s and
# ftoui_s: scale, round as each says, then saturate. A NaN gives the largest
# result; UTRUNC.S converts a negative value as TRUNC.S does. A float32 at
# or above 2**31 (2**32) is out of range however it rounds, as is one below
# -2**31, so the range tests need no rounded value.
CONVERT_SIGNED = """\tlocal v = fs f* int2float(scale);
\tlocal big:4 = int2float(0x80000000:8);
\tlocal isnan:1 = nan(v);
\tlocal high:1 = isnan || (big f<= v);
\tlocal low:1 = v f< f- big;
\tlocal ok:1 = !high && !low;
\tar = zext(high) * 0x7fffffff + zext(low) * 0x80000000 + zext(ok) * whole;
"""
ROUND_TO_NEAREST = """\t# Round to nearest, ties to even.
\tlocal whole:4 = trunc(v);
\tlocal frac = v f- int2float(whole);
\tlocal half = int2float(1:4) f/ int2float(2:4);
\tlocal odd:4 = whole & 1;
\tlocal nearest:4 = whole + zext(frac f> half) - zext(frac f< f- half)
\t\t+ zext(frac f== half) * odd - zext(frac f== f- half) * odd;
"""
UTRUNC = """:utrunc.s ar, fs, op_t is op2 = 0b1110 & op1 = 0b1010 & ar & fs & op_t & op0 = 0 {
\tlocal scale:4 = 1 << op_t;
\tlocal v = fs f* int2float(scale);
\tlocal big:4 = int2float(0x80000000:8);
\tlocal huge:4 = int2float(0x100000000:8);
\tlocal whole:8 = trunc(v);
\tlocal isnan:1 = nan(v);
\tlocal high:1 = isnan || (huge f<= v);
\tlocal low:1 = v f< f- big;
\tlocal ok:1 = !high && !low;
\tar = zext(high) * 0xffffffff + zext(low) * 0x80000000 + zext(ok) * whole:4;
}"""


def convert(name: str, op2: str, rounded: str) -> str:
    return (
        f":{name} ar, fs, op_t is op2 = {op2} & op1 = 0b1010 & ar & fs & op_t & op0 = 0 {{\n"
        "\tlocal scale:4 = 1 << op_t;\n"
        + CONVERT_SIGNED.replace("zext(ok) * whole", f"zext(ok) * {rounded}")
        + "}"
    )


# The MAC16 multiplies, by name, and the halves of their operands they take.
MAC16 = re.compile(
    r"^:(u?mul[as]?\.(?:aa|ad|da|dd)\.(ll|hl|lh|hh)(?:\.ld(?:inc|dec))?) (.*?)\{\n(.*?)\n\}",
    re.M | re.S,
)
HALF = r"tm{}:2 = (\w+)(\(2\)|:2);"


def halves_taken(body: str) -> str:
    taken = ""
    for operand in (1, 2):
        match = re.search(HALF.format(operand), body)
        assert match is not None
        taken += "h" if match.group(2) == "(2)" else "l"
    return taken


MADD = """:madd.s fr, fs, ft is op2 = 0b0100 & op1 = 0b1010 & fr & fs & ft & op0 = 0 {
\tfr = fr f+ (fs f* ft);
}"""
MSUB = """:msub.s fr, fs, ft is op2 = 0b0101 & op1 = 0b1010 & fr & fs & ft & op0 = 0 {
\tfr = fr f- (fs f* ft);
}"""
# MADD.S and MSUB.S round once, after adding the exact product. The product
# of two singles is exact in double precision. The double-precision sum is
# rounded, so it is rounded to odd before rounding to single, which then
# rounds as the exact sum would (53 bits being at least 2 * 24 + 2): TwoSum
# gives the sum's exact error, and if it isn't zero and the sum's last bit is
# even, the sum moves one place towards it. An infinite or NaN sum has no
# error to correct.
FUSED = """macro fusedAdd(acc, product) {
\tlocal addend:8 = float2float(acc);
\tlocal sum:8 = addend f+ product;
\tlocal virtual:8 = sum f- addend;
\tlocal error:8 = (addend f- (sum f- virtual)) f+ (product f- virtual);
\tlocal bits:8 = sum;
\tlocal inexact:1 = !nan(error) && (error f!= 0) && ((bits & 1) == 0);
\tlocal away:1 = (error f> 0) == (sum f> 0);
\tbits = bits + zext(inexact && away) - zext(inexact && !away);
\tacc = float2float(bits);
}

:madd.s fr, fs, ft is op2 = 0b0100 & op1 = 0b1010 & fr & fs & ft & op0 = 0 {
\tlocal product:8 = float2float(fs) f* float2float(ft);
\tfusedAdd(fr, product);
}"""
FUSED_MSUB = """:msub.s fr, fs, ft is op2 = 0b0101 & op1 = 0b1010 & fr & fs & ft & op0 = 0 {
\tlocal product:8 = f- (float2float(fs) f* float2float(ft));
\tfusedAdd(fr, product);
}"""

MOVSP = """:movsp at, as is op2 = 0 & op1 = 0 & ar = 0b0001 & as & at & op0 = 0 {
\tat = (zext(WindowStart == 0) * at) + (zext(WindowStart != 0) * as);
}"""
# MOVSP raises an Alloca exception when the caller's frame is in memory
# (WindowStart's three bits below WindowBase are clear), and the handler
# moves the caller's a0-a3, which the spill left in the 16 bytes below this
# frame's stack pointer, to below the new one. Without exceptions, MOVSP
# makes the move itself.
FIXED_MOVSP = """:movsp at, as is op2 = 0 & op1 = 0 & ar = 0b0001 & as & at & op0 = 0 {
\tlocal new:4 = as;
\tlocal old:4 = a1;
\tlocal starts:4 = zext(WindowStart:2) | (zext(WindowStart:2) << 16);
\tlocal below:4 = (starts >> ((WindowBase & 15) + 13)) & 7;
\tif (below != 0) goto <move>;
\tlocal a0save:4 = *:4 (old - 16);
\tlocal a1save:4 = *:4 (old - 12);
\tlocal a2save:4 = *:4 (old - 8);
\tlocal a3save:4 = *:4 (old - 4);
\t*:4 (new - 16) = a0save;
\t*:4 (new - 12) = a1save;
\t*:4 (new - 8) = a2save;
\t*:4 (new - 4) = a3save;
\t<move>
\tat = new;
}"""

# MOVEQZ, MOVNEZ, MOVLTZ, MOVGEZ, MOVT and MOVF, and their .S forms: the
# constructor's head, the condition that skips the move, and the move.
CONDITIONAL_MOVE = re.compile(
    r"^(:mov(?:eqz|nez|ltz|gez|t|f)(?:\.s)? .*? \{)\n"
    r"\tif \((.*)\) ?goto <end>;\n\t(\w+) = (\w+);\n\t<end>\n\}",
    re.M,
)

L32R = """:l32r at, srel_oex_sh2 is srel_oex_sh2 & at & op0 = 0b0001 {
    at = srel_oex_sh2;
}"""
FIXED_L32R = """:l32r at, srel_oex_sh2 is srel_oex_sh2 & ri16_i16 & at & op0 = 0b0001 {
    # With the Extended L32R option enabled, by LITBASE's low bit, the
    # literal is at a negative offset from LITBASE instead of from PC.
    local offset:4 = (ri16_i16 | 0xffff0000) << 2;
    local extended:1 = (LITBASE & 1) != 0;
    local address:4 = zext(extended) * ((LITBASE & 0xfffff000) + offset)
        + zext(!extended) * &srel_oex_sh2;
    at = *:4 address;
}"""

# The Floating-Point Coprocessor option's division and square root steps,
# which the language leaves out. Their hardware results are approximations and
# partial results that only the toolchain's division and square root
# sequences combine; like QEMU, these give those sequences' results directly.
DIVSQRT = """
## Floating-point division and square root steps ##

# As QEMU models them: MKDADJ.S divides and MKSADJ.S takes the square root,
# ADDEXPM.S moves the result to where the sequences finish, and the other
# steps leave their destinations alone. The toolchain's sequences, such as
# libgcc's __divsf3 and __ieee754_sqrtf, then give correctly rounded results;
# the instructions don't give the hardware's intermediate values.

:const.s fr, op_s is op2 = 0b1111 & op1 = 0b1010 & fr & op_s & at = 0b0011 & op0 = 0 {
\tlocal which:4 = op_s;
\tfr = zext(which == 1) * 0x3f800000 + zext(which == 2) * 0x40000000
\t\t+ zext(which == 3) * 0x3f000000;
}
:div0.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b0111 & op0 = 0 { }
:sqrt0.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1001 & op0 = 0 { }
:nexp01.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1011 & op0 = 0 { }
:addexp.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1110 & op0 = 0 { }
:addexpm.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1111 & op0 = 0 {
\tfr = fs;
}
:recip0.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1000 & op0 = 0 {
\tfr = int2float(1:4) f/ fs;
}
:rsqrt0.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1010 & op0 = 0 {
\tfr = int2float(1:4) f/ sqrt(fs);
}
:mksadj.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1100 & op0 = 0 {
\tfr = sqrt(fs);
}
:mkdadj.s fr, fs is op2 = 0b1111 & op1 = 0b1010 & fr & fs & at = 0b1101 & op0 = 0 {
\tfr = fs f/ fr;
}
:maddn.s fr, fs, ft is op2 = 0b0110 & op1 = 0b1010 & fr & fs & ft & op0 = 0 { }
:divn.s fr, fs, ft is op2 = 0b0111 & op1 = 0b1010 & fr & fs & ft & op0 = 0 { }
"""


def fix(language: Language) -> None:
    instructions = "xtensaInstructions.sinc"
    language.sub(instructions, NSA, FIXED_NSA)

    language.replace_constructor(
        "floor.s", convert("floor.s", "0b1010", "trunc(floor(v))")
    )
    language.replace_constructor(
        "ceil.s", convert("ceil.s", "0b1011", "trunc(ceil(v))")
    )
    language.replace_constructor("trunc.s", convert("trunc.s", "0b1001", "trunc(v)"))
    language.replace_constructor(
        "round.s",
        convert("round.s", "0b1000", "nearest").replace(
            "\tar = zext(high)", ROUND_TO_NEAREST + "\tar = zext(high)"
        ),
    )
    language.replace_constructor("utrunc.s", UTRUNC)

    # MAC16: the multiplies stage their operands in M1 and M2, which are
    # architectural registers the instructions don't write.
    staged = language.files[instructions].count("\tM1 = zext(tm1);\n")
    assert staged == 52, staged
    language.sub(instructions, "\tM1 = zext(tm1);\n", "", staged)
    language.sub(instructions, "\tM2 = zext(tm2);\n", "", staged)
    text = language.files[instructions]
    for old, new in (
        ("sext(M1:2)", "sext(tm1)"),
        ("sext(M2:2)", "sext(tm2)"),
        ("zext(M1:2)", "zext(tm1)"),
        ("zext(M2:2)", "zext(tm2)"),
    ):
        text = text.replace(old, new)
    assert "M1:2" not in text and "M2:2" not in text

    # MAC16's .HL and .LH name the halves in operand order (.HL: the first
    # operand's high half, the second's low), as the AA, AD and DD
    # multiplies take them; the DA multiplies and the multiply/accumulates
    # with a load take them the other way round. The DD multiply/accumulates
    # with load and increment are also named as DA ones.
    for halves in ("ll", "hl", "lh", "hh"):
        text, renamed = re.subn(
            rf"^:mula\.da\.{halves}\.ldinc (.*? is op2 = 0x0 )",
            rf":mula.dd.{halves}.ldinc \1",
            text,
            flags=re.M,
        )
        assert renamed == 1, halves
    swapped = 0

    def take_named_halves(match: re.Match) -> str:
        nonlocal swapped
        name, wanted, operands, body = match.groups()
        if halves_taken(body) == wanted:
            return match.group(0)
        assert halves_taken(body) == wanted[::-1], name
        swapped += 1
        for operand, half in ((1, wanted[0]), (2, wanted[1])):
            old = re.search(HALF.format(operand), body)
            assert old is not None
            body = body.replace(
                old.group(0),
                f"tm{operand}:2 = {old.group(1)}{'(2)' if half == 'h' else ':2'};",
            )
        return f":{name} {operands}{{\n{body}\n}}"

    text = MAC16.sub(take_named_halves, text)
    assert swapped == 12, swapped
    language.files[instructions] = text

    language.sub(instructions, L32R, FIXED_L32R)
    language.sub(instructions, MADD, FUSED)
    language.sub(instructions, MOVSP, FIXED_MOVSP)

    # The conditional moves branch within their p-code, which angr can only
    # follow when the condition is concrete. As selects, they need no branch,
    # so a symbolic condition gives a symbolic result.
    text, moves = CONDITIONAL_MOVE.subn(
        lambda m: f"{m.group(1)}\n\t{m.group(3)} = zext({m.group(2)}) * {m.group(3)}"
        f" + zext(!({m.group(2)})) * {m.group(4)};\n}}",
        language.files[instructions],
    )
    assert moves == 12, moves
    language.files[instructions] = text
    language.sub(instructions, MSUB, FUSED_MSUB)

    # ANY4, ALL4, ANY8 and ALL8 load the next Boolean register's value plus
    # one, rather than the next Boolean register, as * binds before +.
    text = language.files[instructions]
    found = text.count("*[register]:1 &:4 bs+")
    assert found == 20, found
    language.files[instructions] = re.sub(
        r"\*\[register\]:1 &:4 bs\+(\d)", r"*[register]:1 (&:4 bs + \1)", text
    )

    # MAC16's multiply/subtracts, which the language leaves out: the
    # multiply/accumulates with op1 4 higher and the product subtracted.
    accumulates = re.compile(
        r"^:mula\.(aa|ad|da|dd)\.(ll|hl|lh|hh) (.*?)op1 = 0x([89ab])(.*?)\{\n(.*?)\n\}\n",
        re.M | re.S,
    )
    subtracts = []
    for match in accumulates.finditer(language.files[instructions]):
        body = match.group(6).replace("ACC = ACC + (", "ACC = ACC - (")
        assert "ACC = ACC - (" in body
        op1 = format(int(match.group(4), 16) + 4, "x")
        subtracts.append(
            f"# MULS.{match.group(1).upper()}.{match.group(2).upper()}"
            " - Signed Multiply/Subtract\n"
            f":muls.{match.group(1)}.{match.group(2)} {match.group(3)}op1 = 0x{op1}"
            f"{match.group(5)}{{\n{body}\n}}\n"
        )
    assert len(subtracts) == 16, len(subtracts)

    # NEG.S subtracts from zero, which gives +0 for +0.
    language.sub(instructions, "\tfr = 0 f- fs;\n}", "\tfr = f- fs;\n}")

    anchor = "\n## Loop Option ##"
    language.sub(
        instructions,
        anchor,
        "\n## MAC16 option: multiply/subtract ##\n\n"
        + "\n".join(subtracts)
        + DIVSQRT
        + anchor,
    )
    multiplies = list(MAC16.finditer(language.files[instructions]))
    assert len(multiplies) == 68, len(multiplies)
    assert all(halves_taken(m.group(4)) == m.group(2) for m in multiplies)

    # CALL4/8/12 and CALLX4/8/12 drop bits 28 and 29 of the return address.
    for window in ("4", "8", "c"):
        language.sub(
            "xtensaMain.sinc",
            f"loc = ((inst_start + 3) & 0x0fffffff) | 0x{window}0000000;",
            f"loc = ((inst_start + 3) & 0x3fffffff) | 0x{window}0000000;",
        )

    # Special registers 176 and 208, CONFIGID0 and CONFIGID1, are named by
    # number and left out of the special register operand, so RSR and WSR
    # of them don't decode.
    for number, name in ((176, "CONFIGID0"), (208, "CONFIGID1")):
        text, renamed = re.subn(
            rf"\bsr{number}\b", name, language.files["xtensaArch.sinc"]
        )
        assert renamed == 1, number
        language.files["xtensaArch.sinc"] = text
    language.sub(
        "xtensaMain.sinc",
        "     _              EPC1        EPC2        EPC3        # 0x2c_",
        "     CONFIGID0      EPC1        EPC2        EPC3        # 0x2c_",
    )
    language.sub(
        "xtensaMain.sinc",
        "     _              EXCSAVE1    EXCSAVE2    EXCSAVE3    # 0x34_",
        "     CONFIGID1      EXCSAVE1    EXCSAVE2    EXCSAVE3    # 0x34_",
    )

    # PS.CALLINC is PS[17:16] and PS.WOE PS[18].
    language.sub(
        "xtensaArch.sinc",
        '@define PS_CALLINC\t"PS[12,2]"',
        '@define PS_CALLINC\t"PS[16,2]"',
    )
    language.sub(
        "xtensaArch.sinc",
        '@define\tPS_WOE\t\t"PS[14,1]"',
        '@define\tPS_WOE\t\t"PS[18,1]"',
    )


GHIDRA_HEADER = """\
Fix Ghidra's Xtensa language for emulation.

Generated by make-xtensa-patches.py: change the fixes there, not here.

Ghidra's Xtensa specification targets decompilation and gets these wrong when
emulated; nix/ghidra.nix recompiles xtensa_le.sla and xtensa_be.sla with this
patch applied. pypcode-xtensa.patch makes the same fixes to the older copy of
the language pypcode bundles, for angr. The fixes favour emulation over
decompilation, so they are SmallWorld's own rather than Ghidra's.

- NSA counts the leading zeros of the complement of its operand, so it is
  right only for negative values.  It counts the redundant sign bits.
- FLOOR.S and CEIL.S write the rounded value's floating-point bits, not the
  integer. TRUNC.S and ROUND.S multiply their operand by the scale's integer
  bits taken as a float, so they return 0, and wrap values out of range;
  ROUND.S also rounds ties away from zero, where Xtensa rounds them to even.
  UTRUNC.S takes a result above 0xffff as an overflow, and gives 0x7fffffff
  for a negative value. The patch gives all five QEMU's definition: a NaN
  gives the largest result, values out of range saturate, and UTRUNC.S
  converts a negative value as TRUNC.S does.
- ANY4, ALL4, ANY8 and ALL8 read the first Boolean register plus one, rather
  than the Boolean register after it, so ANY4 and ANY8 are always true.
- The MAC16 multiplies stage their 16-bit operands in M1 and M2, architectural
  registers they don't write.
- The MAC16 DA multiplies, and the multiply/accumulates with a load, take
  the .HL and .LH halves the wrong way round: .HL is the first operand's
  high half times the second's low half. The DD multiply/accumulates with
  load and increment are named as DA ones.
- MAC16's multiply/subtracts, MULS.*, are missing; the patch adds them.
- CALL4/8/12 and CALLX4/8/12 drop bits 28 and 29 of the return address.
- Special registers 176 and 208, CONFIGID0 and CONFIGID1, are left out of
  the special register operand, so RSR and WSR of them don't decode.
- PS.CALLINC and PS.WOE are put in PS bits 13:12 and 14, where the ISA has
  them in 17:16 and 18.
- L32R ignores LITBASE, so with the Extended L32R option enabled it loads
  from the wrong address.
- NEG.S subtracts from zero, which gives +0 rather than -0 for +0.
- MADD.S and MSUB.S round the product before adding it, where Xtensa fuses
  them, rounding once.
- The conditional moves (MOVEQZ, MOVNEZ, MOVLTZ, MOVGEZ, MOVT, MOVF and their
  .S forms) branch within their p-code, which angr can't follow on a
  symbolic condition; the patch makes them selects.
- MOVSP moves whenever any window is live, where the hardware raises an
  Alloca exception if the caller's frame is in memory, whose handler moves
  the caller's saved a0-a3 to below the new stack pointer; the patch makes
  that move itself.
- The floating-point division and square root steps (DIV0.S, RECIP0.S,
  SQRT0.S, RSQRT0.S, NEXP01.S, MKDADJ.S, MKSADJ.S, ADDEXP.S, ADDEXPM.S,
  CONST.S, MADDN.S, DIVN.S) are missing. The hardware's
  approximations and partial results are only documented in Cadence's
  manuals, so the patch adds them as QEMU models them: the sequences the
  toolchain builds division and square root from get correctly rounded
  results, but the instructions don't produce the hardware's intermediate
  values.

Register windows, the special and user registers, and zero-overhead loops,
which the language leaves to userops or to the decoder's context, are
emulated by smallworld/emulators/ghidra/machdefs/xtensa.py.

"""

PYPCODE_HEADER = """\
Fix pypcode's copy of Ghidra's Xtensa language for emulation.

Generated by make-xtensa-patches.py: change the fixes there, not here.

The same fixes as ghidra-xtensa.patch, which lists them, made to the older
copy of the language pypcode bundles, whose fields are named differently.
overrides.nix applies it and recompiles xtensa_le.sla and xtensa_be.sla with
pypcode's own SLEIGH compiler, so angr emulates the instructions as Ghidra
does.

Register windows, the special and user registers, and zero-overhead loops,
which the language leaves to userops or to the decoder's context, are
emulated by smallworld/emulators/angr/machdefs/xtensa.py.

"""


def patch(directory: pathlib.Path, names: typing.Dict[str, str], header: str) -> str:
    original = {name: (directory / name).read_text() for name in FILES}
    language = Language(original, names)
    fix(language)
    hunks: typing.List[str] = []
    for name in FILES:
        path = f"{LANGUAGES}/{name}"
        hunks.extend(
            difflib.unified_diff(
                original[name].splitlines(keepends=True),
                language.files[name].splitlines(keepends=True),
                f"a/{path}",
                f"b/{path}",
            )
        )
    return header + "".join(hunks)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("ghidra", type=pathlib.Path, help="Ghidra's installation root")
    parser.add_argument(
        "pypcode", type=pathlib.Path, help="pypcode's package directory"
    )
    args = parser.parse_args()
    here = pathlib.Path(__file__).parent
    (here / "ghidra-xtensa.patch").write_text(
        patch(args.ghidra / LANGUAGES, {}, GHIDRA_HEADER)
    )
    (here / "pypcode-xtensa.patch").write_text(
        patch(
            args.pypcode / "processors/Xtensa/data/languages",
            PYPCODE_NAMES,
            PYPCODE_HEADER,
        )
    )


if __name__ == "__main__":
    main()
