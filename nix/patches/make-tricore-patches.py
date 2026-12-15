"""Generate nix/patches/ghidra-tricore.patch and nix/patches/pypcode-tricore.patch.

Both patches make the same fixes to Ghidra's TriCore SLEIGH language, which
leaves several instructions empty: one to Ghidra's own copy, for the Ghidra
emulator, and one to the older copy pypcode bundles, for angr. The copies
differ elsewhere, so each gets its own patch. Make changes to the fixes here
and regenerate both patches, rather than editing either patch.

Usage:

    python nix/patches/make-tricore-patches.py GHIDRA PYPCODE

GHIDRA is the root of a Ghidra installation (the directory holding Ghidra/)
and PYPCODE pypcode's package directory (the one holding processors/), both
with their stock, unpatched TriCore language. Each fix asserts what it
changes, so the script fails, rather than writing a wrong patch, if either
language has changed.
"""

import argparse
import difflib
import pathlib
import typing

LANGUAGES = "Ghidra/Processors/tricore/data/languages"
FILES = ("tricore.sinc",)


class Language:
    """One copy of the language's sources, being fixed."""

    def __init__(self, files: typing.Dict[str, str]):
        self.files = dict(files)

    def sub(self, file: str, old: str, new: str, count: int = 1) -> None:
        found = self.files[file].count(old)
        assert found == count, (old, found)
        self.files[file] = self.files[file].replace(old, new)

    def replace_constructor(self, head: str, body: str) -> None:
        """Replace the body of the one constructor whose first line is
        ``head``, from its opening brace to its closing one."""
        text = self.files["tricore.sinc"]
        assert text.count(head + "\n{\n") == 1, head
        start = text.index(head + "\n{\n") + len(head) + 1
        end = text.index("\n}\n", start) + 2
        self.files["tricore.sinc"] = text[:start] + "{\n" + body + "}" + text[end:]


# Angr's p-code engine can't follow a branch within an instruction's p-code,
# so nothing here branches: traps take their condition as an argument, and
# choices are selects.
HELPERS = """define pcodeop saveCallerState;
define pcodeop restoreCallerState;

# context_trap(tin, condition): a context management (class 3) trap with
# trap identification number tin, if condition holds.
define pcodeop context_trap;

# The lower context save of SVLCX and BISR: trap if the free context list is
# empty (FCU), store the lower context to the CSA block that FCX names, link
# it from PCXI as a lower context, and take it from the free list. tmp_FCX
# is set to FCX's old value, for the caller's FCD check.
macro save_lower_csa(tmp_FCX) {
\tcontext_trap(4:1, FCX == 0);
\ttmp_FCX = FCX;
\tlocal ea:4 = ((FCX & 0xf0000) << 12) | ((FCX & 0xffff) << 6);
\tlocal new_FCX:4 = *[ram]:4 ea;
\t*[ram]:4 ea = PCXI;
\t*[ram]:4 (ea + 4) = a11;
\t*[ram]:4 (ea + 8) = a2;
\t*[ram]:4 (ea + 12) = a3;
\t*[ram]:4 (ea + 16) = d0;
\t*[ram]:4 (ea + 20) = d1;
\t*[ram]:4 (ea + 24) = d2;
\t*[ram]:4 (ea + 28) = d3;
\t*[ram]:4 (ea + 32) = a4;
\t*[ram]:4 (ea + 36) = a5;
\t*[ram]:4 (ea + 40) = a6;
\t*[ram]:4 (ea + 44) = a7;
\t*[ram]:4 (ea + 48) = d4;
\t*[ram]:4 (ea + 52) = d5;
\t*[ram]:4 (ea + 56) = d6;
\t*[ram]:4 (ea + 60) = d7;
\t# TriCore 1.6.1's PCXI: PCPN in bits 29:22, PIE in 21 and UL in 20.
\tlocal ccpn:4 = zext($(ICR_CCPN));
\tlocal ie:4 = zext($(ICR_IE));
\tPCXI = (PCXI & 0xc0000000) | (ccpn << 22) | (ie << 21) | (FCX & 0xfffff);
\tFCX = (FCX & 0xfff00000) | (new_FCX & 0xfffff);
}

# Round the double v to the nearest integer, ties to even.
macro round_to_nearest(res, v) {
\tres = trunc(v);
\tlocal frac:8 = v f- int2float(res);
\tlocal half:8 = int2float(1:8) f/ int2float(2:8);
\tlocal odd:8 = res & 1;
\tres = res + zext(frac f> half) - zext(frac f< f- half)
\t\t+ zext(frac f== half) * odd - zext(frac f== f- half) * odd;
}

# Saturate the integer conversion of the float f, which the double v holds
# exactly and whole holds rounded, to a signed word: a NaN gives 0.
macro saturate_signed(res, f, v, whole) {
\tlocal big:8 = int2float(0x80000000:8);
\tlocal isnan:1 = nan(f);
\tlocal high:1 = !isnan && (big f<= v);
\tlocal low:1 = !isnan && (v f< f- big);
\tlocal ok:1 = !isnan && !high && !low;
\tres = zext(high) * 0x7fffffff + zext(low) * 0x80000000 + zext(ok) * whole:4;
}

# As saturate_signed, to an unsigned word: a negative value gives 0.
macro saturate_unsigned(res, f, v, whole) {
\tlocal huge:8 = int2float(0x100000000:8);
\tlocal isnan:1 = nan(f);
\tlocal high:1 = !isnan && (huge f<= v);
\tlocal low:1 = !isnan && (v f< int2float(0:8));
\tlocal ok:1 = !isnan && !high && !low;
\tres = zext(high) * 0xffffffff + zext(ok) * whole:4;
}

# The Q31 value of the float f with exponent adjustment adj: f, flushed to
# zero if subnormal, times 2 ** (31 - adj[8:0]), exactly, as a double.
macro q31_scaled(v, f, adj) {
\tlocal b:4 = (adj << 23) s>> 23;
\tlocal subnormal:1 = f[23,8] == 0;
\tlocal a:4 = f * zext(!subnormal);
\tlocal scale:8 = zext(1054 - b) << 52;
\tv = float2float(a) f* scale;
}

# As saturate_signed, for a Q31 fraction: the range is [-1, 1).
macro saturate_q31(res, f, v, whole) {
\tlocal isnan:1 = nan(f);
\tlocal high:1 = !isnan && (v f> int2float(0x7fffffff:8));
\tlocal low:1 = !isnan && (v f< f- int2float(0x80000000:8));
\tlocal ok:1 = !isnan && !high && !low;
\tres = zext(high) * 0x7fffffff + zext(low) * 0x80000000 + zext(ok) * whole:4;
}
"""

BISR = """\tlocal tmp_FCX:4 = 0;
\tsave_lower_csa(tmp_FCX);
\t$(ICR_IE) = 1;
\tlocal ccpn:4 = {const};
\t$(ICR_CCPN) = ccpn:1;
\tcontext_trap(1:1, tmp_FCX == LCX);
"""

SVLCX = """\tlocal tmp_FCX:4 = 0;
\tsave_lower_csa(tmp_FCX);
\tcontext_trap(1:1, tmp_FCX == LCX);
"""

RSLCX = """\tcontext_trap(5:1, (PCXI & 0xfffff) == 0);
\tcontext_trap(6:1, (PCXI & 0x100000) != 0);
\tlocal ea:4 = ((PCXI & 0xf0000) << 12) | ((PCXI & 0xffff) << 6);
\tlocal new_PCXI:4 = *[ram]:4 ea;
\ta11 = *[ram]:4 (ea + 4);
\ta2 = *[ram]:4 (ea + 8);
\ta3 = *[ram]:4 (ea + 12);
\td0 = *[ram]:4 (ea + 16);
\td1 = *[ram]:4 (ea + 20);
\td2 = *[ram]:4 (ea + 24);
\td3 = *[ram]:4 (ea + 28);
\ta4 = *[ram]:4 (ea + 32);
\ta5 = *[ram]:4 (ea + 36);
\ta6 = *[ram]:4 (ea + 40);
\ta7 = *[ram]:4 (ea + 44);
\td4 = *[ram]:4 (ea + 48);
\td5 = *[ram]:4 (ea + 52);
\td6 = *[ram]:4 (ea + 56);
\td7 = *[ram]:4 (ea + 60);
\t*[ram]:4 ea = FCX;
\tFCX = (FCX & 0xfff00000) | (PCXI & 0xfffff);
\tPCXI = new_PCXI;
"""

FTOI = """\tlocal v:8 = float2float(Rd0811);
\tlocal whole:8 = 0;
\t{rounding}
\tsaturate_signed(Rd2831, Rd0811, v, whole);
"""

FTOU = """\tlocal v:8 = float2float(Rd0811);
\tlocal whole:8 = 0;
\t{rounding}
\tsaturate_unsigned(Rd2831, Rd0811, v, whole);
"""

FTOQ31 = """\tlocal v:8 = 0;
\tq31_scaled(v, Rd0811, Rd1215);
\tlocal whole:8 = 0;
\t{rounding}
\tsaturate_q31(Rd2831, Rd0811, v, whole);
"""

NEAREST = "round_to_nearest(whole, v);"
TOWARD_ZERO = "whole = trunc(v);"

# D[a] times 2 ** (adj[8:0] - 31), exactly as a double, then rounded to
# single precision. TriCore has no subnormal results, so a value below the
# smallest normal flushes to zero.
Q31TOF = """\tlocal b:4 = (Rd1215 << 23) s>> 23;
\tlocal scale:8 = zext(992 + b) << 52;
\tlocal v:8 = int2float(Rd0811) f* scale;
\tlocal smallest:8 = 897:8 << 52;
\tlocal tiny:1 = abs(v) f< smallest;
\tlocal r:4 = float2float(v);
\tRd2831 = zext(!tiny) * r + zext(tiny) * (r & 0x80000000);
"""

UTOF = """\tlocal u:8 = zext(Rd0811);
\tRd2831 = int2float(u);
"""

# The manual's operation, with its special cases as selects.
PACK = """\tlocal int_exp:4 = Reo2427;
\tlocal int_mant:4 = Ree2427;
\tlocal sticky:1 = int_mant[8,1] | (int_mant[0,7] != 0) | $(PSW_C);
\tlocal rnd:4 = zext(int_mant[7,1] & sticky);
\tlocal top:1 = int_mant[31,1];
\tlocal special:1 = (top == 0) && (int_exp == 255);
\tlocal over:1 = (top == 1) && (int_exp s>= 127);
\tlocal under:1 = (top == 1) && (int_exp s<= -128);
\tlocal zero:1 = int_mant == 0;
\tlocal normal:1 = !special && !over && !under && !zero;
\tlocal frac:4 = (int_mant >> 8) & 0x7fffff;
\tlocal temp_exp:4 = zext(top) * (int_exp + 128);
\tlocal rounded:4 = ((((temp_exp & 0xff) << 23) | frac) + rnd) & 0x7fffffff;
\tRd2831 = (Rd0811 & 0x80000000) | (zext(special) * ((255 << 23) | frac))
\t\t| (zext(over) * (255 << 23)) | (zext(normal) * rounded);
"""

UNPACK = """\tlocal fp_exp:4 = (Rd0811 >> 23) & 0xff;
\tlocal fp_frac:4 = Rd0811 & 0x7fffff;
\tlocal special:1 = fp_exp == 255;
\tlocal zero:1 = (fp_exp == 0) && (fp_frac == 0);
\tlocal subnormal:1 = (fp_exp == 0) && (fp_frac != 0);
\tlocal normal:1 = !special && !zero && !subnormal;
\tlocal int_exp:4 = zext(special) * 255 + zext(zero) * -127
\t\t+ zext(subnormal) * -126 + zext(normal) * (fp_exp - 127);
\tlocal int_mant:4 = (fp_frac << 7) | (zext(normal) << 30);
\tRe2831 = (zext(int_exp) << 32) | zext(int_mant);
"""

CONSTRUCTORS = {
    ":bisr const0815Z is PCPMode=0 & const0815Z & op0007=0xe0": BISR.format(
        const="const0815Z"
    ),
    ":bisr const1220Z is PCPMode=0 & ( op0007=0xad & op0811=0x0 ; op2131=0x0 ) & const1220Z": BISR.format(
        const="const1220Z"
    ),
    ":svlcx  is PCPMode=0 & op0007=0xd & op0815=0x0 ; op1631=0x200": SVLCX,
    ":rslcx  is PCPMode=0 & op0007=0xd & op0815=0x0 ; op1631=0x240": RSLCX,
    ":ftoi Rd2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Rd2831 & op1627=0x101": FTOI.format(
        rounding=NEAREST
    ),
    ":ftoiz Rd2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Rd2831 & op1627=0x131": FTOI.format(
        rounding=TOWARD_ZERO
    ),
    ":ftou Rd2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Rd2831 & op1627=0x121": FTOU.format(
        rounding=NEAREST
    ),
    ":ftouz Rd2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Rd2831 & op1627=0x171": FTOU.format(
        rounding=TOWARD_ZERO
    ),
    ":ftoq31 Rd2831,Rd0811,Rd1215 is PCPMode=0 & Rd0811 & Rd1215 & op0007=0x4b ; Rd2831 & op1627=0x111": FTOQ31.format(
        rounding=NEAREST
    ),
    ":ftoq31z Rd2831,Rd0811,Rd1215 is PCPMode=0 & Rd0811 & Rd1215 & op0007=0x4b ; Rd2831 & op1627=0x181": FTOQ31.format(
        rounding=TOWARD_ZERO
    ),
    ":q31tof Rd2831,Rd0811,Rd1215 is PCPMode=0 & Rd0811 & Rd1215 & op0007=0x4b ; Rd2831 & op1627=0x151": Q31TOF,
    ":utof Rd2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Rd2831 & op1627=0x161": UTOF,
    ":pack Rd2831,Ree2427/Reo2427,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x6b & op1215=0x0 ; Rd2831 & Ree2427 & Reo2427 & op1623=0x0": PACK,
    ":unpack Re2831,Rd0811 is PCPMode=0 & Rd0811 & op0007=0x4b & op1215=0x0 ; Re2831 & op1627=0x80": UNPACK,
}


def fix(language: Language) -> None:
    language.sub(
        "tricore.sinc",
        "define pcodeop saveCallerState;\ndefine pcodeop restoreCallerState;\n",
        HELPERS,
    )
    for head, body in CONSTRUCTORS.items():
        language.replace_constructor(head, body)


GHIDRA_HEADER = """\
Fix Ghidra's TriCore language for emulation.

Generated by make-tricore-patches.py: change the fixes there, not here.

Ghidra's TriCore specification leaves these instructions empty, or gets them
wrong, so they do nothing or the wrong thing when emulated; nix/ghidra.nix
recompiles tricore.sla with this patch applied. pypcode-tricore.patch makes
the same fixes to the copy of the language pypcode bundles, for angr. The
fixes favour emulation over decompilation, so they are SmallWorld's own
rather than Ghidra's.

- SVLCX, RSLCX and BISR are empty. The patch saves and restores the lower
  context through the context save area as the manual and QEMU do, with
  TriCore 1.6.1's PCXI layout, and BISR also sets ICR.IE and ICR.CCPN. Their
  context management traps (FCU, FCD, CSU and CTYP) call a new user op,
  context_trap(tin, condition), with the condition as an argument rather
  than as a branch, which angr can't follow within an instruction.
- FTOU, FTOUZ, FTOQ31, FTOQ31Z, Q31TOF and UTOF are empty. FTOI rounds
  toward zero, and FTOIZ takes the floor of that; neither saturates. The
  patch gives all eight the manual's results: a NaN converts to 0, values
  out of range saturate, and FTOQ31 and FTOQ31Z flush a subnormal input to
  zero. FTOI, FTOU, FTOQ31, Q31TOF and UTOF round to nearest, ties to even,
  as the language's other floating-point operations do, rather than as
  PSW.RM says; the Z forms round toward zero. Q31TOF flushes a result below
  the smallest normal to zero, as TriCore has no subnormal results.
- PACK and UNPACK are empty. The patch gives them the manual's operation.

None of the fixed instructions sets the PSW's floating-point flags, as the
language's other floating-point operations don't.

"""

PYPCODE_HEADER = """\
Fix pypcode's copy of Ghidra's TriCore language for emulation.

Generated by make-tricore-patches.py: change the fixes there, not here.

The same fixes as ghidra-tricore.patch, which lists them, made to the copy
of the language pypcode bundles, which differs from Ghidra's elsewhere.
overrides.nix applies it and recompiles tricore.sla with pypcode's own
SLEIGH compiler, so angr emulates the instructions as Ghidra does.

"""


def patch(directory: pathlib.Path, header: str) -> str:
    original = {name: (directory / name).read_text() for name in FILES}
    language = Language(original)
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
    (here / "ghidra-tricore.patch").write_text(
        patch(args.ghidra / LANGUAGES, GHIDRA_HEADER)
    )
    (here / "pypcode-tricore.patch").write_text(
        patch(args.pypcode / "processors/tricore/data/languages", PYPCODE_HEADER)
    )


if __name__ == "__main__":
    main()
