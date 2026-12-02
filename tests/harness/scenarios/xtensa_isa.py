"""Xtensa ISA option tests for the ESP8266 and ESP32 processor models.

Each family is a raw assembly program built from one Xtensa option's
instructions (or, for the special-register families, from several system
options' registers). It takes an argument in a2 and leaves a result in a2,
which the reference function below computes from the Xtensa Instruction Set
Architecture Reference Manual's description of each instruction.

A family runs on each processor model whose option set has its options, so
together they measure every option of both models on every emulator. What
they measure is the support matrix in
docs/concepts/platforms/xtensa_options.csv, which
``tests/unit.py``'s ``XtensaSupportMatrixTests`` checks against this file.
"""

from __future__ import annotations

import dataclasses
import fractions
import logging
import math
import struct
from typing import Callable, Sequence

from .common import (
    PlatformSpec,
    load_raw_code,
    make_emulator,
    make_platform,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_outputs, from_arch_table

NATIVE_PARITY = True

ENGINES = ("angr", "pcode")

PLATFORMS = {
    "esp8266": PlatformSpec("XTENSA_ESP8266", "LITTLE"),
    "esp32": PlatformSpec("XTENSA_ESP32", "LITTLE"),
}

# What the harness puts in PRID: the ESP32's PRO_CPU reads 0xCDCD.
PRID = 0xCDCD

_M = 0xFFFFFFFF


def _s32(v: int) -> int:
    v &= _M
    return v - (1 << 32) if v & 0x80000000 else v


def _s16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def _sext(v: int, bit: int) -> int:
    v &= (1 << (bit + 1)) - 1
    return v - (1 << (bit + 1)) if v >> bit & 1 else v


def _f32(value: float) -> int:
    try:
        return struct.unpack("<I", struct.pack("<f", value))[0]
    except OverflowError:
        return 0x7F800000 if value > 0 else 0xFF800000


def _single(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _fold(values: Sequence[int]) -> int:
    result = 0
    for value in values:
        result = (3 * result + value) & _M
    return result


def _core(x: int) -> int:
    a4 = (x + 0x5A5) & _M
    a4 = ((a4 << 2) + x) & _M
    a4 = ((a4 << 3) - x) & _M
    a4 ^= abs(_s32(-x)) & _M
    a6 = (((x << 32) | a4) >> 5) & _M
    a7 = (a6 >> 3) & 0x1FF
    a8 = (a6 << (a7 & 31)) & _M
    a9 = ((_s32(a4) >> 7) & _M) | (a4 >> 9)
    a10 = a9 if a7 == 0 else 0
    if _s32(a9) >= 0:
        a10 = a8
    memory = bytearray(a4.to_bytes(4, "little") + x.to_bytes(4, "little"))
    a11 = _s16(int.from_bytes(memory[0:2], "little")) & _M
    memory[5] = memory[3]
    memory[6:8] = (x & 0xFFFF).to_bytes(2, "little")
    a13 = int.from_bytes(memory[4:8], "little")
    a14 = 2 if (x >> 3) & 1 else 1
    result = ((a8 + a10) & _M) ^ a6
    result = ((result + a11) & _M) ^ a13
    return (result + (a14 << 28)) & _M


def _density(x: int) -> int:
    if x == 0:
        return 6 + 3 + 0 + 1
    return (x + 6 + 1 + 1) & _M


def _mul16(x: int) -> int:
    a3 = x >> 7
    unsigned = (x & 0xFFFF) * (a3 & 0xFFFF)
    signed = (_s16(x) * _s16(a3)) & _M
    return (unsigned ^ (signed << 1)) & _M


def _mul32(x: int) -> int:
    return ((x * x) + ((x * -1234) << 3)) & _M


def _nsa(x: int) -> int:
    nsau = 32 - x.bit_length()
    v = _s32(x)
    if v in (0, -1):
        nsa = 31
    else:
        nsa = 31 - (~v if v < 0 else v).bit_length()
    return (nsau << 8) | nsa


def _mul32high(x: int) -> int:
    a3 = ((x << 13) ^ x) & _M
    high = (x * a3) >> 32
    signed = ((_s32(x) * _s32(a3)) >> 32) & _M
    return (high ^ (signed << 1)) & _M


def _div32(x: int) -> int:
    negative = _s32(-x)
    # quos and rems round toward zero; the remainder takes the dividend's sign.
    quotient = -(-negative // 7) if negative < 0 else negative // 7
    remainder = negative - 7 * quotient
    result = (x // 7 + ((quotient & _M) << 8)) & _M
    result ^= ((x % 7) << 16) & _M
    return result ^ (((remainder & _M) << 24) & _M)


def _sext_family(x: int) -> int:
    return (_sext(x, 7) + (_sext(x, 15) << 1)) & _M


def _clamps(x: int) -> int:
    def clamp(bits: int) -> int:
        return min(max(_s32(x), -(1 << bits)), (1 << bits) - 1) & _M

    return (clamp(7) ^ (clamp(15) << 8)) & _M


def _minmax(x: int) -> int:
    values = (min(_s32(x), 100), max(_s32(x), 100), min(x, 100), max(x, 100))
    result = 0
    for shift, value in enumerate(values):
        result ^= (value & _M) << shift
    return result & _M


def _bool(x: int) -> int:
    # In program order: each instruction reads, then writes.
    b = [(x >> i) & 1 for i in range(16)]
    b[11] = int(all(b[8:16]))
    b[4] = int(any(b[0:4]))
    b[5] = int(all(b[0:4]))
    b[8] = int(any(b[8:16]))
    b[7] = b[4] & b[5]
    b[12] = b[4] & (1 - b[5])
    b[13] = b[1] | b[6]
    b[9] = b[1] ^ b[6]
    b[10] = b[2] | (1 - b[3])
    br = sum(v << i for i, v in enumerate(b))
    a4 = 0 if b[4] else 1
    if b[7]:
        a4 = 7
    if not b[10]:
        a4 = 9
    a7 = 1 if b[5] else 0
    return (br ^ (a4 << 16) ^ (a7 << 24)) & _M


def _loop(x: int) -> int:
    # Each loop instruction sets LCOUNT to its count less one, even when it
    # skips its loop, and a loop that runs counts it down to 0. The third,
    # loopgtz, counts x - 2, and runs only if that is positive; LCOUNT is
    # read after it.
    count = x - 2
    iterations = max(count, 0)
    lcount = 0 if count > 0 else (count - 1) & 0xFF
    result = (3 * x) << 8 | 10 | iterations << 16 | lcount << 24
    # The fourth loop leaves by its branch on its third pass, and the last
    # adds 3.
    return ((result | 3 << 4) + 3) & _M


def _mac16(x: int) -> int:
    span = 1 << 40
    a3 = ((x << 5) ^ x) & _M
    acc = (_s16(x) * _s16(a3) + _s16(x >> 16) * _s16(a3 >> 16)) % span
    acclo, acchi = acc & _M, _sext(acc >> 32, 7) & _M
    acc = (acc + _s16(x) * _s16(a3 >> 16)) % span
    acc = (acc - _s16(a3 >> 16) * _s16(a3)) % span
    accumulated = acc & _M
    acc = (x & 0xFFFF) * (a3 & 0xFFFF)
    unsigned_lo, unsigned_hi = acc & _M, _sext(acc >> 32, 7) & _M
    result = acclo ^ ((acchi << 24) & _M) ^ accumulated
    result = (result + (unsigned_lo << 3)) & _M
    return result ^ ((unsigned_hi << 16) & _M)


def _fp(x: int) -> int:
    f0 = _single(float(_s32(x)))
    f2 = f0 * 1.5 + 1.5 * 1.5
    f4 = -(f2 - f0)
    truncated = int(f2) & _M
    rounded = round(f2 * 2) & _M
    unsigned = int(abs(f4) * 4) & _M
    less = 5 if f0 < 1.5 else 0
    result = (truncated + (rounded << 8) + (unsigned << 16) + (less << 28)) & _M
    return result ^ _f32(f2) ^ _f32(f4)


def _mac16_halves(x: int) -> int:
    y = (x >> 16 | x << 16) & _M
    hl = _s16(x >> 16) * _s16(y)
    lh = _s16(x) * _s16(y >> 16)
    # MUL.DA.HL, MUL.DA.LH, MUL.DD.HL, MULA.DA.HL.LDDEC, MULA.DD.LH.LDINC,
    # MULS.DA.LH
    accs = [hl, lh, hl, 2 * hl, 2 * hl + lh, 2 * hl]
    # LDDEC loads x into M1, and LDINC y into M3, leaving the address
    # register 4 above where it started.
    return _fold([acc & _M for acc in accs] + [x, y, 4])


_MAX = 0x7FFFFFFF
_MIN = -0x80000000

#: FLOOR.S, CEIL.S, ROUND.S, TRUNC.S and UTRUNC.S at scale 0, then ROUND.S
#: and UTRUNC.S at scale 1, of each argument's single-precision value. Out
#: of range, they saturate; a NaN gives the largest result; and UTRUNC.S
#: converts a negative value as TRUNC.S does.
_FPCONV = {
    # 2.5; ROUND.S rounds ties to even.
    0x40200000: (2, 3, 2, 2, 2, 5, 5),
    # -46.5
    0xC23A0000: (-47, -46, -46, -46, -46, -93, -93),
    # -0.5
    0xBF000000: (-1, 0, 0, 0, 0, -1, -1),
    # 3e9
    0x4F32D05E: (_MAX, _MAX, _MAX, _MAX, 3000000000, _MAX, _M),
    # -3e9
    0xCF32D05E: (_MIN,) * 7,
    # 2**31
    0x4F000000: (_MAX, _MAX, _MAX, _MAX, 0x80000000, _MAX, _M),
    # -2**31, in range at scale 0
    0xCF000000: (_MIN,) * 7,
    # +infinity
    0x7F800000: (_MAX, _MAX, _MAX, _MAX, _M, _MAX, _M),
    # -infinity
    0xFF800000: (_MIN,) * 7,
    # NaN
    0x7FC00000: (_MAX, _MAX, _MAX, _MAX, _M, _MAX, _M),
}


def _fpconv(x: int) -> int:
    return _fold([result & _M for result in _FPCONV[x]])


#: The NaN the fused family reports every NaN result as.
_NAN = 0x7FC00000


def _bits_f32(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits & _M))[0]


def _round_f32(value: fractions.Fraction) -> int:
    """The bits of ``value`` rounded once to single precision, ties to even."""
    sign = 0x80000000 if value < 0 else 0
    value = abs(value)
    exponent = value.numerator.bit_length() - value.denominator.bit_length()
    if fractions.Fraction(2) ** exponent > value:
        exponent -= 1
    exponent = max(exponent, -126)
    scaled = value / fractions.Fraction(2) ** (exponent - 23)
    mantissa = math.floor(scaled)
    rest = scaled - mantissa
    if rest > fractions.Fraction(1, 2) or (
        rest == fractions.Fraction(1, 2) and mantissa & 1
    ):
        mantissa += 1
    if mantissa == 1 << 24:
        mantissa >>= 1
        exponent += 1
    if exponent > 127:
        return sign | 0x7F800000
    if mantissa < 1 << 23:
        return sign | mantissa
    return sign | (exponent + 127) << 23 | (mantissa - (1 << 23))


def _fused(c: int, a: int, b: int, subtract: bool) -> int:
    """MADD.S, or MSUB.S, of single-precision bits: c + a * b, or c - a * b,
    rounded once."""
    fa, fb, fc = _bits_f32(a), _bits_f32(b), _bits_f32(c)
    sign = -1 if subtract else 1
    if not all(math.isfinite(f) for f in (fa, fb, fc)):
        result = fc + sign * (fa * fb)
        return _NAN if math.isnan(result) else _f32(result)
    product = sign * fractions.Fraction(fa) * fractions.Fraction(fb)
    exact = fractions.Fraction(fc) + product
    if exact == 0:
        # An exact zero sum is -0 only if both terms are.
        product_sign = sign * math.copysign(1, fa) * math.copysign(1, fb)
        negative = fc == 0 and math.copysign(1, fc) < 0
        return 0x80000000 if negative and product == 0 and product_sign < 0 else 0
    return _round_f32(exact)


def _fp_fused(x: int) -> int:
    square = _f32(_bits_f32(x) * _bits_f32(x))
    results = [
        _fused(square ^ 0x80000000, x, x, False),
        _fused(square, x, x, True),
        _fused(0x1C800000, x, x, False),
        _fused(0x80000000, 0, x, False),
        _fused(0x80000000, 0, x, True),
    ]
    return _fold(results)


def _fp_divsqrt(x: int) -> int:
    a = _single(float(_s32(x)))
    result = (_f32(a / 3.0) ^ _f32(math.sqrt(a))) & _M
    result ^= 0x3F800000
    result = (result + 0x40000000) & _M
    return result ^ 0x3F000000


def _dfpaccel(x: int) -> int:
    return _fold([x, x + 1, x + 1])


def _s32c1i(x: int) -> int:
    # The first store succeeds; the second compares against the old value
    # and fails.
    return x | 0x4D << 8 | 0x4D << 16 | 0x4D << 24


def _threadptr(x: int) -> int:
    return (x + 1) & _M


def _miscsr(x: int) -> int:
    return ((((2 * x + 1) & _M) ^ (x + 2)) + x + 3) & _M


def _windowed(x: int) -> int:
    return (x * (x + 1) // 2) | ((x * (x + 1)) << 16)


def _movsp(x: int) -> int:
    # The outermost frame's a0, a2, a3, a5, a6, a7, and its stack pointer's
    # movement, are as it set them.
    return _fold([0x7A0, x, 0x333, 0x555, 0x666, 0x777, 0])


def _sr(x: int) -> int:
    written = [(x + k) & _M for k in range(1, 11)]
    # Then SRL by SAR = 0x41 & 0x3f, XSR's old SAR and the new one, 0x7f &
    # 0x3f, and ICOUNTLEVEL's 4 bits.
    masked = [0x100 >> 1, 1, 0x3F, 0xF]
    return _fold(
        [0x77] + written + [0x2400, 5, 0x22, 0x23, 6, 0x80, 1, 5, 2, x, PRID] + masked
    )


def _sr32(x: int) -> int:
    # Then PS, WINDOWBASE, WINDOWSTART, CPENABLE, ATOMCTL, VECBASE, EXCCAUSE,
    # EPS2, DBREAKC0 and IBREAKENABLE's fields' bits.
    masked = [0x70F3F, 0xF, 0xFFFF, 0xFF, 0x3F]
    masked += [0xFFFFFC00, 0x3F, 0x70F3F, 0xC000003F, 0x3]
    # Then MEMCTL, written 1, the bit every source agrees it keeps; the
    # configuration IDs, which writing CONFIGID0 doesn't change; and EXPSTATE.
    masked += [1, 0xC2BCFFFE, 0x1CC5FE96, 0x5A5]
    return _fold(
        [(x + k) & _M for k in range(12)] + [0x24, 0x25, 0x26, 0x27, 3, 0x28] + masked
    )


def _extendedl32r(x: int) -> int:
    return ((x + 1) & _M) ^ 0x12345678


def _sr8266(x: int) -> int:
    # VECBASE, PS, EPS2, EXCCAUSE, INTENABLE, LITBASE, DBREAKC0 and
    # IBREAKENABLE's fields' bits.
    masked = [0xFFFFFF80, 0x3F, 0x3F, 0x3F, 0x7FFF, 0xFFFFF001, 0xC000003F, 0x1]
    # Then the configuration IDs, which writing CONFIGID0 doesn't change.
    return _fold([x] + masked + [0xC28CDAFA, 0x1082B6F6])


def _increment(x: int) -> int:
    return (x + 1) & _M


@dataclasses.dataclass(frozen=True)
class Family:
    #: The ISA options (smallworld.platforms.defs.XtensaOption values) it
    #: measures.
    options: tuple[str, ...]
    #: The processor models it runs on.
    archs: tuple[str, ...]
    expected: Callable[[int], int]
    arguments: tuple[int, ...] = (5, 0x12345678, 0xFFFFF123, 0)
    #: Measured engine gaps, as {variant: reason}.
    skip_reasons: dict[str, str] = dataclasses.field(default_factory=dict)
    #: What passing claims for its options, where that isn't the default
    #: (see `support_matrix`).
    level: str | None = None


_BOTH = ("esp8266", "esp32")
_ESP32 = ("esp32",)

FAMILIES: dict[str, Family] = {
    # 0x80000845 makes MOVEQZ move, as its condition and SSL's amount are 0.
    "xtensa_core": Family(
        ("core",), _BOTH, _core, arguments=(5, 0x12345678, 0xFFFFF123, 0, 0x80000845)
    ),
    "xtensa_density": Family(("density",), _BOTH, _density),
    "xtensa_mul16": Family(("mul16",), _BOTH, _mul16),
    "xtensa_mul32": Family(("mul32",), _BOTH, _mul32),
    "xtensa_nsa": Family(("nsa",), _BOTH, _nsa),
    "xtensa_sr": Family(
        (
            "core",
            "exception",
            "interrupt",
            "highpriinterrupts",
            "timers",
            "debug",
            "rvector",
            "prid",
        ),
        _BOTH,
        _sr,
    ),
    "xtensa_regprotect": Family(("regprotect",), _BOTH, _increment, level="No-op"),
    "xtensa_extendedl32r": Family(("extendedl32r",), ("esp8266",), _extendedl32r),
    "xtensa_sr8266": Family(
        (
            "exception",
            "interrupt",
            "highpriinterrupts",
            "debug",
            "rvector",
            "extendedl32r",
        ),
        ("esp8266",),
        _sr8266,
    ),
    "xtensa_sr32": Family(
        (
            "highpriinterrupts",
            "timers",
            "debug",
            "coprocessor",
            "s32c1i",
            "exception",
            "windowed",
            "dcache",
        ),
        _ESP32,
        _sr32,
    ),
    "xtensa_loop": Family(("loop",), _ESP32, _loop, arguments=(0, 1, 2, 5, 37)),
    "xtensa_mul32high": Family(("mul32high",), _ESP32, _mul32high),
    "xtensa_div32": Family(("div32",), _ESP32, _div32),
    "xtensa_sext": Family(("sext",), _ESP32, _sext_family),
    "xtensa_clamps": Family(("clamps",), _ESP32, _clamps),
    "xtensa_minmax": Family(("minmax",), _ESP32, _minmax),
    # 0xFF0F makes ALL4 and ALL8 true, so MOVT moves and BF falls through.
    "xtensa_bool": Family(
        ("bool",),
        _ESP32,
        _bool,
        arguments=(5, 0x12345678, 0xFFFFF123, 0, 0xFF0F, 0xFFFF),
    ),
    "xtensa_mac16": Family(("mac16",), _ESP32, _mac16),
    "xtensa_mac16_halves": Family(
        ("mac16",),
        _ESP32,
        _mac16_halves,
        arguments=(0x00030005, 0x12345678, 0xFFFFF123, 0x80027FFF),
    ),
    "xtensa_fp": Family(("fp",), _ESP32, _fp, arguments=(0, 5, 37, 0xFFFFFFFB)),
    "xtensa_fpconv": Family(("fp",), _ESP32, _fpconv, arguments=tuple(_FPCONV)),
    "xtensa_fp_fused": Family(
        ("fp",),
        _ESP32,
        _fp_fused,
        arguments=(
            0x3F800800,
            0x3FC00001,
            0x40490FDB,
            0xBF800800,
            0x00000000,
            0x00800001,
            0x7F800000,
            0x7FC00000,
        ),
    ),
    "xtensa_fp_divsqrt": Family(
        ("fp",), _ESP32, _fp_divsqrt, arguments=(0, 2, 5, 37, 0x12345678)
    ),
    "xtensa_dfpaccel": Family(("dfpaccel",), _ESP32, _dfpaccel, level="Registers"),
    "xtensa_s32c1i": Family(("s32c1i",), _ESP32, _s32c1i, arguments=(0, 5, 0x37)),
    "xtensa_threadptr": Family(("threadptr",), _ESP32, _threadptr),
    "xtensa_miscsr": Family(("miscsr",), _ESP32, _miscsr),
    # 6 calls deep or more, g's calls spill the outermost frame.
    "xtensa_movsp": Family(("windowed",), _ESP32, _movsp, arguments=(0, 1, 6, 8, 20)),
    # 20 calls deep, the frames overflow the 64 physical registers.
    "xtensa_windowed": Family(
        ("windowed",), _ESP32, _windowed, arguments=(0, 1, 3, 20)
    ),
}


#: Options of the processor models no family measures, and why.
UNTESTED: dict[str, str] = {}

#: The support matrix's engine columns, and the variant suffix of each.
MATRIX_ENGINES = (("angr", "angr"), ("ghidra", "pcode"))


def support_matrix(
    options: Sequence[str],
    user_options: frozenset[str],
    models: dict[str, frozenset[str]],
) -> list[list[str]]:
    """docs/concepts/platforms/xtensa_options.csv's rows, as these families
    measure them.

    Arguments:
        options: Every option, in the order of the rows.
        user_options: The options whose instructions compute something.
        models: The options of each processor model, by column heading.

    For each engine, an option is: Yes, No-op or Registers (the
    claim of the families measuring it: Yes for an instruction option,
    Registers for a system option, whose special registers are all SmallWorld
    models, or for an instruction option whose registers are all it models),
    if every variant of every family measuring it runs; Partial if
    only some do; No if none do; and Untested if no family measures it.
    """
    rows = [[""] + [name for name, _ in MATRIX_ENGINES] + list(models)]
    for option in options:
        families = [f for f in FAMILIES.values() if option in f.options]
        row = [option]
        for _, engine in MATRIX_ENGINES:
            if not families:
                row.append("Untested")
                continue
            variants = [(f, f"{arch}.{engine}") for f in families for arch in f.archs]
            skipped = [v for f, v in variants if v in f.skip_reasons]
            if len(skipped) == len(variants):
                row.append("No")
            elif skipped:
                row.append("Partial")
            else:
                levels = {f.level for f in families} - {None}
                default = "**Yes**" if option in user_options else "Registers"
                row.append(levels.pop() if levels else default)
        row += ["Yes" if option in model else "" for model in models.values()]
        rows.append(row)
    return rows


@dataclasses.dataclass(frozen=True)
class _Spec:
    platform: PlatformSpec
    engines: tuple[str, ...] = ENGINES


SCENARIO_PREFIXES = tuple((family, family) for family in FAMILIES)


def _expectations(family: str):
    spec = FAMILIES[family]
    return tuple(((str(arg),), f"{spec.expected(arg):#x}") for arg in spec.arguments)


SCENARIO_INFOS = tuple(
    ScenarioInfo(
        prefix=family,
        scenario=family,
        tags=("scenario", "xtensa_isa", family),
        variants_source=from_arch_table(
            {arch: _Spec(PLATFORMS[arch]) for arch in spec.archs},
            skip_reasons=spec.skip_reasons,
        ),
        run_factory=assert_outputs(_expectations(family)),
    )
    for family, spec in FAMILIES.items()
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario not in FAMILIES:
        return False
    arch, engine = split_variant(variant)
    return arch in FAMILIES[scenario].archs and engine in ENGINES


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    import smallworld

    if len(args) != 1:
        raise SystemExit(f"{scenario} expects one integer argument")
    argument = int(args[0], 0)
    arch, engine = split_variant(variant)

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, PLATFORMS[arch])
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, scenario, arch)
    machine.add(code)
    set_register(cpu, "pc", code.address)
    set_register(cpu, "a2", argument)
    set_register(cpu, "prid", PRID)

    # Room above the stack pointer for the windowed family's outermost
    # frame, and below it for its spills.
    stack = smallworld.state.memory.stack.Stack.for_platform(platform, 0x8000, 0x8000)
    machine.add(stack)
    set_register(cpu, "sp", 0x8000 + 0x8000 - 0x100)

    emulator = make_emulator(smallworld, platform, engine)
    emulator.add_exit_point(code.address + code.get_capacity())

    final_machine = machine.emulate(emulator)
    print(hex(final_machine.get_cpu().a2.get()))
    return 0
