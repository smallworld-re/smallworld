from __future__ import annotations

import dataclasses
import pathlib
import subprocess
import sys
from typing import Any, Mapping, Sequence, Tuple

from ..coverage import wrap_python_command

TestsPath = pathlib.Path(__file__).resolve().parents[2]
RepoRoot = TestsPath.parent


@dataclasses.dataclass(frozen=True)
class PlatformSpec:
    architecture: str
    byteorder: str


@dataclasses.dataclass(frozen=True)
class ArchInfo:
    # Canonical architectural facts shared by every raw-binary scenario. Each
    # field is what the *scenarios* use rather than the strict ABI: the result
    # register is the natural-width return register for these tests, and the
    # engines tuple is the default set known to work on this architecture.
    platform: PlatformSpec
    pc_register: str
    arg_register: str | None
    result_register: str | None
    stack_pointer_register: str
    pointer_size: int
    engines: tuple[str, ...]
    # Why an engine in `engines` can't run this architecture's scenarios,
    # by engine; every scenario skips those variants.
    engine_skip_reasons: Mapping[str, str] = dataclasses.field(
        default_factory=dict, hash=False
    )


_ENGINES_ALL = ("unicorn", "angr", "panda", "pcode")

# Architectures the Triton backend can emulate. Triton's targets are x86,
# x86-64, ARM32, AArch64 and RISC-V (see smallworld/emulators/triton/machdefs),
# all little-endian, so every big-endian arch and everything Triton has no
# target for (LoongArch, m68k, MIPS, MSP430, PowerPC, TriCore, Xtensa) is
# absent. Scenarios enroll Triton through :func:`enroll_triton` rather than
# spelling this set out again.
TRITON_ARCHS = frozenset(
    {
        "aarch64",
        "aarch64v85a",
        "amd64",
        "armv5t",
        "armv4",
        "armv4t",
        "armv6k",
        "armv6m",
        "armv7a",
        "armv7r",
        "armv8a",
        "armv8r",
        "armv7m",
        "armv7em",
        "armv8m",
        "i386",
        "riscv32",
        "riscv64",
    }
)

#: ARM platforms that run only Thumb code. A branch or return to a code
#: address must set its Thumb bit (bit 0), but the core executes, and reports
#: PC, at the address with that bit clear.
THUMB_ONLY_ARCHS = frozenset({"armv6m", "armv7m", "armv7em", "armv8m"})


def code_pointer(arch: str, address: int) -> int:
    """The value to branch or return to ``address`` with on ``arch``."""
    return address | 1 if arch in THUMB_ONLY_ARCHS else address


def instruction_address(arch: str, address: int) -> int:
    """The address the core executes at for code pointer ``address``."""
    return address & ~1 if arch in THUMB_ONLY_ARCHS else address


ARCH_REGISTERS: dict[str, ArchInfo] = {
    "aarch64": ArchInfo(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pc_register="pc",
        arg_register="x0",
        result_register="x0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
    ),
    "aarch64v85a": ArchInfo(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pc_register="pc",
        arg_register="x0",
        result_register="x0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
    ),
    "aarch64be": ArchInfo(
        platform=PlatformSpec("AARCH64", "BIG"),
        pc_register="pc",
        arg_register="x0",
        result_register="x0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "aarch64v85abe": ArchInfo(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pc_register="pc",
        arg_register="x0",
        result_register="x0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "amd64": ArchInfo(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pc_register="rip",
        arg_register="rdi",
        result_register="eax",
        stack_pointer_register="rsp",
        pointer_size=8,
        engines=_ENGINES_ALL,
    ),
    "armv5t": ArchInfo(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv5tbe": ArchInfo(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "panda": "PANDA's BE32 is word-invariant, which SmallWorld doesn't model",
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv4": ArchInfo(
        platform=PlatformSpec("ARM_V4", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv4be": ArchInfo(
        platform=PlatformSpec("ARM_V4", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "panda": "PANDA's BE32 is word-invariant, which SmallWorld doesn't model",
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv4t": ArchInfo(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv4tbe": ArchInfo(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "panda": "PANDA's BE32 is word-invariant, which SmallWorld doesn't model",
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv6k": ArchInfo(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv6kbe": ArchInfo(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv6m": ArchInfo(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "panda": "PANDA's Cortex-M0 board has flash where the tests load code",
        },
    ),
    "armv7m": ArchInfo(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv7em": ArchInfo(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv8m": ArchInfo(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "Styx has no ARMv8 target",
        },
    ),
    "armv7a": ArchInfo(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "armv7abe": ArchInfo(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv7r": ArchInfo(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "Styx has no ARMv7-R target",
        },
    ),
    "armv7rbe": ArchInfo(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv8a": ArchInfo(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "Styx has no ARMv8 target",
        },
    ),
    "armv8abe": ArchInfo(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    "armv8r": ArchInfo(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "Styx has no ARMv8 target",
        },
    ),
    "armv8rbe": ArchInfo(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pc_register="pc",
        arg_register="r0",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
        engine_skip_reasons={
            "styx": "No big-endian ARM machine is configured for Styx",
        },
    ),
    # avr-gcc passes and returns 16-bit values in r25:r24.
    "avr8": ArchInfo(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pc_register="pc",
        arg_register="r25r24",
        result_register="r25r24",
        stack_pointer_register="sp",
        pointer_size=2,
        engines=("angr", "pcode"),
    ),
    "i386": ArchInfo(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pc_register="eip",
        arg_register="edi",
        result_register="eax",
        stack_pointer_register="esp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "la32": ArchInfo(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="a0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    "la64": ArchInfo(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="a0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=("angr", "pcode"),
    ),
    "m68k": ArchInfo(
        platform=PlatformSpec("M68K", "BIG"),
        pc_register="pc",
        arg_register="d0",
        result_register="d0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("unicorn", "angr", "pcode"),
    ),
    "mips": ArchInfo(
        platform=PlatformSpec("MIPS32", "BIG"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "mipsel": ArchInfo(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "micromips": ArchInfo(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("unicorn", "angr", "pcode"),
    ),
    "micromipsel": ArchInfo(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("unicorn", "angr", "pcode"),
    ),
    "mips64": ArchInfo(
        platform=PlatformSpec("MIPS64", "BIG"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
    ),
    "mips64el": ArchInfo(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="v0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=_ENGINES_ALL,
    ),
    # The 8051's argument and result live in the 16-bit DPTR,
    # so the integer scenarios have room for their inputs.
    "mcs51": ArchInfo(
        platform=PlatformSpec("MCS51", "BIG"),
        pc_register="pc",
        arg_register="dptr",
        result_register="dptr",
        stack_pointer_register="sp",
        pointer_size=2,
        engines=("angr", "pcode"),
    ),
    "msp430": ArchInfo(
        platform=PlatformSpec("MSP430", "LITTLE"),
        pc_register="pc",
        arg_register="r15",
        result_register="r14",
        stack_pointer_register="sp",
        pointer_size=2,
        engines=("pcode",),
    ),
    "msp430x": ArchInfo(
        platform=PlatformSpec("MSP430X", "LITTLE"),
        pc_register="pc",
        arg_register="r15",
        result_register="r14",
        stack_pointer_register="sp",
        pointer_size=2,
        engines=("angr", "pcode"),
    ),
    "ppc": ArchInfo(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pc_register="pc",
        arg_register="r3",
        result_register="r3",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=_ENGINES_ALL,
    ),
    "ppc64": ArchInfo(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pc_register="pc",
        arg_register="r3",
        result_register="r3",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "riscv32": ArchInfo(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="a0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("unicorn", "angr", "pcode"),
    ),
    # PowerPC e200 running VLE code. Only angr runs it, on pypcode's own
    # e200 language: Unicorn, PANDA and Styx have no VLE decoder, and
    # upstream Ghidra has no 32-bit e200 language.
    "ppcvle": ArchInfo(
        platform=PlatformSpec("POWERPC32_VLE", "BIG"),
        pc_register="pc",
        arg_register="r3",
        result_register="r3",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr",),
    ),
    "riscv64": ArchInfo(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pc_register="pc",
        arg_register="a0",
        result_register="a0",
        stack_pointer_register="sp",
        pointer_size=8,
        engines=("unicorn", "angr", "pcode"),
    ),
    # SuperH passes integer arguments in r4-r7 and returns in r0; `sp` is an
    # alias of r15 and the return address lives in `pr` (aliased `ra`/`lr`).
    #
    # Unicorn has no SuperH backend at all, so no SuperH row lists it - which
    # also means none of these ever produce a bare, engine-less variant id.
    "sh2a": ArchInfo(
        platform=PlatformSpec("SUPERH_SH2A_FPU", "BIG"),
        pc_register="pc",
        arg_register="r4",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        # Styx's SuperH2A core is SH-2A specific; panda runs on the QEMU SH-2A
        # instruction port from nix/patches/panda-qemu-sh2a.patch.
        engines=("angr", "pcode", "panda", "styx"),
    ),
    # SH-1 and SH-2 run on Ghidra's own languages for them, which refuse the
    # later versions' instructions. Styx and PANDA model only SH-2A and SH-4.
    "sh1": ArchInfo(
        platform=PlatformSpec("SUPERH_SH1", "BIG"),
        pc_register="pc",
        arg_register="r4",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    "sh2": ArchInfo(
        platform=PlatformSpec("SUPERH_SH2", "BIG"),
        pc_register="pc",
        arg_register="r4",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    "sh4": ArchInfo(
        platform=PlatformSpec("SUPERH_SH4", "BIG"),
        pc_register="pc",
        arg_register="r4",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode", "panda"),
    ),
    "sh4el": ArchInfo(
        platform=PlatformSpec("SUPERH_SH4", "LITTLE"),
        pc_register="pc",
        arg_register="r4",
        result_register="r0",
        stack_pointer_register="sp",
        pointer_size=4,
        # Styx is absent from both SH-4 rows, not just this one.  Its SH-4
        # targets only exist with nix/patches/styx-superh4-target.patch applied
        # (both endiannesses - Target.SuperH4Be and Target.SuperH4Le), and its
        # SH-4 arch spec leaves several sleigh userops as no-ops.
        #
        # This is a coverage gap rather than a Styx limitation, and less of one
        # than it looks: styx runs the `delay` blob correctly on both sh4 and
        # sh4el (r0 == 4, no hooks installed), and `testfloat` already emits and
        # passes sh4/sh4el styx variants through its own engine table.  Adding
        # styx here would enable it across every build_specs scenario at once,
        # which wants measuring first - most hook-bearing scenarios would only
        # gain skips, because styx hangs once a hook fires.
        engines=("angr", "pcode", "panda"),
    ),
    "sparc32": ArchInfo(
        platform=PlatformSpec("SPARC32", "BIG"),
        pc_register="pc",
        arg_register="o0",
        result_register="o0",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("unicorn", "angr", "pcode"),
    ),
    "tricore": ArchInfo(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pc_register="pc",
        arg_register="d4",
        result_register="d2",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "panda", "pcode"),
    ),
    "v850": ArchInfo(
        platform=PlatformSpec("V850", "LITTLE"),
        pc_register="pc",
        arg_register="r6",
        result_register="r10",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    # Real mode, with every segment register at 0: the tests load at linear
    # 0x1000, so pc, ip and every pointer coincide.
    "x86_16": ArchInfo(
        platform=PlatformSpec("X86_16", "LITTLE"),
        pc_register="pc",
        arg_register="di",
        result_register="ax",
        stack_pointer_register="sp",
        pointer_size=2,
        engines=("unicorn", "angr", "pcode"),
    ),
    "xtensa": ArchInfo(
        platform=PlatformSpec("XTENSA", "LITTLE"),
        pc_register="pc",
        arg_register="a2",
        result_register="a2",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    # The Xtensa processor models run the generic Xtensa programs too.
    "esp8266": ArchInfo(
        platform=PlatformSpec("XTENSA_ESP8266", "LITTLE"),
        pc_register="pc",
        arg_register="a2",
        result_register="a2",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
    "esp32": ArchInfo(
        platform=PlatformSpec("XTENSA_ESP32", "LITTLE"),
        pc_register="pc",
        arg_register="a2",
        result_register="a2",
        stack_pointer_register="sp",
        pointer_size=4,
        engines=("angr", "pcode"),
    ),
}


def build_specs(
    spec_cls: type,
    archs: Sequence[str],
    *,
    common: Mapping[str, Any] | None = None,
    per_arch: Mapping[str, Mapping[str, Any]] | None = None,
    engines: Mapping[str, tuple[str, ...]] | None = None,
    field_aliases: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Construct ``{arch: spec_cls(...)}`` from ``ARCH_REGISTERS``.

    For each arch in ``archs`` the kwargs are layered: ArchInfo defaults
    projected onto ``spec_cls`` fields → ``common`` → engines override →
    ``per_arch[arch]``. ``field_aliases`` maps spec_cls field names to ArchInfo
    field names when they differ (e.g., ``return_address_size`` → ``pointer_size``).
    """
    spec_fields = {f.name for f in dataclasses.fields(spec_cls)}
    info_fields = {f.name for f in dataclasses.fields(ArchInfo)}
    aliases = dict(field_aliases or {})
    result: dict[str, Any] = {}
    for arch in archs:
        info = ARCH_REGISTERS[arch]
        kwargs: dict[str, Any] = {}
        for field in spec_fields:
            info_field = aliases.get(field, field)
            if info_field in info_fields:
                kwargs[field] = getattr(info, info_field)
        if common:
            for key, value in common.items():
                if key in spec_fields:
                    kwargs[key] = value
        if engines and arch in engines and "engines" in spec_fields:
            kwargs["engines"] = engines[arch]
        if per_arch and arch in per_arch:
            for key, value in per_arch[arch].items():
                if key in spec_fields:
                    kwargs[key] = value
        result[arch] = spec_cls(**kwargs)
    return result


def enroll_triton(specs: Mapping[str, Any]) -> dict[str, Any]:
    """Return ``specs`` with ``"triton"`` appended to every Triton-capable arch.

    Scenarios keep their engine tables written against the other backends and
    pipe the result through this helper, so enrolling Triton is one call rather
    than a per-arch tuple edit, and an arch Triton cannot emulate can never be
    enrolled by accident.
    """
    result: dict[str, Any] = {}
    for arch, spec in specs.items():
        if arch in TRITON_ARCHS and "triton" not in spec.engines:
            spec = dataclasses.replace(spec, engines=spec.engines + ("triton",))
        result[arch] = spec
    return result


@dataclasses.dataclass(frozen=True)
class StringSource:
    register: str | None = None
    stack_pointer_register: str | None = None
    stack_offset: int = 0
    pointer_size: int = 8
    byteorder: str = "little"
    # Added to the pointer read, for platforms whose pointers are offsets into
    # one of several address spaces (the 8051) rather than flat addresses.
    address_base: int = 0


_EMULATOR_NAMES = {
    "unicorn": "UnicornEmulator",
    "angr": "AngrEmulator",
    "panda": "PandaEmulator",
    "pcode": "GhidraEmulator",
    "ghidra": "GhidraEmulator",
    "styx": "StyxEmulator",
    "triton": "TritonEmulator",
    "pcode_symbolic": "GhidraSymbolicEmulator",
    "ghidra_symbolic": "GhidraSymbolicEmulator",
    "triton_symbolic": "TritonSymbolicEmulator",
}


def normalise_engine(engine: str) -> str:
    if engine == "ghidra":
        return "pcode"
    if engine == "ghidra_symbolic":
        return "pcode_symbolic"
    return engine


def split_variant(variant: str) -> Tuple[str, str]:
    arch, dot, engine = variant.partition(".")
    return arch, normalise_engine(engine or "unicorn")


def make_platform(smallworld, spec: PlatformSpec):
    return smallworld.platforms.Platform(
        smallworld.platforms.Architecture[spec.architecture],
        smallworld.platforms.Byteorder[spec.byteorder],
    )


def make_emulator(smallworld, platform, engine: str):
    engine = normalise_engine(engine)
    # Styx engine tokens may carry a CPU model after a dash, e.g. "styx"
    # (the machdef's default core) or "styx-mpc860". Everything else maps 1:1.
    if engine == "styx" or engine.startswith("styx-"):
        cpu_model = engine[len("styx") :].lstrip("-") or None
        return smallworld.emulators.StyxEmulator(platform, cpu_model=cpu_model)
    return getattr(smallworld.emulators, _EMULATOR_NAMES[engine])(platform)


def concrete(value):
    """``value`` as an int if it is a concrete bitvector.

    angr leaves registers the harness never set symbolic, so a register
    alias over a written low half and an unset high half (``ax`` in
    ``eax`` on x86-16) comes back as a concrete bitvector rather than an
    int.
    """
    if getattr(value, "concrete", False) and hasattr(value, "concrete_value"):
        return value.concrete_value
    return value


def set_register(cpu, name: str, value: int) -> None:
    getattr(cpu, name).set(value)


def make_stack(smallworld, platform, base: int = 0x2000, size: int = 0x4000):
    """Create a scenario's stack, and the adjustment from its pointer to SP.

    Returns ``(stack, adjust)``; set the stack pointer register to
    ``stack.get_pointer() + adjust``.  Most platforms put the stack where the
    scenario asks, and SP holds its flat address.  The 8051's stack lives in its
    256 bytes of internal RAM - above the register banks and bit-addressable
    bytes at 0x00-0x2F - and SP holds an offset into that RAM.  The AVR's
    lives in data memory, at the address the scenario asks for there, and SP
    holds an offset into data memory.
    """
    if platform.architecture == smallworld.platforms.Architecture.MCS51:
        from smallworld.platforms.defs.mcs51 import MCS51_IDATA_BASE

        base, size, adjust = MCS51_IDATA_BASE + 0x30, 0xD0, -MCS51_IDATA_BASE
    elif platform.architecture == smallworld.platforms.Architecture.AVR8:
        # The AVR's stack is in data memory, and SP holds an offset into it.
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        base, adjust = AVR8_DATA_BASE + base, -AVR8_DATA_BASE
    else:
        adjust = 0
    return (
        smallworld.state.memory.stack.Stack.for_platform(platform, base, size),
        adjust,
    )


def push_return_address(stack, address: int, size: int | None, label=None) -> int:
    """Push a return address onto a scenario's stack, as a call leaves it.

    Most platforms push it as an integer of the stack's byte order.  The AVR
    pushes a word address low byte first, so it lies in memory high byte
    first; its stack does that itself.
    """
    push = getattr(stack, "push_return_address", None)
    if push is not None:
        return push(address, label)
    return stack.push_integer(address, size, label)


def load_raw_code(smallworld, family: str, arch: str, *, address: int = 0x1000):
    path = TestsPath / family / f"{family}.{arch}.bin"
    return smallworld.state.memory.code.Executable.from_filepath(
        path.as_posix(), address=address
    )


def load_elf_code(
    smallworld,
    family: str,
    arch: str,
    platform=None,
    *,
    address: int | None = None,
    use_platform: bool = True,
):
    path = TestsPath / family / f"{family}.{arch}.elf"
    load_kwargs = {}
    if use_platform:
        load_kwargs["platform"] = platform
    if address is not None:
        load_kwargs["address"] = address
    with open(path, "rb") as elf:
        return smallworld.state.memory.code.Executable.from_elf(elf, **load_kwargs)


def load_pe_code(
    smallworld,
    family: str,
    arch: str,
    platform,
    *,
    address: int | None = None,
):
    path = TestsPath / family / f"{family}.{arch}.pe"
    load_kwargs = {"platform": platform}
    if address is not None:
        load_kwargs["address"] = address
    with open(path, "rb") as pe:
        return smallworld.state.memory.code.Executable.from_pe(pe, **load_kwargs)


def load_elf_library(
    smallworld,
    family: str,
    arch: str,
    platform,
    *,
    address: int | None = None,
    use_platform: bool = True,
):
    path = TestsPath / family / f"{family}.{arch}.so"
    load_kwargs = {}
    if use_platform:
        load_kwargs["platform"] = platform
    if address is not None:
        load_kwargs["address"] = address
    with open(path, "rb") as elf:
        return smallworld.state.memory.code.Executable.from_elf(elf, **load_kwargs)


def load_pe_library(
    smallworld,
    family: str,
    arch: str,
    platform,
    *,
    address: int | None = None,
):
    path = TestsPath / family / f"{family}.{arch}.dll"
    load_kwargs = {"platform": platform}
    if address is not None:
        load_kwargs["address"] = address
    with open(path, "rb") as pe:
        return smallworld.state.memory.code.Executable.from_pe(pe, **load_kwargs)


def add_code_bounds(machine, *codes) -> None:
    for code in codes:
        for start, end in code.bounds:
            machine.add_bound(start, end)


def push_cli_argv(
    stack, argument: str, *, pointer_size: int, pointer_adjust: int = 0
) -> tuple[int, int]:
    """Push argc and argv as a C runtime finds them on the stack.

    ``pointer_adjust`` turns the stack pointer after a push into the pointer
    to what was pushed, for platforms where the two differ: the AVR's SP
    points at the first free byte, below the value, and is an offset into
    data memory.
    """
    data = argument.encode("utf-8") + b"\0"
    data += b"\0" * (16 - (len(data) % 16))

    stack.push_bytes(data, None)
    string_address = stack.get_pointer() + pointer_adjust

    stack.push_integer(0, pointer_size, None)
    stack.push_integer(string_address, pointer_size, None)
    # A fake argv[0], cut down to fit a 16-bit pointer.
    stack.push_integer(0x10101010 & ((1 << (8 * pointer_size)) - 1), pointer_size, None)

    argv = stack.get_pointer() + pointer_adjust
    stack.push_integer(argv, pointer_size, None)
    stack.push_integer(2, pointer_size, None)
    return string_address, argv


def read_pointer(emulator, address: int, *, pointer_size: int, byteorder: str) -> int:
    return int.from_bytes(emulator.read_memory(address, pointer_size), byteorder)


def read_c_string(emulator, address: int) -> bytes:
    value = b""
    byte = emulator.read_memory_content(address, 1)
    while byte != b"\x00":
        value += byte
        address += 1
        byte = emulator.read_memory_content(address, 1)
    return value


def resolve_string_pointer(emulator, source: StringSource) -> int:
    if source.register is not None:
        return source.address_base + emulator.read_register(source.register)
    if source.stack_pointer_register is None:
        raise ValueError("string source must read from a register or stack slot")
    stack_pointer = emulator.read_register(source.stack_pointer_register)
    return source.address_base + read_pointer(
        emulator,
        stack_pointer + source.stack_offset,
        pointer_size=source.pointer_size,
        byteorder=source.byteorder,
    )


def model_base(smallworld, platform):
    """The model base class for `platform`.

    SPARC32 models return through %o7 + 8, which only `SPARC32Model` knows.
    """
    if platform.architecture == smallworld.platforms.Architecture.SPARC32:
        return smallworld.state.models.sparc32.SPARC32Model
    return smallworld.state.models.Model


def make_puts_model(smallworld, *, platform, address: int, source: StringSource):
    platform_value = platform
    abi_value = smallworld.platforms.ABI.NONE

    base: Any = model_base(smallworld, platform_value)

    class PutsModel(base):
        name = "puts"
        platform = platform_value
        abi = abi_value

        def model(self, emulator: smallworld.emulators.Emulator) -> None:
            pointer = resolve_string_pointer(emulator, source)
            print(read_c_string(emulator, pointer))

    return PutsModel(address)


def make_gets_model(smallworld, *, platform, address: int, destination: StringSource):
    platform_value = platform
    abi_value = smallworld.platforms.ABI.NONE

    base: Any = model_base(smallworld, platform_value)

    class GetsModel(base):
        name = "gets"
        platform = platform_value
        abi = abi_value

        def model(self, emulator: smallworld.emulators.Emulator) -> None:
            pointer = resolve_string_pointer(emulator, destination)
            data = input().encode("utf-8") + b"\0"
            try:
                emulator.write_memory_content(pointer, data)
            except Exception as error:  # noqa: BLE001
                raise smallworld.exceptions.AnalysisError(
                    f"Failed writing {len(data)} bytes to {hex(pointer)}"
                ) from error

    return GetsModel(address)


def make_noop_model(smallworld, *, name: str, platform, address: int):
    name_value = name
    platform_value = platform
    abi_value = smallworld.platforms.ABI.NONE

    base: Any = model_base(smallworld, platform_value)

    class NoopModel(base):
        name = name_value
        platform = platform_value
        abi = abi_value

        def model(self, emulator: smallworld.emulators.Emulator) -> None:
            return None

    return NoopModel(address)


def install_tricore_panda_shadow_returns(emulator, code) -> None:
    shadow_returns: list[int] = []

    def on_call(inner_emulator) -> None:
        instruction = inner_emulator.current_instruction()
        shadow_returns.append(inner_emulator.read_register("pc") + instruction.size)

    def on_ret(inner_emulator) -> None:
        if not shadow_returns:
            raise RuntimeError("TriCore PANDA shadow return stack underflow")
        inner_emulator.write_register("pc", shadow_returns.pop())

    for offset, value in code.items():
        instructions, _ = emulator.disassemble(value.to_bytes(), code.address + offset)
        for instruction in instructions:
            if instruction.mnemonic in {"call", "calla", "fcall", "fcalla"}:
                emulator.hook_instruction(instruction.address, on_call)
            elif instruction.mnemonic == "ret":
                emulator.hook_instruction(instruction.address, on_ret)


def run_case_subprocess(scenario: str, variant: str, *args: str) -> None:
    # A few PANDA cases rerun isolated subtests this way so one emulator run
    # cannot leave process-global state behind for the next assertion.
    command = wrap_python_command(
        [
            sys.executable,
            (TestsPath / "run_case.py").as_posix(),
            scenario,
            variant,
            *args,
        ]
    )
    completed = subprocess.run(command, cwd=TestsPath, check=False)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)
