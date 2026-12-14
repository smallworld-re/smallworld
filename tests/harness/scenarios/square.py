from __future__ import annotations

import dataclasses
from typing import Any, Mapping, Sequence

from .common import build_specs, enroll_triton
from .raw_binary import RawBinarySpec, run_integer_case, supports_variant
from .spec import ScenarioInfo, assert_outputs, from_arch_table

NATIVE_PARITY = True

_ARCHS = (
    "aarch64",
    "aarch64v85a",
    "aarch64be",
    "aarch64v85abe",
    "amd64",
    "armv5t",
    "armv5tbe",
    "armv4",
    "armv4be",
    "armv4t",
    "armv4tbe",
    "armv6k",
    "armv6kbe",
    "armv6m",
    "armv7m",
    "armv7em",
    "armv8m",
    "armv7a",
    "armv7abe",
    "armv7r",
    "armv7rbe",
    "armv8a",
    "armv8abe",
    "armv8r",
    "armv8rbe",
    "avr8",
    "i386",
    "la32",
    "la64",
    "m68k",
    "mcs51",
    "mips",
    "mipsel",
    "micromips",
    "micromipsel",
    "mips64",
    "mips64el",
    "msp430",
    "msp430x",
    "ppc",
    "ppc64",
    "ppcvle",
    "riscv32",
    "riscv64",
    "sh1",
    "sh2",
    "sh2a",
    "sh4",
    "sh4el",
    "sparc32",
    "tricore",
    "v850",
    "x86_16",
    "xtensa",
    "esp8266",
    "esp32",
)

_ARM_ENGINES = ("unicorn", "angr", "panda", "pcode", "styx")
# PowerPC also runs on Styx: "styx" selects the PPC405 core, "styx-mpc860" the MPC860.
_PPC_ENGINES = _ARM_ENGINES + ("styx-mpc860",)

_SPECS = build_specs(
    RawBinarySpec,
    _ARCHS,
    engines={
        "armv5t": _ARM_ENGINES,
        "armv5tbe": _ARM_ENGINES,
        "armv4": _ARM_ENGINES,
        "armv4be": _ARM_ENGINES,
        "armv4t": _ARM_ENGINES,
        "armv4tbe": _ARM_ENGINES,
        "armv6k": _ARM_ENGINES,
        "armv6kbe": _ARM_ENGINES,
        "armv6m": _ARM_ENGINES,
        "armv7m": _ARM_ENGINES,
        "armv7em": _ARM_ENGINES,
        "armv8m": _ARM_ENGINES,
        "armv7a": _ARM_ENGINES,
        "armv7abe": _ARM_ENGINES,
        "armv7r": _ARM_ENGINES,
        "armv7rbe": _ARM_ENGINES,
        "armv8a": _ARM_ENGINES,
        "armv8abe": _ARM_ENGINES,
        "armv8r": _ARM_ENGINES,
        "armv8rbe": _ARM_ENGINES,
        "ppc": _PPC_ENGINES,
    },
    # LoongArch's mul.w writes a0; the binary reads v0, which aliases the same reg.
    per_arch={
        "la32": {"result_register": "v0"},
        "la64": {"result_register": "v0"},
    },
)

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

_SPECIAL_VARIANTS = {
    "ppc.panda": dataclasses.replace(
        _SPECS["ppc"],
        engines=("panda",),
        print_exit_point=True,
    ),
}

SCENARIO_PREFIXES = (("square", "square"),)


def _square_expectations(
    variant: str, kwargs: Mapping[str, Any]
) -> tuple[tuple[tuple[str, ...], str], ...]:
    signext = bool(kwargs.get("signext", False))
    sixteenbit = bool(kwargs.get("sixteenbit", False))
    numbers = [5, 1337]
    if not sixteenbit:
        numbers.append(65535)
    expectations: list[tuple[tuple[str, ...], str]] = []
    for number in numbers:
        result = number**2
        if signext and result & 0xFFFFFFFF80000000 != 0:
            result = 0xFFFFFFFF80000000 | result
        if sixteenbit:
            result &= 0xFFFF
        expectations.append(((str(number),), f"{result:#x}"))
    return tuple(expectations)


SCENARIO_INFO = ScenarioInfo(
    prefix="square",
    scenario="square",
    tags=("scenario", "square"),
    variants_source=from_arch_table(
        _SPECS,
        arch_kwargs={
            **{
                arch: {"signext": True}
                for arch in ("la64", "mips64", "mips64el", "ppc64", "riscv64")
            },
            **{
                arch: {"sixteenbit": True}
                for arch in ("avr8", "mcs51", "msp430", "msp430x", "x86_16")
            },
        },
    ),
    run_factory=assert_outputs(_square_expectations),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "square":
        return False
    if variant in _SPECIAL_VARIANTS:
        return True
    return supports_variant(variant, _SPECS)


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if variant in _SPECIAL_VARIANTS:
        return run_integer_case(
            "square", variant, args, {"ppc": _SPECIAL_VARIANTS[variant]}
        )
    return run_integer_case("square", variant, args, _SPECS)
