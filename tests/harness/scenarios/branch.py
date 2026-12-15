from __future__ import annotations

from typing import Sequence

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
    common={"print_mode": "register"},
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
    # branch prints the 32-bit view on aarch64 so the boolean fits. x86_16
    # prints in hex: on angr, ax is a slice of an eax whose high half is
    # unset, so it is a concrete bitvector that only "hex" mode unwraps.
    per_arch={
        "aarch64": {"result_register": "w0"},
        "aarch64v85a": {"result_register": "w0"},
        "aarch64be": {"result_register": "w0"},
        "aarch64v85abe": {"result_register": "w0"},
        "x86_16": {"print_mode": "hex"},
    },
)

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

SCENARIO_PREFIXES = (("branch", "branch"),)

SCENARIO_INFO = ScenarioInfo(
    prefix="branch",
    scenario="branch",
    tags=("scenario", "branch"),
    variants_source=from_arch_table(
        _SPECS,
    ),
    run_factory=assert_outputs(
        (
            (("99",), "0x0"),
            (("100",), "0x1"),
            (("101",), "0x0"),
        ),
    ),
)


def can_run(scenario: str, variant: str) -> bool:
    return scenario == "branch" and supports_variant(variant, _SPECS)


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    return run_integer_case("branch", variant, args, _SPECS)
