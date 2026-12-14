from __future__ import annotations

import argparse
import dataclasses
import logging
from typing import Any, Sequence

from .common import (
    ARCH_REGISTERS,
    PlatformSpec,
    build_specs,
    concrete,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_outputs, from_arch_table
from .tricore_panda import install_tricore_panda_raw_binary_call_return_compatibility

NATIVE_PARITY = True


@dataclasses.dataclass(frozen=True)
class StackItem:
    value: int | str
    size: int
    label: str | None = None


@dataclasses.dataclass(frozen=True)
class RecursionSpec:
    platform: PlatformSpec
    pc_register: str
    result_register: str
    engines: tuple[str, ...]
    entry_offset: int = 0
    arg_register: str | None = None
    stack_pointer_register: str = "sp"
    stack_items: tuple[StackItem, ...] = ()
    stack_pointer_adjust: int = 0


def _fake_return(arch: str, label: str = "fake return address") -> StackItem:
    return StackItem(0xFFFFFFFF, ARCH_REGISTERS[arch].pointer_size, label)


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
    "mips",
    "mipsel",
    "micromips",
    "micromipsel",
    "mips64",
    "mips64el",
    "ppc",
    "ppc64",
    "ppcvle",
    "riscv32",
    "riscv64",
    "sparc32",
    "tricore",
    "v850",
    "x86_16",
    "xtensa",
    "esp8266",
    "esp32",
)

_PER_ARCH: dict[str, dict[str, Any]] = {
    "aarch64": {"stack_items": (_fake_return("aarch64"),), "stack_pointer_adjust": 8},
    "aarch64v85a": {
        "stack_items": (_fake_return("aarch64v85a"),),
        "stack_pointer_adjust": 8,
    },
    "aarch64be": {
        "stack_items": (_fake_return("aarch64be"),),
        "stack_pointer_adjust": 8,
    },
    "aarch64v85abe": {
        "stack_items": (_fake_return("aarch64v85abe"),),
        "stack_pointer_adjust": 8,
    },
    "amd64": {"stack_items": (_fake_return("amd64"),)},
    "armv5t": {"stack_items": (_fake_return("armv5t"),)},
    "armv5tbe": {"stack_items": (_fake_return("armv5tbe"),)},
    "armv4": {"stack_items": (_fake_return("armv4"),)},
    "armv4be": {"stack_items": (_fake_return("armv4be"),)},
    "armv4t": {"stack_items": (_fake_return("armv4t"),)},
    "armv4tbe": {"stack_items": (_fake_return("armv4tbe"),)},
    "armv6k": {"stack_items": (_fake_return("armv6k"),)},
    "armv6kbe": {"stack_items": (_fake_return("armv6kbe"),)},
    "armv6m": {"stack_items": (_fake_return("armv6m"),)},
    "armv7m": {"stack_items": (_fake_return("armv7m"),)},
    "armv7em": {"stack_items": (_fake_return("armv7em"),)},
    "armv8m": {"stack_items": (_fake_return("armv8m"),)},
    "armv7a": {"stack_items": (_fake_return("armv7a"),)},
    "armv7abe": {"stack_items": (_fake_return("armv7abe"),)},
    "armv7r": {"stack_items": (_fake_return("armv7r"),)},
    "armv7rbe": {"stack_items": (_fake_return("armv7rbe"),)},
    "armv8a": {"stack_items": (_fake_return("armv8a"),)},
    "armv8abe": {"stack_items": (_fake_return("armv8abe"),)},
    "armv8r": {"stack_items": (_fake_return("armv8r"),)},
    "armv8rbe": {"stack_items": (_fake_return("armv8rbe"),)},
    # main is the last two instructions; rcall leaves its return address on
    # the stack.
    "avr8": {"entry_offset": 0x12},
    # i386 and m68k pass the argument on the stack rather than in a register.
    "i386": {
        "arg_register": None,
        "stack_items": (StackItem("argument", 4), _fake_return("i386")),
    },
    "la32": {"stack_items": (_fake_return("la32"),)},
    "la64": {"stack_items": (_fake_return("la64"),)},
    "m68k": {
        "arg_register": None,
        "stack_items": (StackItem("argument", 4), _fake_return("m68k")),
    },
    "mips": {"stack_items": (_fake_return("mips"),)},
    "mipsel": {"stack_items": (_fake_return("mipsel"),)},
    "micromips": {"stack_items": (_fake_return("micromips"),)},
    "micromipsel": {"stack_items": (_fake_return("micromipsel"),)},
    "mips64": {"stack_items": (_fake_return("mips64"),)},
    "mips64el": {"stack_items": (_fake_return("mips64el"),)},
    "ppc": {
        "stack_items": (
            StackItem(0xFFFFFFFF, 4, "placeholder for lr"),
            StackItem(0xFFFFFFFF, 4, "empty space"),
        ),
    },
    "ppcvle": {
        "stack_items": (
            StackItem(0xFFFFFFFF, 4, "placeholder for lr"),
            StackItem(0xFFFFFFFF, 4, "empty space"),
        ),
    },
    "ppc64": {
        "stack_items": (_fake_return("ppc64"),),
        "stack_pointer_adjust": -0x80,
    },
    "riscv32": {
        "stack_items": (_fake_return("riscv32"),),
        "stack_pointer_adjust": 4,
    },
    "riscv64": {
        "stack_items": (_fake_return("riscv64"),),
        "stack_pointer_adjust": 8,
    },
    "sparc32": {},
    "tricore": {"entry_offset": 0x38},
    # main is the last instruction; mc91 keeps lp on the stack itself.
    "v850": {"entry_offset": 0x2A},
    "xtensa": {"stack_items": (_fake_return("xtensa"),)},
    "esp8266": {"stack_items": (_fake_return("esp8266"),)},
    "esp32": {"stack_items": (_fake_return("esp32"),)},
    "x86_16": {
        "arg_register": None,
        "stack_items": (StackItem("argument", 2), StackItem(0xFFFF, 2)),
    },
}

_ARM_ENGINES = ("unicorn", "angr", "panda", "pcode", "styx")
# PowerPC also runs on Styx: "styx" selects the PPC405 core, "styx-mpc860" the MPC860.
_PPC_ENGINES = _ARM_ENGINES + ("styx-mpc860",)

_SPECS = build_specs(
    RecursionSpec,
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
    per_arch=_PER_ARCH,
)

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

SCENARIO_PREFIXES = (("recursion", "recursion"),)

_CASES = (
    (-1, 91),
    (0, 91),
    (100, 91),
    (101, 91),
    (102, 92),
)


def _expectations(variant, kwargs):
    cases = _CASES
    if variant == "sparc32":
        # mc91 nests about a dozen register windows deep for the small
        # inputs. Unicorn has 8 windows and never raises the window overflow
        # trap that would spill the oldest one to the stack; running out of
        # windows there does not finish (mc91(0) ran over 300 s). Inputs of
        # 100 and up nest at most 2 windows, so Unicorn runs only those.
        cases = tuple((number, expected) for number, expected in cases if number >= 100)
    return tuple(((str(number),), f"{expected:#x}") for number, expected in cases)


SCENARIO_INFO = ScenarioInfo(
    prefix="recursion",
    scenario="recursion",
    tags=("scenario", "recursion"),
    variants_source=from_arch_table(
        _SPECS,
        skip_reasons={
            # styx-mpc866m's event controller has unimplemented tick/latch/
            # execute (todo! in event-controllers/ppc/styx-mpc866m/src/lib.rs);
            # short emulations don't trigger it, but recursion runs long enough
            # that the controller thread panics and the main loop hangs.
            "ppc.styx-mpc860": "styx MPC866M event controller unimplemented (hangs)",
        },
    ),
    run_factory=assert_outputs(_expectations),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "recursion":
        return False
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog=f"run_case.py {scenario} {variant}")
    parser.add_argument("value", type=lambda text: int(text, 0), help="numeric input")
    ns = parser.parse_args(list(args))

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, "recursion", arch)
    machine.add(code)
    set_register(cpu, spec.pc_register, code.address + spec.entry_offset)

    if spec.arg_register is not None:
        set_register(cpu, spec.arg_register, ns.value)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)
    for item in spec.stack_items:
        value = ns.value if item.value == "argument" else item.value
        stack.push_integer(value, item.size, item.label)
    set_register(
        cpu,
        spec.stack_pointer_register,
        stack.get_pointer() + stack_adjust + spec.stack_pointer_adjust,
    )

    emulator = make_emulator(smallworld, platform, engine)
    install_tricore_panda_raw_binary_call_return_compatibility(
        arch, engine, emulator, code
    )
    emulator.add_exit_point(code.address + code.get_capacity())
    final_cpu = machine.emulate(emulator).get_cpu()
    print(hex(concrete(getattr(final_cpu, spec.result_register).get())))
    return 0
