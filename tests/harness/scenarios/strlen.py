from __future__ import annotations

import argparse
import dataclasses
import logging
from typing import Sequence

from .common import (
    PlatformSpec,
    build_specs,
    concrete,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    push_return_address,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_outputs, from_arch_table

NATIVE_PARITY = True


@dataclasses.dataclass(frozen=True)
class StrlenSpec:
    platform: PlatformSpec
    pc_register: str
    result_register: str
    engines: tuple[str, ...]
    stack_pointer_register: str
    return_address_size: int
    arg_register: str | None = None
    stack_argument_size: int | None = None
    print_stack: bool = False
    print_address: bool = False
    # From the stack pointer to the string pushed: the AVR's SP points at the
    # first free byte, just below it.
    string_offset: int = 0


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
    StrlenSpec,
    _ARCHS,
    field_aliases={"return_address_size": "pointer_size"},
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
    per_arch={
        # i386 and m68k take the string pointer on the stack rather than in a reg.
        "i386": {"arg_register": None, "stack_argument_size": 4},
        "m68k": {"arg_register": None, "stack_argument_size": 4},
        "x86_16": {"arg_register": None, "stack_argument_size": 2},
        "avr8": {"string_offset": 1},
        # tricore receives a pointer in a4, not the canonical integer-arg d4.
        "tricore": {"arg_register": "a4"},
        # Only amd64 prints the stack and pointer address; others print result only.
        "amd64": {"print_stack": True, "print_address": True},
    },
)

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)


SCENARIO_PREFIXES = (("strlen", "strlen"),)

# Ghidra's SuperH4 sleigh never writes pr on bsr - the ghidra and angr backends
# read it back as 0 or unconstrained, where SH-2A's sleigh correctly yields the
# address after the delay slot - so bsr-based call-and-return does not work on
# SH-4 through either pcode-derived backend.  PANDA does not share that sleigh:
# it runs on real QEMU, whose bsr does set pr.
#
# The defect is specific to bsr.  :bsrf and :jsr both assign PR = inst_next,
# and sleigh counts the delay slot as part of the instruction, so that is the
# architectural inst_start + 4 - measured on all three engines, sh2a and sh4
# alike, with a jsr whose delay slot increments a register.  The `hooking`
# scenario uses jsr @Rn and therefore needs no SH-4 skips at all.  This
# scenario keeps bsr on purpose, so the defect stays pinned until it is fixed
# upstream; the skips below can be deleted when it is.
_SH4_SLEIGH_PR = "Ghidra SuperH4 sleigh does not write pr on bsr"
_SH4_CALL_SKIPS = {
    f"{arch}.{engine}": reason
    for arch in ("sh4", "sh4el")
    for engine, reason in (
        ("angr", _SH4_SLEIGH_PR),
        ("pcode", _SH4_SLEIGH_PR),
    )
}


SCENARIO_INFO = ScenarioInfo(
    prefix="strlen",
    scenario="strlen",
    tags=("scenario", "strlen"),
    variants_source=from_arch_table(
        _SPECS,
        skip_reasons={
            **_SH4_CALL_SKIPS,
        },
    ),
    run_factory=assert_outputs(
        (
            (("",), "0x0"),
            (("foobar",), "0x6"),
        ),
    ),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "strlen":
        return False
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog=f"run_case.py {scenario} {variant}")
    parser.add_argument("value", help="string input")
    ns = parser.parse_args(list(args))

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, "strlen", arch)
    machine.add(code)
    set_register(cpu, spec.pc_register, code.address)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)

    string = ns.value.encode("utf-8") + b"\0"
    padding = b"\0" * (16 - (len(string) % 16))
    stack.push_bytes(string + padding, None)
    if spec.print_stack:
        print(stack)

    saddr = stack.get_pointer() + spec.string_offset + stack_adjust
    if spec.print_address:
        print(hex(saddr))

    if spec.stack_argument_size is not None:
        stack.push_integer(saddr, spec.stack_argument_size, None)

    push_return_address(stack, 0x00000000, spec.return_address_size)
    set_register(cpu, spec.stack_pointer_register, stack.get_pointer() + stack_adjust)

    if spec.arg_register is not None:
        set_register(cpu, spec.arg_register, saddr)

    emulator = make_emulator(smallworld, platform, engine)
    emulator.add_exit_point(code.address + code.get_capacity())

    final_machine = machine.emulate(emulator)
    print(hex(concrete(getattr(final_machine.get_cpu(), spec.result_register).get())))
    return 0
