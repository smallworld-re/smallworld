from __future__ import annotations

import dataclasses
import logging
from typing import Sequence

from .common import (
    PlatformSpec,
    add_tricore_csa,
    build_specs,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    push_return_address,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, from_arch_table, just_run

NATIVE_PARITY = False


@dataclasses.dataclass(frozen=True)
class NullPcSpec:
    # Architectural facts needed to load a raw blob and run it to the point
    # where it computes a jump to address 0. Populated from ARCH_REGISTERS via
    # build_specs(); see common.ARCH_REGISTERS for the per-arch values.
    platform: PlatformSpec
    pc_register: str
    engines: tuple[str, ...]
    stack_pointer_register: str
    entry_offset: int = 0
    # A synthetic return address left on the stack. It is deliberately non-zero
    # so that, for the return-based programs (i386/tricore/xtensa), only the
    # test's own zeroing of the return target -- not a leftover 0 on the stack
    # -- can send control to NULL.
    fake_return: int = 0xFFFFFFFF
    fake_return_size: int = 8
    stack_padding_bytes: int = 0


# Every architecture whose null_pc.<arch>.bin computes a jump to address 0.
# msp430 is intentionally excluded (its binary does not do what we want).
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

_SPECS = build_specs(
    NullPcSpec,
    _ARCHS,
    per_arch={
        arch: {"fake_return": 0xFFFF, "fake_return_size": 2}
        for arch in ("avr8", "mcs51", "x86_16")
    },
)

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

# The PANDA variants still waiting on panda-ng haven't been retested since
# the switch; the ARM ones have and run.
_SKIP_REASONS = {
    "amd64.panda": "Waiting for panda-ng",
    "i386.panda": "Waiting for panda-ng",
    "mips.panda": "Waiting for panda-ng",
    "mipsel.panda": "Waiting for panda-ng",
    "mips64.panda": "Waiting for panda-ng",
    "mips64el.panda": "Waiting for panda-ng",
    "ppc.panda": "Waiting for panda-ng",
    "sh2a.panda": "measured: hangs rather than reporting the jump to NULL "
    "(PANDA SuperH otherwise works; this scenario needs an unmapped-fetch fault)",
    "sh4.panda": "measured: hangs rather than reporting the jump to NULL "
    "(PANDA SuperH otherwise works; this scenario needs an unmapped-fetch fault)",
    "sh4el.panda": "measured: hangs rather than reporting the jump to NULL "
    "(PANDA SuperH otherwise works; this scenario needs an unmapped-fetch fault)",
    # Measured: this scenario requires an unmapped-fetch fault, and Styx's
    # SuperH2A target maps a flat 4 GiB RWX space, so a fetch at 0 cannot fault.
    # The run hangs rather than reporting the jump to NULL. sh2a is the only
    # ARCH_REGISTERS row listing styx, so this is the first styx variant the
    # scenario has ever emitted.
    "sh2a.styx": "styx SuperH2A maps a flat 4 GiB space, so a null fetch cannot fault",
}


SCENARIO_PREFIXES = (("null_pc", "null_pc"),)

SCENARIO_INFO = ScenarioInfo(
    prefix="null_pc",
    scenario="null_pc",
    tags=("scenario", "null_pc"),
    variants_source=from_arch_table(_SPECS, skip_reasons=_SKIP_REASONS),
    run_factory=just_run(),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "null_pc":
        return False
    if variant in _SKIP_REASONS:
        return True
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if variant in _SKIP_REASONS:
        raise SystemExit(_SKIP_REASONS[variant])
    if args:
        raise SystemExit(f"{scenario} does not take arguments: {' '.join(args)}")

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, "null_pc", arch)
    machine.add(code)
    set_register(cpu, spec.pc_register, code.address + spec.entry_offset)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)
    if spec.stack_padding_bytes:
        # PowerPC keeps ABI scratch data above SP; reserve it first if needed.
        stack.push_bytes(b"\0" * spec.stack_padding_bytes, None)
    push_return_address(
        stack, spec.fake_return, spec.fake_return_size, "fake return address"
    )
    set_register(cpu, spec.stack_pointer_register, stack.get_pointer() + stack_adjust)
    add_tricore_csa(smallworld, machine, cpu, arch)

    emulator = make_emulator(smallworld, platform, engine)
    if engine == "angr" and isinstance(emulator, smallworld.emulators.AngrEmulator):
        emulator.error_on_unmapped = True

    # A non-zero exit point just past the code: it satisfies the emulator's
    # "need an exit point or bound" check without reserving address 0, so a jump
    # to NULL is reported as a fetch fault rather than mistaken for a clean exit.
    emulator.add_exit_point(code.address + code.get_capacity())

    try:
        machine.emulate(emulator)
    except smallworld.exceptions.EmulationFetchUnmappedFailure:
        return 0
    raise RuntimeError("Did not report jump to NULL (address 0)")
