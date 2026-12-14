from __future__ import annotations

import dataclasses
import logging
from typing import Sequence

from .common import (
    THUMB_ONLY_ARCHS,
    PlatformSpec,
    add_code_bounds,
    enroll_triton,
    instruction_address,
    load_elf_code,
    make_emulator,
    make_platform,
    make_stack,
    push_cli_argv,
    push_return_address,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, from_arch_table, just_run


@dataclasses.dataclass(frozen=True)
class ElfSpec:
    platform: PlatformSpec
    pointer_size: int
    pc_register: str
    stack_pointer_register: str
    engines: tuple[str, ...]
    print_register: str | None = None
    use_platform_loader: bool = True
    # Turns the stack pointer after a push into a pointer to what was
    # pushed; see push_cli_argv.
    stack_slot_offset: int = 0


_SPECS = {
    "aarch64": ElfSpec(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "aarch64v85a": ElfSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "aarch64be": ElfSpec(
        platform=PlatformSpec("AARCH64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "aarch64v85abe": ElfSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "amd64": ElfSpec(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pointer_size=8,
        pc_register="rip",
        stack_pointer_register="rsp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv6k": ElfSpec(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv6kbe": ElfSpec(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv5t": ElfSpec(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv5tbe": ElfSpec(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv4": ElfSpec(
        platform=PlatformSpec("ARM_V4", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv4be": ElfSpec(
        platform=PlatformSpec("ARM_V4", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv4t": ElfSpec(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv4tbe": ElfSpec(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv6m": ElfSpec(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7m": ElfSpec(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7em": ElfSpec(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv8m": ElfSpec(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7a": ElfSpec(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7abe": ElfSpec(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7r": ElfSpec(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv7rbe": ElfSpec(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv8a": ElfSpec(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv8abe": ElfSpec(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv8r": ElfSpec(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "armv8rbe": ElfSpec(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "i386": ElfSpec(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pointer_size=4,
        pc_register="eip",
        stack_pointer_register="esp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "la32": ElfSpec(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "pcode"),
    ),
    "la64": ElfSpec(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "pcode"),
    ),
    "m68k": ElfSpec(
        platform=PlatformSpec("M68K", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "pcode"),
    ),
    "mips": ElfSpec(
        platform=PlatformSpec("MIPS32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "mips64": ElfSpec(
        platform=PlatformSpec("MIPS64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "mips64el": ElfSpec(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "mipsel": ElfSpec(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "micromips": ElfSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "pcode"),
    ),
    "micromipsel": ElfSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "pcode"),
    ),
    "ppc": ElfSpec(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="r1",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    # The loader tells VLE from plain PowerPC32 by the SHF_PPC_VLE section
    # flag, and refuses a platform that disagrees with it.
    "ppcvle": ElfSpec(
        platform=PlatformSpec("POWERPC32_VLE", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="r1",
        engines=("angr",),
    ),
    "ppc64": ElfSpec(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="r1",
        engines=("unicorn", "angr", "panda", "pcode"),
    ),
    "riscv32": ElfSpec(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "pcode"),
        print_register="a0",
        use_platform_loader=False,
    ),
    "riscv64": ElfSpec(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "pcode"),
        print_register="a0",
        use_platform_loader=False,
    ),
    # The AVR's SP points at the first free byte, below what was pushed.
    "avr8": ElfSpec(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pointer_size=2,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "pcode"),
        stack_slot_offset=1,
    ),
    "tricore": ElfSpec(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "panda", "pcode"),
    ),
    "sparc32": ElfSpec(
        platform=PlatformSpec("SPARC32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("unicorn", "angr", "pcode"),
        print_register="o0",
    ),
    "v850": ElfSpec(
        platform=PlatformSpec("V850", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "pcode"),
    ),
    "xtensa": ElfSpec(
        platform=PlatformSpec("XTENSA", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        engines=("angr", "pcode"),
        print_register="a2",
        use_platform_loader=False,
    ),
}

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

_SKIP_REASONS = {}

_UNICORN_BOUND_EXITS = {
    "aarch64": 0xAC,
    "aarch64v85a": 0xAC,
    "aarch64be": 0xAC,
    "aarch64v85abe": 0xAC,
    "armv6k": 0x88,
    "armv6kbe": 0x88,
    "armv5t": 0x88,
    "armv5tbe": 0x88,
    "armv4": 0x88,
    "armv4be": 0x88,
    "armv4t": 0x88,
    "armv4tbe": 0x88,
    "armv7a": 0x88,
    "armv7abe": 0x88,
    "armv7r": 0x88,
    "armv7rbe": 0x88,
    "armv8a": 0x88,
    "armv8abe": 0x88,
    "armv8r": 0x88,
    "armv8rbe": 0x88,
}


SCENARIO_PREFIXES = (("elf", "elf"),)

NATIVE_PARITY = True

SCENARIO_INFO = ScenarioInfo(
    prefix="elf",
    scenario="elf",
    tags=("scenario", "elf"),
    variants_source=from_arch_table(
        _SPECS,
    ),
    run_factory=just_run(args=("foobar",)),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "elf":
        return False
    if variant in _SKIP_REASONS:
        return True
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def _configure_exitpoints(
    machine, emulator, cpu, code, stack, arch: str, engine: str
) -> None:
    entrypoint = code.entrypoint
    if entrypoint is None:
        raise ValueError("ELF has no entrypoint")

    if arch == "amd64":
        exitpoint = entrypoint + code.get_symbol_size("_start") - 4
        machine.add_exit_point(exitpoint)
        stack.push_integer(exitpoint, 8, None)
        if engine == "unicorn":
            emulator.add_exit_point(0)
        return

    if arch == "i386":
        if engine == "angr":
            exitpoint = entrypoint + code.get_symbol_size("_start")
            machine.add_exit_point(exitpoint)
            stack.push_integer(exitpoint, 4, None)
        else:
            exitpoint = entrypoint + code.get_symbol_size("_start") - 4
            machine.add_exit_point(exitpoint)
            stack.push_integer(exitpoint, 8, None)
        return

    if arch in THUMB_ONLY_ARCHS:
        # Stop at _start's 2-byte `bx lr`: returning would need a Thumb-bit
        # return address, and the M profile has no other way out.
        exitpoint = (
            instruction_address(arch, entrypoint) + code.get_symbol_size("_start") - 2
        )
        machine.add_exit_point(exitpoint)
        return

    if (
        arch
        in {
            "aarch64",
            "aarch64v85a",
            "aarch64be",
            "aarch64v85abe",
            "armv6k",
            "armv6kbe",
            "armv5t",
            "armv5tbe",
            "armv4",
            "armv4be",
            "armv4t",
            "armv4tbe",
            "armv7a",
            "armv7abe",
            "armv7r",
            "armv7rbe",
            "armv8a",
            "armv8abe",
            "armv8r",
            "armv8rbe",
        }
        and engine == "panda"
    ):
        exitpoint = entrypoint + code.get_symbol_size("_start") - 4
        set_register(cpu, "lr", exitpoint)
        machine.add_exit_point(exitpoint)
        return

    if arch in _UNICORN_BOUND_EXITS and engine == "unicorn":
        emulator.add_exit_point(0)
        for start, _ in code.bounds:
            emulator.add_exit_point(start + _UNICORN_BOUND_EXITS[arch])
        return

    if arch == "m68k":
        stack.push_integer(0xFFFF0, 4, None)
        machine.add_exit_point(0xFFFF0)
        return

    if arch in {"mips", "mipsel", "micromips", "micromipsel"} and engine == "unicorn":
        set_register(cpu, "ra", 0xFFFF0)
        emulator.add_exit_point(0xFFFF0)
        return

    if arch in {"mips", "mipsel"} and engine == "panda":
        exitpoint = entrypoint + code.get_symbol_size("__start") - 4
        set_register(cpu, "ra", exitpoint)
        machine.add_exit_point(exitpoint)
        return

    if arch in {"mips64", "mips64el"} and engine == "unicorn":
        set_register(cpu, "ra", 0x10101010)
        machine.add_exit_point(0x10101010)
        return

    if arch in {"mips64", "mips64el"} and engine == "panda":
        emulator.add_exit_point(entrypoint + 0x3C)
        return

    if arch == "tricore":
        set_register(cpu, "ra", 0xFFFF0)
        machine.add_exit_point(0xFFFF0)
        return

    if arch == "sparc32":
        # `retl` returns to %o7 + 8, past the call and its delay slot.
        set_register(cpu, "o7", 0xFFFF0 - 8)
        machine.add_exit_point(0xFFFF0)
        return

    if arch == "v850":
        set_register(cpu, "lp", 0xFFFF0)
        machine.add_exit_point(0xFFFF0)
        return

    if arch == "avr8":
        # 0xFFFF0 is beyond the AVR's 128 KiB of program memory.
        push_return_address(stack, 0xFFF0, 2)
        machine.add_exit_point(0xFFF0)
        return

    if arch == "ppc" and engine == "panda":
        machine.add_exit_point(entrypoint + 0x34)

    if arch == "ppc64" and engine == "panda":
        # Stop on _start's closing blr; PANDA faults fetching the return address.
        machine.add_exit_point(entrypoint + code.get_symbol_size("_start") - 4)


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if variant in _SKIP_REASONS:
        raise SystemExit(_SKIP_REASONS[variant])
    if len(args) != 1:
        raise SystemExit(f"{scenario} expects one string argument")

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_elf_code(
        smallworld,
        "elf",
        arch,
        platform,
        use_platform=spec.use_platform_loader,
    )
    machine.add(code)
    if code.entrypoint is None:
        raise ValueError("ELF has no entrypoint")
    set_register(cpu, spec.pc_register, code.entrypoint)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)
    push_cli_argv(
        stack,
        args[0],
        pointer_size=spec.pointer_size,
        pointer_adjust=stack_adjust + spec.stack_slot_offset,
    )

    emulator = make_emulator(smallworld, platform, engine)
    add_code_bounds(machine, code)
    _configure_exitpoints(machine, emulator, cpu, code, stack, arch, engine)

    set_register(cpu, spec.stack_pointer_register, stack.get_pointer() + stack_adjust)
    final_machine = machine.emulate(emulator)

    if spec.print_register is not None:
        print(getattr(final_machine.get_cpu(), spec.print_register))
    return 0
