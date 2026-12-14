from __future__ import annotations

import dataclasses
import logging
from typing import Any, Mapping, Sequence

from .common import (
    PlatformSpec,
    StringSource,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_gets_model,
    make_platform,
    make_puts_model,
    make_stack,
    push_return_address,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_outputs, from_arch_table
from .tricore_panda import install_tricore_panda_hooking_compatibility


@dataclasses.dataclass(frozen=True)
class HookingSpec:
    platform: PlatformSpec
    pointer_size: int
    pc_register: str
    stack_pointer_register: str
    pc_offset: int
    engines: tuple[str, ...]
    string_source: StringSource
    gets_address: int = 0x1000
    puts_address: int = 0x1004
    stack_base: int = 0x2000
    fake_return: int = 0xFFFFFFFF
    stack_padding_bytes: dict[str, int] = dataclasses.field(default_factory=dict)
    tricore_panda_callsite_offsets: dict[str, int] = dataclasses.field(
        default_factory=dict
    )


_SPECS = {
    "aarch64": HookingSpec(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="x0"),
    ),
    "aarch64v85a": HookingSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="x0"),
    ),
    "aarch64be": HookingSpec(
        platform=PlatformSpec("AARCH64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="x0"),
    ),
    "aarch64v85abe": HookingSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="x0"),
    ),
    "amd64": HookingSpec(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pointer_size=8,
        pc_register="rip",
        stack_pointer_register="rsp",
        pc_offset=0,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="rdi"),
        gets_address=0x3800,
        puts_address=0x3808,
        stack_base=0x8000,
    ),
    "armv6k": HookingSpec(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv6kbe": HookingSpec(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv5t": HookingSpec(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv5tbe": HookingSpec(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv4": HookingSpec(
        platform=PlatformSpec("ARM_V4", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv4be": HookingSpec(
        platform=PlatformSpec("ARM_V4", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv4t": HookingSpec(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv4tbe": HookingSpec(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv6m": HookingSpec(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        # Thumb: the fake-PLT slots are 2-byte bkpts, and test follows them.
        pc_offset=4,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
        puts_address=0x1002,
    ),
    "armv7m": HookingSpec(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        # Thumb: the fake-PLT slots are 2-byte bkpts, and test follows them.
        pc_offset=4,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
        puts_address=0x1002,
    ),
    "armv7em": HookingSpec(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        # Thumb: the fake-PLT slots are 2-byte bkpts, and test follows them.
        pc_offset=4,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
        puts_address=0x1002,
    ),
    "armv8m": HookingSpec(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        # Thumb: the fake-PLT slots are 2-byte bkpts, and test follows them.
        pc_offset=4,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
        puts_address=0x1002,
    ),
    "armv7a": HookingSpec(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv7abe": HookingSpec(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv7r": HookingSpec(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv7rbe": HookingSpec(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv8a": HookingSpec(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv8abe": HookingSpec(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv8r": HookingSpec(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "armv8rbe": HookingSpec(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        string_source=StringSource(register="r0"),
    ),
    "i386": HookingSpec(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pointer_size=4,
        pc_register="eip",
        stack_pointer_register="esp",
        pc_offset=2,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(
            stack_pointer_register="esp",
            stack_offset=4,
            pointer_size=4,
            byteorder="little",
        ),
        puts_address=0x1001,
    ),
    "la32": HookingSpec(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "la64": HookingSpec(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "m68k": HookingSpec(
        platform=PlatformSpec("M68K", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(
            stack_pointer_register="sp",
            stack_offset=4,
            pointer_size=4,
            byteorder="big",
        ),
        puts_address=0x1002,
    ),
    # The buffer is in data memory, and r25:r24 holds its offset there.
    "avr8": HookingSpec(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pointer_size=2,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode"),
        string_source=StringSource(register="r25r24", address_base=0x800000),
        puts_address=0x1002,
        fake_return=0xFFFF,
    ),
    # The buffer is in internal RAM, and r0 holds its offset there.
    "mcs51": HookingSpec(
        platform=PlatformSpec("MCS51", "BIG"),
        pointer_size=2,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=2,
        engines=("angr", "pcode"),
        string_source=StringSource(register="r0", address_base=0x20000),
        puts_address=0x1001,
        fake_return=0xFFFF,
    ),
    "mips": HookingSpec(
        platform=PlatformSpec("MIPS32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "mips64": HookingSpec(
        platform=PlatformSpec("MIPS64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "mips64el": HookingSpec(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "mipsel": HookingSpec(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "micromips": HookingSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "micromipsel": HookingSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(register="a0"),
    ),
    "ppc": HookingSpec(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="r3"),
        stack_padding_bytes={"unicorn": 8, "angr": 8, "panda": 8, "pcode": 8},
    ),
    "ppcvle": HookingSpec(
        platform=PlatformSpec("POWERPC32_VLE", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr",),
        string_source=StringSource(register="r3"),
        stack_padding_bytes={"angr": 8},
    ),
    "ppc64": HookingSpec(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "panda", "pcode"),
        string_source=StringSource(register="r3"),
        stack_padding_bytes={"unicorn": 16, "panda": 16, "pcode": 16},
    ),
    "riscv32": HookingSpec(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(register="a0"),
        puts_address=0x1002,
    ),
    "riscv64": HookingSpec(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pointer_size=8,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(register="a0"),
        puts_address=0x1002,
    ),
    # SuperH: two-byte instructions, so the fake-PLT slots are two bytes apart
    # (puts_address=0x1002) exactly like m68k, not the default four.
    #
    # The sources call through `jsr @Rn` rather than `bsr`.  Models return by
    # writing Model.get_return_address, which on SuperH reads `pr`; Ghidra's
    # SuperH4.sinc `:bsr` never assigns PR, so a `bsr` call breaks on angr
    # (pr unconstrained -> SymbolicValueError) and pcode (pr still 0 -> return
    # to pc=0x0).  `:jsr` does assign `PR = inst_next`, and sleigh counts the
    # delay slot in inst_next, so pr gets the architectural inst_start+4; that
    # was measured byte-identical on angr, pcode and panda, which is why SH-4
    # needs no skip here even though static_buf's `bsr` call does.
    "sh1": HookingSpec(
        platform=PlatformSpec("SUPERH_SH1", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode"),
        string_source=StringSource(register="r4"),
        puts_address=0x1002,
    ),
    "sh2": HookingSpec(
        platform=PlatformSpec("SUPERH_SH2", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode"),
        string_source=StringSource(register="r4"),
        puts_address=0x1002,
    ),
    "sh2a": HookingSpec(
        platform=PlatformSpec("SUPERH_SH2A_FPU", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode", "panda", "styx"),
        string_source=StringSource(register="r4"),
        puts_address=0x1002,
    ),
    "sh4": HookingSpec(
        platform=PlatformSpec("SUPERH_SH4", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode", "panda"),
        string_source=StringSource(register="r4"),
        puts_address=0x1002,
    ),
    "sh4el": HookingSpec(
        platform=PlatformSpec("SUPERH_SH4", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=4,
        engines=("angr", "pcode", "panda"),
        string_source=StringSource(register="r4"),
        puts_address=0x1002,
    ),
    "sparc32": HookingSpec(
        platform=PlatformSpec("SPARC32", "BIG"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(register="o0"),
    ),
    "tricore": HookingSpec(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "panda", "pcode"),
        string_source=StringSource(register="a4"),
        tricore_panda_callsite_offsets={"gets": 0x0C, "puts": 0x12},
    ),
    "v850": HookingSpec(
        platform=PlatformSpec("V850", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="r6"),
    ),
    "x86_16": HookingSpec(
        platform=PlatformSpec("X86_16", "LITTLE"),
        pointer_size=2,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=2,
        engines=("unicorn", "angr", "pcode"),
        string_source=StringSource(
            stack_pointer_register="sp",
            stack_offset=2,
            pointer_size=2,
            byteorder="little",
        ),
        puts_address=0x1001,
        fake_return=0xFFFF,
    ),
    "xtensa": HookingSpec(
        platform=PlatformSpec("XTENSA", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="a2"),
    ),
    "esp8266": HookingSpec(
        platform=PlatformSpec("XTENSA_ESP8266", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="a2"),
    ),
    "esp32": HookingSpec(
        platform=PlatformSpec("XTENSA_ESP32", "LITTLE"),
        pointer_size=4,
        pc_register="pc",
        stack_pointer_register="sp",
        pc_offset=8,
        engines=("angr", "pcode"),
        string_source=StringSource(register="a2"),
    ),
}

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

_SKIP_REASONS = {}


SCENARIO_PREFIXES = (("hooking", "hooking"),)

NATIVE_PARITY = True


def _hooking_expectations(
    variant: str, kwargs: Mapping[str, Any]
) -> tuple[tuple[tuple[str, ...], str], ...]:
    # mips64.panda and mips64el.panda drop the leading 'f' from the input string.
    expected = (
        "oo bar baz" if variant in {"mips64.panda", "mips64el.panda"} else "foo bar baz"
    )
    return (((), expected),)


SCENARIO_INFO = ScenarioInfo(
    prefix="hooking",
    scenario="hooking",
    tags=("scenario", "hooking"),
    variants_source=from_arch_table(
        _SPECS,
        skip_reasons={
            "sh2a.styx": "styx hangs when an instruction or memory hook is installed",
        },
    ),
    run_factory=assert_outputs(_hooking_expectations, stdin="foo bar baz"),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "hooking":
        return False
    if variant in _SKIP_REASONS:
        return True
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if args:
        raise SystemExit(f"{scenario} does not take extra arguments: {' '.join(args)}")
    if variant in _SKIP_REASONS:
        raise SystemExit(_SKIP_REASONS[variant])

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, "hooking", arch)
    machine.add(code)

    stack, stack_adjust = make_stack(smallworld, platform, spec.stack_base, 0x4000)
    machine.add(stack)
    padding = spec.stack_padding_bytes.get(engine, 0)
    if padding:
        stack.push_bytes(b"\0" * padding, "Scratch space")

    set_register(cpu, spec.pc_register, code.address + spec.pc_offset)
    push_return_address(
        stack, spec.fake_return, spec.pointer_size, "fake return address"
    )
    set_register(cpu, spec.stack_pointer_register, stack.get_pointer() + stack_adjust)

    if not install_tricore_panda_hooking_compatibility(
        arch,
        engine,
        smallworld,
        machine,
        code,
        pc_register=spec.pc_register,
        string_source=spec.string_source,
        callsite_offsets=spec.tricore_panda_callsite_offsets,
    ):
        machine.add(
            make_gets_model(
                smallworld,
                platform=platform,
                address=spec.gets_address,
                destination=spec.string_source,
            )
        )
        machine.add(
            make_puts_model(
                smallworld,
                platform=platform,
                address=spec.puts_address,
                source=spec.string_source,
            )
        )

    emulator = make_emulator(smallworld, platform, engine)
    emulator.add_exit_point(code.address + code.get_capacity())
    machine.emulate(emulator)
    return 0
