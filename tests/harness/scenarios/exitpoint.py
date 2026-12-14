from __future__ import annotations

import argparse
import dataclasses
import logging
from typing import Sequence

from .common import (
    PlatformSpec,
    code_pointer,
    enroll_triton,
    instruction_address,
    load_elf_code,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    push_return_address,
    run_case_subprocess,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, from_arch_table, just_run

NATIVE_PARITY = True

EXPECTED_RESULT = 42
FAKE_EXITPOINT = 0x10101010


@dataclasses.dataclass(frozen=True)
class ExitpointSpec:
    platform: PlatformSpec
    pc_register: str
    result_register: str
    engines: tuple[str, ...]
    mid_exit_offset: int
    load_address: int | None = None
    stack_pointer_register: str = "sp"
    fake_return_size: int | None = 8
    link_register: str | None = None
    entrypoint_registers: tuple[str, ...] = ()
    zero_register_overrides: dict[str, tuple[str, ...]] = dataclasses.field(
        default_factory=dict
    )
    mid_exit_offset_overrides: dict[str, int] = dataclasses.field(default_factory=dict)
    # Platforms with no ELF toolchain load exitpoint.<arch>.bin instead, a raw
    # blob that is all `main`.
    raw_binary: bool = False
    fake_exitpoint: int = FAKE_EXITPOINT


_SPECS = {
    "aarch64": ExitpointSpec(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="lr",
    ),
    "aarch64v85a": ExitpointSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="lr",
    ),
    "aarch64be": ExitpointSpec(
        platform=PlatformSpec("AARCH64", "BIG"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="lr",
    ),
    "aarch64v85abe": ExitpointSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="lr",
    ),
    "amd64": ExitpointSpec(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pc_register="rip",
        result_register="rax",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=1,
        load_address=0x400000,
        stack_pointer_register="rsp",
    ),
    "armv6k": ExitpointSpec(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # ARMv6K has no movw, so main's constants sit in a literal pool
        # after its `pop {fp, pc}`; the pop is 24 bytes from the end.
        mid_exit_offset=24,
        link_register="lr",
    ),
    "armv6kbe": ExitpointSpec(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # ARMv6K has no movw, so main's constants sit in a literal pool
        # after its `pop {fp, pc}`; the pop is 24 bytes from the end.
        mid_exit_offset=24,
        link_register="lr",
    ),
    "armv5t": ExitpointSpec(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main returns with `pop {fp, pc}`, followed by a two-word literal
        # pool, so the pop is 12 bytes from the end.
        mid_exit_offset=12,
        link_register="lr",
    ),
    "armv5tbe": ExitpointSpec(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main returns with `pop {fp, pc}`, followed by a two-word literal
        # pool, so the pop is 12 bytes from the end.
        mid_exit_offset=12,
        link_register="lr",
    ),
    "armv4t": ExitpointSpec(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # As on ARMv5T, but ARMv4T can't pop into pc and switch state, so
        # main returns with `pop {fp, lr}; bx lr`: the pop is 16 bytes from
        # the end.
        mid_exit_offset=16,
        link_register="lr",
    ),
    "armv4tbe": ExitpointSpec(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # As on ARMv5T, but ARMv4T can't pop into pc and switch state, so
        # main returns with `pop {fp, lr}; bx lr`: the pop is 16 bytes from
        # the end.
        mid_exit_offset=16,
        link_register="lr",
    ),
    "armv7m": ExitpointSpec(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main's Thumb `pop {r7, pc}` is followed by a 4-byte literal pool,
        # so the pop is 6 bytes from the end.
        mid_exit_offset=6,
        link_register="lr",
    ),
    "armv7em": ExitpointSpec(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main's Thumb `pop {r7, pc}` is followed by a 4-byte literal pool,
        # so the pop is 6 bytes from the end.
        mid_exit_offset=6,
        link_register="lr",
    ),
    "armv6m": ExitpointSpec(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main's Thumb `pop {r7, pc}` is followed by a 2-byte pad and an
        # 8-byte literal pool (its long calls), so the pop is 12 bytes from
        # the end.
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv8m": ExitpointSpec(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        # main's Thumb `pop {r7, pc}` is followed by a 4-byte literal pool,
        # so the pop is 6 bytes from the end.
        mid_exit_offset=6,
        link_register="lr",
    ),
    "armv7a": ExitpointSpec(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv7abe": ExitpointSpec(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv7r": ExitpointSpec(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv7rbe": ExitpointSpec(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv8a": ExitpointSpec(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv8abe": ExitpointSpec(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv8r": ExitpointSpec(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    "armv8rbe": ExitpointSpec(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "pcode", "panda"),
        mid_exit_offset=12,
        load_address=0x4000000,
        link_register="lr",
    ),
    # The fake exit point must fit the AVR's 16-bit word address, and its
    # word address, 0x2D2E, must not read the same in either byte order, so
    # that returning to it checks the order a call pushes a return address in.
    "avr8": ExitpointSpec(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pc_register="pc",
        result_register="r25r24",
        engines=("angr", "pcode"),
        mid_exit_offset=2,
        fake_return_size=2,
        fake_exitpoint=0x5A5C,
    ),
    "i386": ExitpointSpec(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pc_register="eip",
        result_register="eax",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=1,
        load_address=0x400000,
        stack_pointer_register="esp",
        fake_return_size=4,
    ),
    "la32": ExitpointSpec(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("angr", "pcode"),
        mid_exit_offset=4,
        link_register="ra",
    ),
    "la64": ExitpointSpec(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("angr", "pcode"),
        mid_exit_offset=4,
        link_register="ra",
    ),
    "m68k": ExitpointSpec(
        platform=PlatformSpec("M68K", "BIG"),
        pc_register="pc",
        result_register="d0",
        engines=("unicorn", "pcode"),
        mid_exit_offset=4,
        load_address=0x8000000,
        fake_return_size=4,
    ),
    # SDCC writes no ELF.  The fake exit point must fit the 8051's 16-bit return
    # address, and 0x5A5A lies outside the code.
    "mcs51": ExitpointSpec(
        platform=PlatformSpec("MCS51", "BIG"),
        pc_register="pc",
        result_register="dptr",
        engines=("angr", "pcode"),
        mid_exit_offset=1,
        fake_return_size=2,
        raw_binary=True,
        fake_exitpoint=0x5A5A,
    ),
    "mips": ExitpointSpec(
        platform=PlatformSpec("MIPS32", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=8,
        link_register="ra",
        entrypoint_registers=("t9",),
    ),
    "mipsel": ExitpointSpec(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=8,
        link_register="ra",
        entrypoint_registers=("t9",),
    ),
    "micromips": ExitpointSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=2,
        # The mid exit lands on main's final jrc. Unicorn runs a microMIPS
        # compact branch even when a hook stops emulation on it, so on Unicorn
        # stop one instruction earlier, on the addiusp before it.
        mid_exit_offset_overrides={"unicorn": 4},
        link_register="ra",
    ),
    "micromipsel": ExitpointSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=2,
        # The mid exit lands on main's final jrc. Unicorn runs a microMIPS
        # compact branch even when a hook stops emulation on it, so on Unicorn
        # stop one instruction earlier, on the addiusp before it.
        mid_exit_offset_overrides={"unicorn": 4},
        link_register="ra",
    ),
    "mips64": ExitpointSpec(
        platform=PlatformSpec("MIPS64", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=8,
        fake_return_size=None,
        link_register="ra",
        entrypoint_registers=("t9",),
    ),
    "mips64el": ExitpointSpec(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=8,
        fake_return_size=None,
        link_register="ra",
        entrypoint_registers=("t9",),
    ),
    "ppc": ExitpointSpec(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pc_register="pc",
        result_register="r3",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=4,
        link_register="lr",
    ),
    "ppc64": ExitpointSpec(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pc_register="pc",
        result_register="r3",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=16,
        load_address=0x400000,
        link_register="lr",
        zero_register_overrides={"angr": ("r12",)},
        mid_exit_offset_overrides={"angr": 20},
    ),
    "riscv32": ExitpointSpec(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="ra",
    ),
    "riscv64": ExitpointSpec(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("unicorn", "angr", "pcode"),
        mid_exit_offset=4,
        load_address=0x400000,
        link_register="ra",
    ),
    # SuperH has no C compiler in this tree, so exitpoint.sh{2a,4}.elf.s stand in
    # for exitpoint.elf.c the way exitpoint.tricore.elf.s does.  All three
    # SuperH variants assemble to the same three-instruction `main`
    #   0x400054  mov #42,r0
    #   0x400056  rts
    #   0x400058  nop        (rts' delay slot)
    # (measured with sh4-unknown-linux-gnu-objdump -d on the .o, and
    # readelf -s on the linked ELF: main = 0x400054, size 6).  So
    # mid_exit_offset=4 puts the mid-stream exit point on the `rts` at
    # 0x400056 - reached with r0 already 42, which is the same "stop just
    # before the return" placement the other arches use.
    #
    # The ELF is ET_EXEC with a single PT_LOAD at 0x400000, so load_address
    # stays None and the loader honours the file's own addresses.
    # fake_return_size is the 4-byte SuperH pointer; the pushed value is never
    # read, because the return address comes from `pr` (aliased ra/lr).
    "sh1": ExitpointSpec(
        platform=PlatformSpec("SUPERH_SH1", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode"),
        mid_exit_offset=4,
        fake_return_size=4,
        link_register="pr",
    ),
    "sh2": ExitpointSpec(
        platform=PlatformSpec("SUPERH_SH2", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode"),
        mid_exit_offset=4,
        fake_return_size=4,
        link_register="pr",
    ),
    "sh2a": ExitpointSpec(
        platform=PlatformSpec("SUPERH_SH2A_FPU", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "panda", "styx"),
        mid_exit_offset=4,
        fake_return_size=4,
        link_register="pr",
    ),
    "sh4": ExitpointSpec(
        platform=PlatformSpec("SUPERH_SH4", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "panda"),
        mid_exit_offset=4,
        fake_return_size=4,
        link_register="pr",
    ),
    "sh4el": ExitpointSpec(
        platform=PlatformSpec("SUPERH_SH4", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "panda"),
        mid_exit_offset=4,
        fake_return_size=4,
        link_register="pr",
    ),
    "tricore": ExitpointSpec(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pc_register="pc",
        result_register="d2",
        engines=("angr", "panda", "pcode"),
        mid_exit_offset=2,
        fake_return_size=4,
        link_register="ra",
    ),
    "v850": ExitpointSpec(
        platform=PlatformSpec("V850", "LITTLE"),
        pc_register="pc",
        result_register="r10",
        engines=("angr", "pcode"),
        mid_exit_offset=2,
        fake_return_size=4,
        link_register="lp",
    ),
}

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)

_SKIP_REASONS = {
    "amd64.panda": "Waiting for panda-ng",
    "i386.panda": "Waiting for panda-ng",
    "mips.panda": "Waiting for panda-ng",
    "mips64.panda": "Waiting for panda-ng",
    "mips64el.panda": "Waiting for panda-ng",
    "mipsel.panda": "Waiting for panda-ng",
    "ppc.panda": "Waiting for panda-ng",
    "ppc64.panda": "Waiting for panda-ng",
}


SCENARIO_PREFIXES = (("exitpoint", "exitpoint"),)

SCENARIO_INFO = ScenarioInfo(
    prefix="exitpoint",
    scenario="exitpoint",
    tags=("scenario", "exitpoint"),
    variants_source=from_arch_table(
        _SPECS,
        extra_variants=tuple(
            (variant, reason, {}) for variant, reason in _SKIP_REASONS.items()
        ),
    ),
    run_factory=just_run(),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "exitpoint":
        return False
    if variant in _SKIP_REASONS:
        return True
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def _build_machine(smallworld, arch: str, engine: str, spec: ExitpointSpec):
    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    if spec.raw_binary:
        code = load_raw_code(smallworld, "exitpoint", arch)
        entrypoint = code.address
    else:
        code = load_elf_code(
            smallworld,
            "exitpoint",
            arch,
            platform,
            address=spec.load_address,
        )
        entrypoint = code.get_symbol_value("main")
    machine.add(code)

    set_register(cpu, spec.pc_register, entrypoint)
    for register_name in spec.entrypoint_registers:
        set_register(cpu, register_name, entrypoint)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)
    if spec.fake_return_size is not None:
        push_return_address(stack, spec.fake_exitpoint, spec.fake_return_size)
    set_register(cpu, spec.stack_pointer_register, stack.get_pointer() + stack_adjust)

    if spec.link_register is not None:
        set_register(cpu, spec.link_register, code_pointer(arch, spec.fake_exitpoint))
    for register_name in spec.zero_register_overrides.get(engine, ()):
        set_register(cpu, register_name, 0)

    if spec.raw_binary:
        machine.add_bound(code.address, code.address + code.get_capacity())
    else:
        for start, end in code.bounds:
            machine.add_bound(start, end)

    return machine, platform, code, entrypoint


def _run_exit_test(
    smallworld, arch: str, engine: str, spec: ExitpointSpec, exitpoint: int
) -> None:
    machine, platform, _, _ = _build_machine(smallworld, arch, engine, spec)
    machine.add_exit_point(exitpoint)

    emulator = make_emulator(smallworld, platform, engine)

    final_cpu = machine.emulate(emulator).get_cpu()
    if final_cpu.pc.get() != exitpoint:
        raise ValueError(f"Expected PC to be {hex(exitpoint)}, got {final_cpu.pc}")

    result = getattr(final_cpu, spec.result_register).get()
    if result != EXPECTED_RESULT:
        raise ValueError(
            f"Expected {spec.result_register} to be {EXPECTED_RESULT:#x}, "
            f"got {result:#x}"
        )


def _mid_exitpoint(
    entrypoint: int, platform, code, engine: str, spec: ExitpointSpec
) -> int:
    from smallworld import platforms

    # The platform comes from the caller: a raw binary has none of its own.
    if platforms.PlatformDef.for_platform(platform).isa_bit is not (
        platforms.IsaBit.NONE
    ):
        # main's symbol value carries the ISA bit; the code is at the even
        # address.
        entrypoint &= ~1
    main_size = code.get_capacity() if spec.raw_binary else code.get_symbol_size("main")
    return (
        entrypoint
        + main_size
        - spec.mid_exit_offset_overrides.get(engine, spec.mid_exit_offset)
    )


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if variant in _SKIP_REASONS:
        raise SystemExit(_SKIP_REASONS[variant])

    import smallworld

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--panda-subtest", choices=("fake", "mid"))
    ns, extra = parser.parse_known_args(list(args))
    if extra:
        raise SystemExit(f"{scenario} does not take extra arguments: {' '.join(extra)}")

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    if engine == "panda" and ns.panda_subtest is None:
        run_case_subprocess(scenario, variant, "--panda-subtest", "fake")
        print("Test 1 SUCCESS")
        run_case_subprocess(scenario, variant, "--panda-subtest", "mid")
        print("Test 2 SUCCESS")
        return 0

    if ns.panda_subtest in {None, "fake"}:
        _run_exit_test(smallworld, arch, engine, spec, spec.fake_exitpoint)
        if ns.panda_subtest == "fake":
            return 0

    _, platform, code, entrypoint = _build_machine(smallworld, arch, engine, spec)
    mid_exitpoint = _mid_exitpoint(
        instruction_address(arch, entrypoint), platform, code, engine, spec
    )
    _run_exit_test(smallworld, arch, engine, spec, mid_exitpoint)
    return 0
