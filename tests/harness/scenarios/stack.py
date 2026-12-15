from __future__ import annotations

import dataclasses
import logging
from typing import Any, Mapping, Sequence

from .common import (
    PlatformSpec,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_outputs, from_arch_table


@dataclasses.dataclass(frozen=True)
class StackCaseSpec:
    platform: PlatformSpec
    pc_register: str
    result_register: str
    engines: tuple[str, ...]
    register_arguments: tuple[tuple[str, int], ...] = ()
    stack_arguments: tuple[tuple[int, int], ...] = ()
    stack_pointer_register: str = "sp"
    stack_pointer_adjust: int = 0
    add_stack_guard: bool = True


_SPECS = {
    "aarch64": StackCaseSpec(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("w0", 0x11111111),
            ("w1", 0x01010101),
            ("w2", 0x22222222),
            ("w3", 0x01010101),
            ("w4", 0x33333333),
            ("w5", 0x01010101),
            ("w6", 0x44444444),
            ("w7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 8),),
    ),
    "aarch64v85a": StackCaseSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("w0", 0x11111111),
            ("w1", 0x01010101),
            ("w2", 0x22222222),
            ("w3", 0x01010101),
            ("w4", 0x33333333),
            ("w5", 0x01010101),
            ("w6", 0x44444444),
            ("w7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 8),),
    ),
    "aarch64be": StackCaseSpec(
        platform=PlatformSpec("AARCH64", "BIG"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("w0", 0x11111111),
            ("w1", 0x01010101),
            ("w2", 0x22222222),
            ("w3", 0x01010101),
            ("w4", 0x33333333),
            ("w5", 0x01010101),
            ("w6", 0x44444444),
            ("w7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 8),),
    ),
    "aarch64v85abe": StackCaseSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pc_register="pc",
        result_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("w0", 0x11111111),
            ("w1", 0x01010101),
            ("w2", 0x22222222),
            ("w3", 0x01010101),
            ("w4", 0x33333333),
            ("w5", 0x01010101),
            ("w6", 0x44444444),
            ("w7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 8),),
    ),
    "amd64": StackCaseSpec(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pc_register="rip",
        result_register="eax",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("rdi", 0x11111111),
            ("rdx", 0x22222222),
            ("r8", 0x33333333),
        ),
        stack_arguments=((0x44444444, 8), (0xFFFFFFFF, 8)),
        stack_pointer_register="rsp",
    ),
    "armv5t": StackCaseSpec(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv5tbe": StackCaseSpec(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv4": StackCaseSpec(
        platform=PlatformSpec("ARM_V4", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv4be": StackCaseSpec(
        platform=PlatformSpec("ARM_V4", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv4t": StackCaseSpec(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv4tbe": StackCaseSpec(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv6k": StackCaseSpec(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv6kbe": StackCaseSpec(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv6m": StackCaseSpec(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7m": StackCaseSpec(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7em": StackCaseSpec(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv8m": StackCaseSpec(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7a": StackCaseSpec(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7abe": StackCaseSpec(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7r": StackCaseSpec(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv7rbe": StackCaseSpec(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv8a": StackCaseSpec(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv8abe": StackCaseSpec(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv8r": StackCaseSpec(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "armv8rbe": StackCaseSpec(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        register_arguments=(
            ("r0", 0x11111111),
            ("r1", 0x01010101),
            ("r2", 0x22222222),
            ("r3", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4), (0x01010101, 4), (0x33333333, 4)),
    ),
    "i386": StackCaseSpec(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pc_register="eip",
        result_register="eax",
        engines=("unicorn", "angr", "panda", "pcode"),
        stack_arguments=(
            (0x44444444, 4),
            (0x01010101, 4),
            (0x33333333, 4),
            (0x01010101, 4),
            (0x22222222, 4),
            (0x01010101, 4),
            (0x11111111, 4),
            (0x01010101, 4),
        ),
        stack_pointer_register="esp",
    ),
    "la32": StackCaseSpec(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("angr", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
            ("a4", 0x3333),
            ("a5", 0x01010101),
            ("a6", 0x4444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x5555, 4), (0x01010101, 4)),
        add_stack_guard=False,
    ),
    "la64": StackCaseSpec(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("angr", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
            ("a4", 0x3333),
            ("a5", 0x01010101),
            ("a6", 0x4444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x5555, 4), (0x01010101, 4)),
        add_stack_guard=False,
    ),
    "m68k": StackCaseSpec(
        platform=PlatformSpec("M68K", "BIG"),
        pc_register="pc",
        result_register="d0",
        engines=("unicorn", "angr", "pcode"),
        stack_arguments=(
            (0x44444444, 4),
            (0x01010101, 4),
            (0x33333333, 4),
            (0x01010101, 4),
            (0x22222222, 4),
            (0x01010101, 4),
            (0x11111111, 4),
            (0x01010101, 4),
        ),
    ),
    "mips": StackCaseSpec(
        platform=PlatformSpec("MIPS32", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
        ),
        stack_arguments=(
            (0x4444, 4),
            (0x01010101, 4),
            (0x3333, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
        ),
    ),
    "mipsel": StackCaseSpec(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
        ),
        stack_arguments=(
            (0x4444, 4),
            (0x01010101, 4),
            (0x3333, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
        ),
    ),
    "micromips": StackCaseSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
        ),
        stack_arguments=(
            (0x4444, 4),
            (0x01010101, 4),
            (0x3333, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
        ),
    ),
    "micromipsel": StackCaseSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
        ),
        stack_arguments=(
            (0x4444, 4),
            (0x01010101, 4),
            (0x3333, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
            (0x01010101, 4),
        ),
    ),
    "mips64": StackCaseSpec(
        platform=PlatformSpec("MIPS64", "BIG"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
            ("a4", 0x3333),
            ("a5", 0x01010101),
            ("a6", 0x4444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x5555, 4), (0x01010101, 4)),
    ),
    "mips64el": StackCaseSpec(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("a0", 0x1111),
            ("a1", 0x01010101),
            ("a2", 0x2222),
            ("a3", 0x01010101),
            ("a4", 0x3333),
            ("a5", 0x01010101),
            ("a6", 0x4444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x5555, 4), (0x01010101, 4)),
    ),
    "ppc": StackCaseSpec(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pc_register="pc",
        result_register="r3",
        engines=("unicorn", "angr", "panda", "pcode", "styx", "styx-mpc860"),
        register_arguments=(
            ("r3", 0x1111),
            ("r4", 0x01010101),
            ("r5", 0x2222),
            ("r6", 0x01010101),
            ("r7", 0x3333),
            ("r8", 0x01010101),
            ("r9", 0x4444),
            ("r10", 0x01010101),
        ),
        stack_arguments=((0x5555, 4),),
        stack_pointer_adjust=-24,
    ),
    "ppcvle": StackCaseSpec(
        platform=PlatformSpec("POWERPC32_VLE", "BIG"),
        pc_register="pc",
        result_register="r3",
        engines=("angr",),
        register_arguments=(
            ("r3", 0x1111),
            ("r4", 0x01010101),
            ("r5", 0x2222),
            ("r6", 0x01010101),
            ("r7", 0x3333),
            ("r8", 0x01010101),
            ("r9", 0x4444),
            ("r10", 0x01010101),
        ),
        stack_arguments=((0x5555, 4),),
        stack_pointer_adjust=-24,
    ),
    "ppc64": StackCaseSpec(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pc_register="pc",
        result_register="r3",
        engines=("unicorn", "angr", "panda", "pcode"),
        register_arguments=(
            ("r3", 0x1111),
            ("r4", 0x01010101),
            ("r5", 0x2222),
            ("r6", 0x01010101),
            ("r7", 0x3333),
            ("r8", 0x01010101),
            ("r9", 0x4444),
            ("r10", 0x01010101),
        ),
        stack_arguments=((0x5555, 8),),
        stack_pointer_adjust=-116,
    ),
    "riscv32": StackCaseSpec(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("unicorn", "angr", "pcode"),
        register_arguments=(
            ("a0", 0x11111111),
            ("a1", 0x01010101),
            ("a2", 0x22222222),
            ("a3", 0x01010101),
            ("a4", 0x33333333),
            ("a5", 0x01010101),
            ("a6", 0x44444444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 4),),
    ),
    "riscv64": StackCaseSpec(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        engines=("unicorn", "angr", "pcode"),
        register_arguments=(
            ("a0", 0x11111111),
            ("a1", 0x01010101),
            ("a2", 0x22222222),
            ("a3", 0x01010101),
            ("a4", 0x33333333),
            ("a5", 0x01010101),
            ("a6", 0x44444444),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x55555555, 8),),
    ),
    "sh1": StackCaseSpec(
        platform=PlatformSpec("SUPERH_SH1", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode"),
        register_arguments=(
            ("r4", 0x11111111),
            ("r5", 0x01010101),
            ("r6", 0x22222222),
            ("r7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "sh2": StackCaseSpec(
        platform=PlatformSpec("SUPERH_SH2", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode"),
        register_arguments=(
            ("r4", 0x11111111),
            ("r5", 0x01010101),
            ("r6", 0x22222222),
            ("r7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "sh2a": StackCaseSpec(
        platform=PlatformSpec("SUPERH_SH2A_FPU", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "styx"),
        register_arguments=(
            ("r4", 0x11111111),
            ("r5", 0x01010101),
            ("r6", 0x22222222),
            ("r7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "sh4": StackCaseSpec(
        platform=PlatformSpec("SUPERH_SH4", "BIG"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "panda"),
        register_arguments=(
            ("r4", 0x11111111),
            ("r5", 0x01010101),
            ("r6", 0x22222222),
            ("r7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "sh4el": StackCaseSpec(
        platform=PlatformSpec("SUPERH_SH4", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        engines=("angr", "pcode", "panda"),
        register_arguments=(
            ("r4", 0x11111111),
            ("r5", 0x01010101),
            ("r6", 0x22222222),
            ("r7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "avr8": StackCaseSpec(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pc_register="pc",
        result_register="r25r24",
        engines=("angr", "pcode"),
        register_arguments=(
            ("r25r24", 0x1111),
            ("r23r22", 0x0101),
            ("r21r20", 0x2222),
            ("r19r18", 0x0101),
        ),
        stack_arguments=((0x4444, 2),),
        # The guard's address is outside the AVR's stack, in data memory.
        add_stack_guard=False,
    ),
    "mcs51": StackCaseSpec(
        platform=PlatformSpec("MCS51", "BIG"),
        pc_register="pc",
        result_register="acc",
        engines=("angr", "pcode"),
        register_arguments=(
            ("r7", 0x11),
            ("r6", 0x01),
            ("r5", 0x22),
            ("r4", 0x01),
        ),
        stack_arguments=((0x44, 1),),
        # The guard's address is outside the 8051's stack, in internal RAM.
        add_stack_guard=False,
    ),
    "tricore": StackCaseSpec(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pc_register="pc",
        result_register="d2",
        engines=("angr", "panda", "pcode"),
        register_arguments=(
            ("d4", 0x11111111),
            ("d5", 0x01010101),
            ("d6", 0x22222222),
            ("d7", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "sparc32": StackCaseSpec(
        platform=PlatformSpec("SPARC32", "BIG"),
        pc_register="pc",
        result_register="o0",
        engines=("unicorn", "angr", "pcode"),
        register_arguments=(
            ("o0", 0x11111111),
            ("o1", 0x01010101),
            ("o2", 0x22222222),
            ("o3", 0x01010101),
            ("o4", 0x33333333),
            ("o5", 0x01010101),
        ),
        # Arg 7 sits past the 92 bytes a caller reserves at %sp: the 64-byte
        # window save area, the struct-return word and six argument words.
        stack_arguments=((0x44444444, 4),) + ((0, 4),) * 23,
    ),
    "v850": StackCaseSpec(
        platform=PlatformSpec("V850", "LITTLE"),
        pc_register="pc",
        result_register="r10",
        engines=("angr", "pcode"),
        register_arguments=(
            ("r6", 0x11111111),
            ("r7", 0x01010101),
            ("r8", 0x22222222),
            ("r9", 0x01010101),
        ),
        stack_arguments=((0xCCCCCCCC, 4),),
    ),
    "xtensa": StackCaseSpec(
        platform=PlatformSpec("XTENSA", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        engines=("angr", "pcode"),
        register_arguments=(
            ("a2", 0x11111111),
            ("a3", 0x01010101),
            ("a4", 0x22222222),
            ("a5", 0x01010101),
            ("a6", 0x33333333),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4),),
    ),
    "esp8266": StackCaseSpec(
        platform=PlatformSpec("XTENSA_ESP8266", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        engines=("angr", "pcode"),
        register_arguments=(
            ("a2", 0x11111111),
            ("a3", 0x01010101),
            ("a4", 0x22222222),
            ("a5", 0x01010101),
            ("a6", 0x33333333),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4),),
    ),
    "esp32": StackCaseSpec(
        platform=PlatformSpec("XTENSA_ESP32", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        engines=("angr", "pcode"),
        register_arguments=(
            ("a2", 0x11111111),
            ("a3", 0x01010101),
            ("a4", 0x22222222),
            ("a5", 0x01010101),
            ("a6", 0x33333333),
            ("a7", 0x01010101),
        ),
        stack_arguments=((0x44444444, 4),),
    ),
}

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)


SCENARIO_PREFIXES = (("stack", "stack"),)

NATIVE_PARITY = True

_STACK_RES = {
    "aarch64": "0xffffffff",
    "aarch64v85a": "0xffffffff",
    "aarch64be": "0xffffffff",
    "aarch64v85abe": "0xffffffff",
    "la32": "0xffff",
    "la64": "0xffff",
    # 0x4444 + 0x1111 + 0x2222
    "avr8": "0x7777",
    # 0x44 + 0x11 + 0x22
    "mcs51": "0x77",
    "mips": "0xaaaa",
    "mips64": "0xffff",
    "mips64el": "0xffff",
    "mipsel": "0xaaaa",
    "micromips": "0xaaaa",
    "micromipsel": "0xaaaa",
    "ppc": "0xffff",
    "ppc64": "0xffff",
    "ppcvle": "0xffff",
    "riscv32": "0xffffffff",
    "riscv64": "0xffffffff",
    # 0xcccccccc + 0x11111111 + 0x22222222
    "sh1": "0xffffffff",
    "sh2": "0xffffffff",
    "sh2a": "0xffffffff",
    "sh4": "0xffffffff",
    "sh4el": "0xffffffff",
    "tricore": "0xffffffff",
    "v850": "0xffffffff",
}


def _stack_expectations(
    variant: str, kwargs: Mapping[str, Any]
) -> tuple[tuple[tuple[str, ...], str], ...]:
    return (((), str(kwargs.get("res", "0xaaaaaaaa"))),)


SCENARIO_INFO = ScenarioInfo(
    prefix="stack",
    scenario="stack",
    tags=("scenario", "stack"),
    variants_source=from_arch_table(
        _SPECS,
        arch_kwargs={arch: {"res": res} for arch, res in _STACK_RES.items()},
    ),
    run_factory=assert_outputs(_stack_expectations, case_sensitive=False),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "stack":
        return False
    arch, engine = split_variant(variant)
    return arch in _SPECS and engine in _SPECS[arch].engines


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    if args:
        raise SystemExit(f"{scenario} does not take extra arguments: {' '.join(args)}")

    import smallworld

    arch, engine = split_variant(variant)
    spec = _SPECS[arch]

    smallworld.logging.setup_logging(level=logging.INFO)

    platform = make_platform(smallworld, spec.platform)
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, "stack", arch)
    machine.add(code)
    set_register(cpu, spec.pc_register, code.address)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)

    for register, value in spec.register_arguments:
        set_register(cpu, register, value)

    for value, size in spec.stack_arguments:
        stack.push_integer(value, size, None)

    if spec.add_stack_guard:
        stack.write_bytes(0x2500, b"\xff\xff\xff\xff")

    set_register(
        cpu,
        spec.stack_pointer_register,
        stack.get_pointer() + stack_adjust + spec.stack_pointer_adjust,
    )

    emulator = make_emulator(smallworld, platform, engine)
    emulator.add_exit_point(code.address + code.get_capacity())

    final_machine = machine.emulate(emulator)
    print(getattr(final_machine.get_cpu(), spec.result_register))
    return 0
