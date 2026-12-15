from __future__ import annotations

import dataclasses
import logging
from typing import Any, Sequence

from .common import (
    PlatformSpec,
    add_tricore_csa,
    enroll_triton,
    load_raw_code,
    make_emulator,
    make_platform,
    make_stack,
    model_base,
    push_return_address,
    set_register,
    split_variant,
)
from .spec import ScenarioInfo, assert_contains, from_arch_table

NATIVE_PARITY = True


@dataclasses.dataclass(frozen=True)
class StaticBufferSpec:
    platform: PlatformSpec
    pc_register: str
    result_register: str
    model_register: str
    engines: tuple[str, ...]
    entry_offset: int
    stack_pointer_register: str
    stack_pointer_adjust: int = 0
    model_address: int | None = None
    model_code_offset: int | None = None
    exit_offset: int | None = None
    fake_return_size: int = 8
    # Subtracted from the buffer's flat address to give the pointer the model
    # returns, for platforms whose pointers are offsets into an address space.
    model_pointer_base: int = 0
    # The buffer's flat address, where the default lies in a space the
    # platform's data pointers cannot reach.
    static_buffer_address: int = 0x10000


_SPECS = {
    "aarch64": StaticBufferSpec(
        platform=PlatformSpec("AARCH64", "LITTLE"),
        pc_register="pc",
        result_register="w0",
        model_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "aarch64v85a": StaticBufferSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "LITTLE"),
        pc_register="pc",
        result_register="w0",
        model_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "aarch64be": StaticBufferSpec(
        platform=PlatformSpec("AARCH64", "BIG"),
        pc_register="pc",
        result_register="w0",
        model_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "aarch64v85abe": StaticBufferSpec(
        platform=PlatformSpec("AARCH64_V8_5A", "BIG"),
        pc_register="pc",
        result_register="w0",
        model_register="x0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "amd64": StaticBufferSpec(
        platform=PlatformSpec("X86_64", "LITTLE"),
        pc_register="rip",
        result_register="eax",
        model_register="rax",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=0,
        stack_pointer_register="rsp",
        model_code_offset=0x2800,
    ),
    "armv5t": StaticBufferSpec(
        platform=PlatformSpec("ARM_V5T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv5tbe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V5T", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv4": StaticBufferSpec(
        platform=PlatformSpec("ARM_V4", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv4be": StaticBufferSpec(
        platform=PlatformSpec("ARM_V4", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv4t": StaticBufferSpec(
        platform=PlatformSpec("ARM_V4T", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv4tbe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V4T", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv6k": StaticBufferSpec(
        platform=PlatformSpec("ARM_V6K", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv6kbe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V6K", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv6m": StaticBufferSpec(
        platform=PlatformSpec("ARM_V6M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7m": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7em": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7EM", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv8m": StaticBufferSpec(
        platform=PlatformSpec("ARM_V8M", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7a": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7abe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7A", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7r": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv7rbe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V7R", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv8a": StaticBufferSpec(
        platform=PlatformSpec("ARM_V8A", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv8abe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V8A", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv8r": StaticBufferSpec(
        platform=PlatformSpec("ARM_V8R", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "armv8rbe": StaticBufferSpec(
        platform=PlatformSpec("ARM_V8R", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r0",
        engines=("unicorn", "angr", "panda", "pcode", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "i386": StaticBufferSpec(
        platform=PlatformSpec("X86_32", "LITTLE"),
        pc_register="eip",
        result_register="eax",
        model_register="eax",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="esp",
        model_address=0x1000,
    ),
    "la32": StaticBufferSpec(
        platform=PlatformSpec("LOONGARCH32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        model_register="a0",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "la64": StaticBufferSpec(
        platform=PlatformSpec("LOONGARCH64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        model_register="a0",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "m68k": StaticBufferSpec(
        platform=PlatformSpec("M68K", "BIG"),
        pc_register="pc",
        result_register="d0",
        model_register="a0",
        engines=("unicorn", "pcode"),
        entry_offset=2,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "mips": StaticBufferSpec(
        platform=PlatformSpec("MIPS32", "BIG"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "mipsel": StaticBufferSpec(
        platform=PlatformSpec("MIPS32", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "micromips": StaticBufferSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "BIG"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "micromipsel": StaticBufferSpec(
        platform=PlatformSpec("MIPS32_MICROMIPS", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "mips64": StaticBufferSpec(
        platform=PlatformSpec("MIPS64", "BIG"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "mips64el": StaticBufferSpec(
        platform=PlatformSpec("MIPS64", "LITTLE"),
        pc_register="pc",
        result_register="v0",
        model_register="v0",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "ppc": StaticBufferSpec(
        platform=PlatformSpec("POWERPC32", "BIG"),
        pc_register="pc",
        result_register="r3",
        model_register="r3",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "ppcvle": StaticBufferSpec(
        platform=PlatformSpec("POWERPC32_VLE", "BIG"),
        pc_register="pc",
        result_register="r3",
        model_register="r3",
        engines=("angr",),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "ppc64": StaticBufferSpec(
        platform=PlatformSpec("POWERPC64", "BIG"),
        pc_register="pc",
        result_register="r3",
        model_register="r3",
        engines=("unicorn", "angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        stack_pointer_adjust=-0x80,
        model_address=0x1000,
    ),
    "riscv32": StaticBufferSpec(
        platform=PlatformSpec("RISCV32", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        model_register="a0",
        engines=("unicorn", "angr", "pcode"),
        entry_offset=2,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "riscv64": StaticBufferSpec(
        platform=PlatformSpec("RISCV64", "LITTLE"),
        pc_register="pc",
        result_register="a0",
        model_register="a0",
        engines=("unicorn", "angr", "pcode"),
        entry_offset=2,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    # SuperH.  This scenario calls its hooked model with `bsr`, and the model
    # returns via `pr`, so it is sensitive to how each backend implements that
    # call.  Measured, per engine:
    #   * sh2a - all four engines record pr = inst_start + 4 correctly, so angr,
    #     pcode and panda all run.  styx is skipped below: it hangs as soon as
    #     an instruction or memory hook is installed, which is how models work.
    #   * sh4 / sh4el - panda runs on real QEMU and sets pr correctly.  angr and
    #     pcode share Ghidra's SuperH4.sinc, whose `:bsr` never assigns PR at
    #     all: pcode then returns to pc=0x0 and faults, and angr raises
    #     SymbolicValueError because pr is still unconstrained.  Both are
    #     skipped below.  (`:jsr` *is* correct in that sleigh - see
    #     tests/hooking/hooking.sh4.s, which uses it and passes everywhere - so
    #     the defect is specific to `bsr`, and this scenario keeps `bsr` on
    #     purpose to cover that path where it works.)
    # styx is absent from the SH-4 rows entirely: its SH-4 arch spec is a stub.
    "sh1": StaticBufferSpec(
        platform=PlatformSpec("SUPERH_SH1", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r2",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "sh2": StaticBufferSpec(
        platform=PlatformSpec("SUPERH_SH2", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r2",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "sh2a": StaticBufferSpec(
        platform=PlatformSpec("SUPERH_SH2A_FPU", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r2",
        engines=("angr", "pcode", "panda", "styx"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "sh4": StaticBufferSpec(
        platform=PlatformSpec("SUPERH_SH4", "BIG"),
        pc_register="pc",
        result_register="r0",
        model_register="r2",
        engines=("angr", "pcode", "panda"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "sh4el": StaticBufferSpec(
        platform=PlatformSpec("SUPERH_SH4", "LITTLE"),
        pc_register="pc",
        result_register="r0",
        model_register="r2",
        engines=("angr", "pcode", "panda"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "tricore": StaticBufferSpec(
        platform=PlatformSpec("TRICORE", "LITTLE"),
        pc_register="pc",
        result_register="d2",
        model_register="a2",
        engines=("angr", "panda", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    # 0x10000 is program memory on the AVR, so the buffer is in data memory,
    # at data address 0x7000, past the stack.
    "avr8": StaticBufferSpec(
        platform=PlatformSpec("AVR8", "LITTLE"),
        pc_register="pc",
        result_register="r25r24",
        model_register="r25r24",
        engines=("angr", "pcode"),
        entry_offset=2,
        stack_pointer_register="sp",
        model_address=0x1000,
        fake_return_size=2,
        model_pointer_base=0x800000,
        static_buffer_address=0x807000,
    ),
    "sparc32": StaticBufferSpec(
        platform=PlatformSpec("SPARC32", "BIG"),
        pc_register="pc",
        result_register="o0",
        model_register="o0",
        engines=("unicorn", "angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    # The buffer's flat address, 0x10000, is XDATA offset 0 on the 8051.
    "mcs51": StaticBufferSpec(
        platform=PlatformSpec("MCS51", "BIG"),
        pc_register="pc",
        result_register="dptr",
        model_register="dptr",
        engines=("angr", "pcode"),
        entry_offset=1,
        stack_pointer_register="sp",
        model_address=0x1000,
        fake_return_size=2,
        model_pointer_base=0x10000,
    ),
    "v850": StaticBufferSpec(
        platform=PlatformSpec("V850", "LITTLE"),
        pc_register="pc",
        result_register="r10",
        model_register="r10",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
    ),
    "xtensa": StaticBufferSpec(
        platform=PlatformSpec("XTENSA", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        model_register="a2",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
        exit_offset=0xA,
    ),
    "esp8266": StaticBufferSpec(
        platform=PlatformSpec("XTENSA_ESP8266", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        model_register="a2",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
        exit_offset=0xA,
    ),
    "esp32": StaticBufferSpec(
        platform=PlatformSpec("XTENSA_ESP32", "LITTLE"),
        pc_register="pc",
        result_register="a2",
        model_register="a2",
        engines=("angr", "pcode"),
        entry_offset=4,
        stack_pointer_register="sp",
        model_address=0x1000,
        exit_offset=0xA,
    ),
}

# Triton emulates x86, x86-64, ARM32, AArch64 and RISC-V; enroll it on those.
_SPECS = enroll_triton(_SPECS)


SCENARIO_PREFIXES = (("static_buf", "static_buf"),)

# Ghidra's SuperH4 sleigh `:bsr` never assigns PR, so the model cannot return.
# Measured: pcode reads pr back as 0 and faults fetching pc=0x0; angr leaves pr
# unconstrained and raises SymbolicValueError.  `:bsrf` and `:jsr` in the same
# sleigh *do* write pr, and to the architectural inst_start + 4, so the wording
# here names `bsr` only.
_SH4_SLEIGH_PR = "Ghidra SuperH4 sleigh does not write pr on bsr"
_SH4_BSR_SKIPS = {
    f"{arch}.{engine}": _SH4_SLEIGH_PR
    for arch in ("sh4", "sh4el")
    for engine in ("angr", "pcode")
}

SCENARIO_INFO = ScenarioInfo(
    prefix="static_buf",
    scenario="static_buf",
    tags=("scenario", "static_buf"),
    variants_source=from_arch_table(
        _SPECS,
        skip_reasons={
            "sh2a.styx": "styx hangs when an instruction or memory hook is installed",
            **_SH4_BSR_SKIPS,
        },
    ),
    run_factory=assert_contains("0x4a1", case_sensitive=False),
)


def can_run(scenario: str, variant: str) -> bool:
    if scenario != "static_buf":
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

    code = load_raw_code(smallworld, "static_buf", arch)
    machine.add(code)

    stack, stack_adjust = make_stack(smallworld, platform, 0x2000, 0x4000)
    machine.add(stack)

    set_register(cpu, spec.pc_register, code.address + spec.entry_offset)
    push_return_address(
        stack,
        0xFFFFFFFF & ((1 << (8 * spec.fake_return_size)) - 1),
        spec.fake_return_size,
        "fake return address",
    )
    set_register(
        cpu,
        spec.stack_pointer_register,
        stack.get_pointer() + stack_adjust + spec.stack_pointer_adjust,
    )
    add_tricore_csa(smallworld, machine, cpu, arch)

    static_buffer_address = spec.static_buffer_address
    model_address = (
        spec.model_address
        if spec.model_address is not None
        else code.address + (spec.model_code_offset or 0)
    )
    platform_value = platform
    abi_value = smallworld.platforms.ABI.NONE

    base: Any = model_base(smallworld, platform_value)

    class FoobarModel(base):
        name = "foobar"
        platform = platform_value
        abi = abi_value
        static_space_required = 4

        def model(self, emulator: smallworld.emulators.Emulator) -> None:
            data = 0x04A1.to_bytes(
                4,
                (
                    "little"
                    if platform.byteorder == smallworld.platforms.Byteorder.LITTLE
                    else "big"
                ),
            )
            emulator.write_memory(static_buffer_address, data)
            emulator.write_register(
                spec.model_register, static_buffer_address - spec.model_pointer_base
            )

    foobar = FoobarModel(model_address)
    foobar.static_buffer_address = static_buffer_address
    machine.add(foobar)

    emulator = make_emulator(smallworld, platform, engine)
    if spec.exit_offset is not None:
        emulator.add_exit_point(code.address + spec.exit_offset)
    else:
        emulator.add_exit_point(code.address + code.get_capacity())

    final_machine = machine.emulate(emulator)
    result = getattr(final_machine.get_cpu(), spec.result_register).get()
    if not isinstance(result, int):
        result = emulator.eval_atmost(result, 1)[0]
    print(hex(result))
    return 0
