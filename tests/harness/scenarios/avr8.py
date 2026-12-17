"""AVR8 scenarios.

``avr8_isa``: the AVR keeps program memory, addressed in 16-bit words, and
data memory, which holds the general registers at 0x00-0x1F and the I/O
registers above them, in separate address spaces.  SmallWorld lays them out
side by side in one flat map (``smallworld.platforms.defs.avr8``), with pc a
byte address.  This scenario reaches data memory through each instruction
form - ``lds``/``sts``, ``ld``/``st`` through X, Y+q and -Z, ``in``/``out``,
``push``/``pop`` - reads program memory with ``lpm``, reads a general
register through a pointer, and checks where the bytes landed and the flat
addresses memory hooks report: an instruction's register operands are not
memory accesses, but a load through a pointer that reaches the register file
is, and ``lpm`` reads the one byte at Z.  ``sbi``, ``cbi``, ``sbis`` and
``sbic`` reach I/O memory too, and a read hook supplies what they read.  It
also checks the skip instructions, ``icall``'s word-addressed target, and what
``nix/patches/ghidra-avr8.patch`` fixes: the byte order of the return
address a call pushes, ``fmul``, ``fmuls`` and ``fmulsu`` with their C and
Z, skips that go straight past the instruction they skip, one word or two,
which a branch back then runs, V after ``adc`` and ``adiw``, H, ``lpm``'s
one-byte read, and ``spm``, which leaves flash as it is.  Run against an
unpatched Ghidra, it fails, which makes it the check that the patched
language loaded (see ``nix/ghidra.nix``).
"""

from __future__ import annotations

import logging
import sys
from typing import Optional, Sequence

from .common import load_raw_code, make_emulator, split_variant
from .spec import ScenarioInfo, from_variants, just_run

NATIVE_PARITY = True

_VARIANTS = ("avr8.angr", "avr8.pcode")

SCENARIO_INFO = ScenarioInfo(
    prefix="avr8_isa",
    scenario="avr8_isa",
    tags=("scenario", "avr8_isa"),
    variants_source=from_variants(tuple((v, None) for v in _VARIANTS)),
    run_factory=just_run(),
)


def can_run(scenario: str, variant: str) -> bool:
    return scenario == "avr8_isa" and variant in _VARIANTS


def run_case(scenario: str, variant: str, args: Sequence[str]) -> int:
    import smallworld
    from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

    arch, engine = split_variant(variant)
    smallworld.logging.setup_logging(level=logging.INFO)

    platform = smallworld.platforms.Platform(
        smallworld.platforms.Architecture.AVR8, smallworld.platforms.Byteorder.LITTLE
    )
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    machine.add(cpu)

    code = load_raw_code(smallworld, scenario, arch)
    machine.add(code)
    cpu.pc.set(code.address)

    # The I/O registers and the ATmega328P's 2 KiB of SRAM, above the
    # register file, which the emulators map themselves.
    machine.add(
        smallworld.state.memory.RawMemory.from_bytes(
            b"\0" * 0x8E0, AVR8_DATA_BASE + 0x20
        )
    )

    # The last byte of program memory, for lpm.
    machine.add(smallworld.state.memory.RawMemory.from_bytes(b"\xa5", 0xFFFF))

    emulator = make_emulator(smallworld, platform, engine)
    emulator.add_exit_point(code.address + code.get_capacity())

    writes = []
    reads = []
    emulator.hook_memory_write(
        AVR8_DATA_BASE + 0x100,
        AVR8_DATA_BASE + 0x101,
        lambda emu, addr, size, data: writes.append((addr, bytes(data))),
    )
    emulator.hook_memory_write(
        AVR8_DATA_BASE,
        AVR8_DATA_BASE + 0x20,
        lambda emu, addr, size, data: writes.append((addr, bytes(data))),
    )

    def note_read(emu, addr, size, data):
        reads.append(addr)
        return None

    emulator.hook_memory_read(AVR8_DATA_BASE, AVR8_DATA_BASE + 0x20, note_read)

    # PORTB, which sbi and cbi change, and PINB, which sbis and sbic test,
    # through a read hook that supplies its value.
    port_accesses = []

    def note_port_read(emu, addr, size, data):
        port_accesses.append(("R", addr, bytes(data)))
        return None

    def supply_pin(emu, addr, size, data):
        port_accesses.append(("R", addr, bytes(data)))
        return b"\x04"

    emulator.hook_memory_read(
        AVR8_DATA_BASE + 0x25, AVR8_DATA_BASE + 0x26, note_port_read
    )
    emulator.hook_memory_write(
        AVR8_DATA_BASE + 0x25,
        AVR8_DATA_BASE + 0x26,
        lambda emu, addr, size, data: port_accesses.append(("W", addr, bytes(data))),
    )
    emulator.hook_memory_read(AVR8_DATA_BASE + 0x23, AVR8_DATA_BASE + 0x24, supply_pin)

    # All of program memory: lpm reads it, and spm must not write it.  The
    # language once also read flash at Z/2, and had spm store at 2·Z.
    code_reads = []
    code_writes = []

    def note_code_read(emu, addr, size, data):
        code_reads.append((addr, size))
        return None

    emulator.hook_memory_read(0, 0x10000, note_code_read)
    emulator.hook_memory_write(
        0,
        0x10000,
        lambda emu, addr, size, data: code_writes.append((addr, bytes(data))),
    )
    flash = code.to_bytes()

    # Every instruction run, so that what follows each skip instruction shows
    # where it went: the hardware never reaches the instruction it skips,
    # one word or two.  A hook on every word, each knowing its address, as
    # a hook on all instructions reads the pc of its block on angr.
    trace = []
    for address in range(code.address, code.address + code.get_capacity(), 2):
        emulator.hook_instruction(
            address, lambda emu, address=address: trace.append(address)
        )

    final_cpu = machine.emulate(emulator).get_cpu()

    def skip_mnemonic(pc: int) -> Optional[str]:
        offset = pc - code.address
        word = int.from_bytes(flash[offset : offset + 2], "little")
        if word & 0xFC00 == 0x1000:
            return "cpse"
        if word & 0xFC08 == 0xFC00:
            return "sbrs" if word & 0x0200 else "sbrc"
        if word & 0xFD00 == 0x9900:
            return "sbis" if word & 0x0200 else "sbic"
        return None

    skips = [
        (skip_mnemonic(pc), after - pc)
        for pc, after in zip(trace, trace[1:])
        if skip_mnemonic(pc)
    ]

    def data(offset: int) -> int:
        return emulator.read_memory(AVR8_DATA_BASE + offset, 1)[0]

    def data16(offset: int) -> int:
        return int.from_bytes(
            emulator.read_memory(AVR8_DATA_BASE + offset, 2), "little"
        )

    checks = {
        "data[0x100] (sts)": (data(0x100), 0x5A),
        "r2 (lds)": (final_cpu.r2.get(), 0x5A),
        "data[0x110] (st X+)": (data(0x110), 0x11),
        "x (st X+)": (final_cpu.x.get(), 0x111),
        "data[0x123] (std Y+3)": (data(0x123), 0x22),
        "r3 (ldd Y+3)": (final_cpu.r3.get(), 0x22),
        "data[0x13f] (st -Z)": (data(0x13F), 0x23),
        "r4 (ld from the register file)": (final_cpu.r4.get(), 0x33),
        "data[0x3e] (out)": (data(0x3E), 0x44),
        "r6 (in)": (final_cpu.r6.get(), 0x44),
        "r7 (lpm)": (final_cpu.r7.get(), 0x34),
        "data[0x147] (lpm of flash[0xffff])": (data(0x147), 0xA5),
        "program memory reads hooked (lpm)": (
            code_reads,
            [(final_cpu.r23r22.get(), 1), (0xFFFF, 1)],
        ),
        "program memory writes hooked (spm)": (code_writes, []),
        "program memory (spm)": (
            emulator.read_memory(code.address, code.get_capacity()) == flash,
            True,
        ),
        "r8 (pop)": (final_cpu.r8.get(), 0x66),
        "r21:r20 (return address)": (
            final_cpu.r21r20.get(),
            final_cpu.r25r24.get(),
        ),
        "r9 (cpse skips)": (final_cpu.r9.get(), 7),
        "skips go straight past the skipped instruction": (
            skips,
            [("cpse", 4), ("sbrs", 6), ("cpse", 4), ("sbis", 4), ("sbic", 2)],
        ),
        "data[0x130] (sbrs skips sts)": (data(0x130), 0),
        "r18 (a branch back runs what cpse skipped)": (final_cpu.r18.get(), 2),
        "r11:r10 (fmul)": (final_cpu.r11r10.get(), 0x2000),
        "r13:r12 (fmuls)": (final_cpu.r13r12.get(), 0xE000),
        "fmul 0xff * 0xff": (data16(0x148), 0xFC02),
        "SREG after fmul 0xff * 0xff": (data(0x14A), 0x01),
        "fmulsu 0xff * 0xff": (data16(0x14B), 0xFE02),
        "SREG after fmulsu 0xff * 0xff": (data(0x14D), 0x01),
        "fmuls 0x80 * 0x80": (data16(0x14E), 0x8000),
        "SREG after fmuls 0x80 * 0x80": (data(0x150), 0x00),
        "fmul 0x80 * 0": (data16(0x151), 0x0000),
        "SREG after fmul 0x80 * 0": (data(0x153), 0x02),
        "r14 (in SREG)": (final_cpu.r14.get(), 0x03),
        "SREG after adc 0xff + 0x80": (data(0x140), 0x19),
        "SREG after adc 0x7f + 0 + carry": (data(0x141), 0x2C),
        "SREG after adiw 0x7fff + 1": (data(0x142), 0x0C),
        "SREG after subi 0x10 - 1": (data(0x143), 0x20),
        "SREG after cpc 0x1f - 0x0f - carry": (data(0x144), 0x20),
        "SREG after neg 1": (data(0x145), 0x35),
        "SREG after add 0x08 + 0x08": (data(0x146), 0x20),
        "I/O accesses hooked (out, sbi, cbi, sbis, sbic)": (
            port_accesses,
            [
                ("W", AVR8_DATA_BASE + 0x25, b"\x01"),
                ("R", AVR8_DATA_BASE + 0x25, b"\x01"),
                ("W", AVR8_DATA_BASE + 0x25, b"\x09"),
                ("R", AVR8_DATA_BASE + 0x25, b"\x09"),
                ("W", AVR8_DATA_BASE + 0x25, b"\x08"),
                ("R", AVR8_DATA_BASE + 0x23, b"\x00"),
                ("R", AVR8_DATA_BASE + 0x23, b"\x00"),
            ],
        ),
        "data[0x25] (sbi, cbi)": (data(0x25), 0x08),
        "r19 (sbis, sbic on the hooked value)": (final_cpu.r19.get(), 2),
        "r15 (icall)": (final_cpu.r15.get(), 0x77),
        "sp": (final_cpu.sp.get(), 0x8FF),
        "memory writes hooked": (writes, [(AVR8_DATA_BASE + 0x100, b"\x5a")]),
        "register file reads hooked": (reads, [AVR8_DATA_BASE + 5]),
    }

    def show(value) -> str:
        return hex(value) if isinstance(value, int) else repr(value)

    failed = False
    for name, (actual, expected) in checks.items():
        status = "ok" if actual == expected else "FAIL"
        failed = failed or actual != expected
        print(f"{status:4} {name}: {show(actual)} (expected {show(expected)})")
    if failed:
        sys.exit(1)
    return 0
