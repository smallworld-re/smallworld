import typing
import zlib

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import (
    TRICORE_CONTEXT_FIRST_LOADED,
    TRICORE_CONTEXT_REGISTERS,
    TRICORE_CONTEXT_TRAPS,
    TRICORE_CSA_LINK_MASK,
    TRICORE_LOWER_CONTEXT,
    TRICORE_NOP_USEROPS,
    TRICORE_PCXI_UL,
    TRICORE_PROGRAM_COUNTER_REGISTER,
    TRICORE_PSW_KEPT_BY_RET,
    TRICORE_REGISTER_ALIASES,
    TRICORE_STATUS_REGISTER,
    TRICORE_UPPER_CONTEXT,
    tricore_csa_address,
)
from .machdef import GhidraMachineDef, Userop


def _instruction(emu: typing.Any) -> int:
    return int.from_bytes(emu.current_instruction_bytes(), "little")


def _destination(emu: typing.Any) -> int:
    # The number of the register the instruction writes, in bits 31:28. The
    # sleigh passes `bmerge` and `bsplit` their destination as an input.
    return _instruction(emu) >> 28


def _crc32(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> int:
    """``crc32(initial, data)``: zlib's CRC-32 of the data's bytes, most
    significant first."""
    initial, data = args
    return zlib.crc32(data.to_bytes(4, "big"), initial)


def _bmerge(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
    """``bmerge(d[c], d[a], d[b])``: bit 2i of d[c] is bit i of d[b], and bit
    2i+1 is bit i of d[a]."""
    _, a, b = args
    merged = 0
    for i in range(16):
        merged |= ((a >> i) & 1) << (2 * i + 1) | ((b >> i) & 1) << (2 * i)
    emu.write_register_content(f"d{_destination(emu)}", merged)


def _bsplit(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
    """``bsplit(e[c], d[a])``: the even bits of d[a] go to e[c]'s low
    register, and the odd to its high."""
    _, a = args
    even = sum(((a >> (2 * i)) & 1) << i for i in range(16))
    odd = sum(((a >> (2 * i + 1)) & 1) << i for i in range(16))
    c = _destination(emu) & ~1
    emu.write_register_content(f"d{c}", even)
    emu.write_register_content(f"d{c + 1}", odd)


def _store_context(context: typing.Sequence[str]) -> Userop:
    def store(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
        (address,) = args
        words = (emu.read_register_content(name) for name in context)
        emu.write_memory_content(
            address, b"".join(word.to_bytes(4, "little") for word in words)
        )

    return store


def _load_context(context: typing.Sequence[str]) -> Userop:
    def load(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
        (address,) = args
        data = emu.read_memory_content(address, 4 * len(context))
        for i in range(TRICORE_CONTEXT_FIRST_LOADED, len(context)):
            word = int.from_bytes(data[4 * i : 4 * i + 4], "little")
            emu.write_register_content(context[i], word)

    return load


def _trap(message: str) -> Userop:
    # Sleigh skips the user op when a conditional trap doesn't trap.
    def trap(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
        if mnemonic == "syscall":
            # The sleigh passes only the number's low 8 bits of 9.
            number = (_instruction(emu) >> 12) & 0x1FF
            text = f"TriCore syscall {number}: the Ghidra emulator can't hook syscalls"
        else:
            text = message
        raise exceptions.EmulationExecExceptionFailure(
            text, emu.read_register_content("pc")
        )

    return trap


def _raise_context_trap(emu: typing.Any, tin: int) -> None:
    raise exceptions.EmulationExecExceptionFailure(
        TRICORE_CONTEXT_TRAPS[tin], emu.read_register_content("pc")
    )


def _save_caller_state(
    emu: typing.Any, mnemonic: str, args: typing.Sequence[int]
) -> None:
    """``saveCallerState``, the context save of `call`, `calla` and `calli`.

    Ghidra's own implementation sets only PCXI's link, and doesn't trap. As
    the manual says, this stores the upper context to the CSA block that FCX
    names, links it from PCXI as an upper context with ICR's CCPN and IE,
    and takes it off the free list, trapping if the list is empty (FCU) or
    the block was the one LCX names (FCD)."""
    fcx = emu.read_register_content("fcx")
    if not fcx & TRICORE_CSA_LINK_MASK:
        _raise_context_trap(emu, 4)
    address = tricore_csa_address(fcx)
    new_fcx = int.from_bytes(emu.read_memory_content(address, 4), "little")
    words = (emu.read_register_content(name) for name in TRICORE_UPPER_CONTEXT)
    emu.write_memory_content(
        address, b"".join(word.to_bytes(4, "little") for word in words)
    )
    # TriCore 1.6.1's PCXI: PCPN in bits 29:22, PIE in 21 and UL in 20.
    icr = emu.read_register_content("icr")
    emu.write_register_content(
        "pcxi",
        ((icr & 0xFF) << 22)
        | (((icr >> 15) & 1) << 21)
        | TRICORE_PCXI_UL
        | (fcx & TRICORE_CSA_LINK_MASK),
    )
    # FCX's bits above the link read as zero.
    emu.write_register_content("fcx", new_fcx & TRICORE_CSA_LINK_MASK)
    lcx = emu.read_register_content("lcx")
    if (fcx & TRICORE_CSA_LINK_MASK) == (lcx & TRICORE_CSA_LINK_MASK):
        _raise_context_trap(emu, 1)


def _restore_caller_state(
    emu: typing.Any, mnemonic: str, args: typing.Sequence[int]
) -> None:
    """``restoreCallerState``, the context restore of `ret` and `rfe`.

    Ghidra's own implementation doesn't trap, and restores all of PSW. As
    the manual says, this traps if PCXI names no context (CSU) or a lower
    one (CTYP), restores the upper context, keeping PSW bits 25:24, and puts
    the block back on the free list."""
    pcxi = emu.read_register_content("pcxi")
    if not pcxi & TRICORE_CSA_LINK_MASK:
        _raise_context_trap(emu, 5)
    if not pcxi & TRICORE_PCXI_UL:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore context type error: PCXI names a lower context",
            emu.read_register_content("pc"),
        )
    address = tricore_csa_address(pcxi)
    data = emu.read_memory_content(address, 4 * len(TRICORE_UPPER_CONTEXT))
    fcx = emu.read_register_content("fcx")
    emu.write_memory_content(address, fcx.to_bytes(4, "little"))
    emu.write_register_content("fcx", pcxi & TRICORE_CSA_LINK_MASK)
    psw = emu.read_register_content("psw")
    for i, name in enumerate(TRICORE_UPPER_CONTEXT):
        value = int.from_bytes(data[4 * i : 4 * i + 4], "little")
        if name == "psw":
            value = (value & ~TRICORE_PSW_KEPT_BY_RET) | (psw & TRICORE_PSW_KEPT_BY_RET)
        emu.write_register_content(name, value)


def _context_trap(emu: typing.Any, mnemonic: str, args: typing.Sequence[int]) -> None:
    """``context_trap(tin, condition)``, from SmallWorld's language patch: a
    context management trap, if the condition holds."""
    tin, condition = args
    if condition:
        raise exceptions.EmulationExecExceptionFailure(
            TRICORE_CONTEXT_TRAPS[tin], emu.read_register_content("pc")
        )


class TriCoreMachineDef(GhidraMachineDef):
    arch = Architecture.TRICORE
    byteorder = Byteorder.LITTLE

    _registers: typing.Dict[str, typing.Optional[str]] = {
        **{f"a{i}": f"a{i}" for i in range(0, 16)},
        **{f"d{i}": f"d{i}" for i in range(0, 16)},
        **TRICORE_REGISTER_ALIASES,
        TRICORE_PROGRAM_COUNTER_REGISTER: "PC",
        TRICORE_STATUS_REGISTER: "PSW",
        **{name: name.upper() for name in TRICORE_CONTEXT_REGISTERS},
    }

    nop_userops = TRICORE_NOP_USEROPS

    userops: typing.Mapping[str, Userop] = {
        "saveCallerState": _save_caller_state,
        "restoreCallerState": _restore_caller_state,
        "crc32": _crc32,
        "bmerge": _bmerge,
        "bsplit": _bsplit,
        "store_lower_context": _store_context(TRICORE_LOWER_CONTEXT),
        "store_upper_context": _store_context(TRICORE_UPPER_CONTEXT),
        "load_lower_context": _load_context(TRICORE_LOWER_CONTEXT),
        "load_upper_context": _load_context(TRICORE_UPPER_CONTEXT),
        "trap": _trap("TriCore overflow trap"),
        "debug": _trap("TriCore debug event"),
        "wait": _trap("TriCore wait: nothing here will wake the processor"),
        "context_trap": _context_trap,
    }
