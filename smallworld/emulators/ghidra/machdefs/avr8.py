import typing

from ....platforms import Architecture, Byteorder
from ....platforms.defs.avr8 import (
    AVR8_ADDRESS_SPACES,
    AVR8_GENERAL_REGISTERS,
    AVR8_POINTER_REGISTERS,
    AVR8_PROGRAM_COUNTER_REGISTER,
    AVR8_REGISTER_FILE,
    AVR8_REGISTER_MEMORY,
    AVR8_REGISTER_PAIRS,
    AVR8_SREG_FLAGS,
    AVR8_STACK_POINTER_REGISTER,
    AVR8_STATUS_REGISTER,
    avr8_initialize_state,
)
from .machdef import GhidraMachineDef

# Ghidra's names for r26-r31, the halves of the pointer registers.
_POINTER_HALVES = {
    AVR8_GENERAL_REGISTERS[first + offset]: f"{name.upper()}{half}"
    for name, first in AVR8_POINTER_REGISTERS.items()
    for offset, half in ((0, "lo"), (1, "hi"))
}


class AVR8MachineDef(GhidraMachineDef):
    arch = Architecture.AVR8
    byteorder = Byteorder.LITTLE

    address_spaces = AVR8_ADDRESS_SPACES
    register_memory = AVR8_REGISTER_MEMORY
    register_file = (AVR8_REGISTER_FILE,)

    # sleep waits for an interrupt and wdr resets the watchdog, neither of
    # which SmallWorld models; break stops for an on-chip debugger, which is
    # not there; spm's store_program_mem is self-programming, which SmallWorld
    # doesn't model either, so spm leaves flash as it is.
    nop_userops = frozenset({"sleep", "watchdog_reset", "break", "store_program_mem"})

    # The language keeps SREG's flags in registers of their own, and sets
    # SREG itself only for `in` and `out`.
    split_bits = {
        AVR8_STATUS_REGISTER: {
            bit: f"{flag.upper()}flg" for bit, flag in enumerate(AVR8_SREG_FLAGS)
        }
    }

    _registers: typing.Dict[str, typing.Optional[str]] = {
        **{name: name.upper() for name in AVR8_REGISTER_PAIRS},
        **{
            name: _POINTER_HALVES.get(name, name.upper())
            for name in AVR8_GENERAL_REGISTERS
        },
        **{
            f"{name}{half}": f"{name.upper()}{ghidra_half}"
            for name in AVR8_POINTER_REGISTERS
            for half, ghidra_half in (("l", "lo"), ("h", "hi"))
        },
        AVR8_PROGRAM_COUNTER_REGISTER: "PC",
        AVR8_STACK_POINTER_REGISTER: "SP",
        "spl": "SPL",
        "sph": "SPH",
        AVR8_STATUS_REGISTER: "SREG",
    }

    def initialize_state(self, emulator: typing.Any) -> None:
        avr8_initialize_state(emulator)
