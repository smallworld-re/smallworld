from ... import platforms, state
from ...platforms.defs.avr8 import (
    AVR8_PROGRAM_COUNTER_REGISTER,
    AVR8_REGISTER_PAIRS,
    AVR8_STACK_POINTER_REGISTER,
    AVR8_STATUS_REGISTER,
    avr8_register_halves,
)
from . import cpu


class AVR8(cpu.CPU):
    """CPU state for the classic Atmel (Microchip) AVR8.

    pc is a byte address, twice the word address the hardware holds; sp
    is a data address, which SmallWorld's flat map puts at
    ``AVR8_DATA_BASE + sp``.

    The general registers are held in pairs, low byte first - r1r0 to
    r25r24, then the pointer registers x, y and z - and r0-r31 are aliases
    of their halves, as are xl, xh, yl, yh, zl and zh.  r0-r31 live in data
    memory at 0x00-0x1F on the hardware, and the emulators keep them there.
    """

    platform = platforms.Platform(
        platforms.Architecture.AVR8, platforms.Byteorder.LITTLE
    )

    def __init__(self):
        super().__init__()

        for name in AVR8_REGISTER_PAIRS:
            register = state.Register(name, 2)
            setattr(self, name, register)
            self.add(register)

        for name, (pair, offset) in avr8_register_halves().items():
            alias = state.RegisterAlias(name, getattr(self, pair), 1, offset)
            setattr(self, name, alias)
            self.add(alias)

        self.pc = state.Register(AVR8_PROGRAM_COUNTER_REGISTER, 2)
        self.add(self.pc)

        self.sp = state.Register(AVR8_STACK_POINTER_REGISTER, 2)
        self.add(self.sp)
        self.spl = state.RegisterAlias("spl", self.sp, 1, 0)
        self.add(self.spl)
        self.sph = state.RegisterAlias("sph", self.sp, 1, 1)
        self.add(self.sph)

        self.sreg = state.Register(AVR8_STATUS_REGISTER, 1)
        self.add(self.sreg)
