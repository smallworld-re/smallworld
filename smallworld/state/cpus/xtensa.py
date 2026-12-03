import typing

from ... import platforms, state
from ...platforms.defs.xtensa import XtensaESP32, XtensaESP8266
from . import cpu


class XTensa(cpu.CPU):
    """CPU for XTensa's core ISA

    Like RISC-V, which shares its lineage,
    xtensa has a very small core architecture
    with a metric boatload of optional extensions.
    This CPU has only the core's registers;
    the processor models below add those of their options,
    register windows among them.
    """

    def __init__(self):
        super().__init__()
        # *** General Purpose Registers ***
        # a0 is also the default link register, but it doesn't get an alias
        self.a0 = state.Register("a0", 4)
        self.add(self.a0)
        # a1 is also the stack pointer
        self.a1 = state.Register("a1", 4)
        self.add(self.a1)
        self.sp = state.RegisterAlias("sp", self.a1, 4, 0)
        self.add(self.sp)
        self.a2 = state.Register("a2", 4)
        self.add(self.a2)
        self.a3 = state.Register("a3", 4)
        self.add(self.a3)
        self.a4 = state.Register("a4", 4)
        self.add(self.a4)
        self.a5 = state.Register("a5", 4)
        self.add(self.a5)
        self.a6 = state.Register("a6", 4)
        self.add(self.a6)
        self.a7 = state.Register("a7", 4)
        self.add(self.a7)
        self.a8 = state.Register("a8", 4)
        self.add(self.a8)
        self.a9 = state.Register("a9", 4)
        self.add(self.a9)
        self.a10 = state.Register("a10", 4)
        self.add(self.a10)
        self.a11 = state.Register("a11", 4)
        self.add(self.a11)
        self.a12 = state.Register("a12", 4)
        self.add(self.a12)
        self.a13 = state.Register("a13", 4)
        self.add(self.a13)
        self.a14 = state.Register("a14", 4)
        self.add(self.a14)
        self.a15 = state.Register("a15", 4)
        self.add(self.a15)

        # *** Program Counter ***
        self.pc = state.Register("pc", 4)
        self.add(self.pc)

        # *** Shift Amount Register ***
        # This thing is actually 6 bits.
        self.sar = state.Register("sar", 4)
        self.add(self.sar)


class XTensaEL(XTensa):
    platform = platforms.Platform(
        platforms.Architecture.XTENSA, platforms.Byteorder.LITTLE
    )


class XTensaBE(XTensa):
    platform = platforms.Platform(
        platforms.Architecture.XTENSA, platforms.Byteorder.BIG
    )


class _XTensaProcessor(XTensaEL):
    """CPU for an Xtensa processor model: the core's registers, and those
    of the options its platform definition lists."""

    _platform_def: typing.Any = None

    def __init__(self):
        super().__init__()
        for name in self._platform_def.option_registers:
            register = state.Register(name, self._platform_def.registers[name].size)
            setattr(self, name, register)
            self.add(register)
        if hasattr(self, "windowstart"):
            # The reset state: the running frame starts at window 0.
            self.windowbase.set(0)
            self.windowstart.set(1)
        if hasattr(self, "ps"):
            # Running code's PS, not the reset vector's (INTLEVEL 15 and
            # EXCM, which firmware clears early, and under which loops don't
            # loop back): no call increment, so ENTRY at the start of a
            # harness rotates by nothing, as for an outermost function.
            self.ps.set(0)
        if hasattr(self, "fcr"):
            # Round to nearest, no exceptions enabled, and no flags raised,
            # as QEMU resets them; every FP operation reads the rounding mode.
            self.fcr.set(0)
            self.fsr.set(0)
        if hasattr(self, "interrupt"):
            # Nothing is pending at reset, and no device holds a line.
            self.interrupt.set(0)
        if hasattr(self, "configid0"):
            # Hardwired; a harness may set others, as for another revision.
            self.configid0.set(self._platform_def.config_ids[0])
            self.configid1.set(self._platform_def.config_ids[1])


class XTensaESP8266(_XTensaProcessor):
    """CPU for the Espressif ESP8266."""

    _platform_def = XtensaESP8266
    platform = platforms.Platform(
        platforms.Architecture.XTENSA_ESP8266, platforms.Byteorder.LITTLE
    )


class XTensaESP32(_XTensaProcessor):
    """CPU for the Espressif ESP32."""

    _platform_def = XtensaESP32
    platform = platforms.Platform(
        platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
    )
