import typing

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.xtensa import (
    XtensaESP32,
    XtensaESP8266,
    XtensaIllegalInstruction,
    xtensa_entry_fields,
    xtensa_exchange_special,
    xtensa_instruction_length,
    xtensa_is_loop_instruction,
    xtensa_loop_back,
    xtensa_read_special,
    xtensa_read_user,
    xtensa_rsil,
    xtensa_rsr_fields,
    xtensa_rur_fields,
    xtensa_sleigh_register,
    xtensa_window_entry,
    xtensa_window_return,
    xtensa_write_special,
    xtensa_write_user,
)
from .machdef import GhidraMachineDef, Userop

_M32 = 0xFFFFFFFF


class _Access:
    """`XtensaAccess` for the Ghidra emulator."""

    def __init__(self, emulator):
        self.emulator = emulator
        self.platform_def = emulator.platdef

    def has(self, name: str) -> bool:
        return name in self.emulator.platdef.registers

    def read(self, name: str) -> int:
        return self.emulator.read_register_content(name)

    def write(self, name: str, value: int) -> None:
        self.emulator.write_register_content(name, value)

    def load(self, address: int) -> int:
        data = self.emulator.read_memory_content(address & _M32, 4)
        return int.from_bytes(data, "little")

    def store(self, address: int, value: int) -> None:
        self.emulator.write_memory_content(
            address & _M32, (value & _M32).to_bytes(4, "little")
        )

    def concrete(self, value: int, what: str) -> int:
        return value


class _Moved:
    """A register's or memory word's value that mentions a label, which the
    Xtensa helpers can only move: :class:`_SymbolicAccess` writes it back
    unchanged, concrete and symbolic. They compute only with values that
    must be concrete, such as the stack pointer a window spills below."""

    def __init__(self, raw):
        self.raw = raw

    def _refuse(self, *args):
        raise exceptions.SymbolicValueError(
            "Xtensa's Python can move this symbolic value, not compute with it"
        )

    __add__ = __radd__ = __sub__ = __rsub__ = _refuse
    __and__ = __rand__ = __or__ = __ror__ = __rshift__ = __lshift__ = _refuse


class _SymbolicAccess(_Access):
    """`XtensaAccess` for the symbolic Ghidra emulator: a value that mentions
    a label moves whole, through the emulator's raw values."""

    def read(self, name: str):
        try:
            return super().read(name)
        except exceptions.SymbolicValueError:
            return _Moved(self.emulator.read_register_raw(name))

    def write(self, name: str, value) -> None:
        if isinstance(value, _Moved):
            self.emulator.write_register_raw(name, value.raw)
        else:
            super().write(name, value)

    def load(self, address: int):
        try:
            return super().load(address)
        except exceptions.SymbolicValueError:
            return _Moved(self.emulator.read_memory_raw(address & _M32, 4))

    def store(self, address: int, value) -> None:
        if isinstance(value, _Moved):
            self.emulator.write_memory_raw(address & _M32, value.raw)
        else:
            super().store(address, value)

    def concrete(self, value, what: str) -> int:
        if isinstance(value, _Moved):
            raise exceptions.SymbolicValueError(f"{what} is symbolic")
        return value


def _access(emulator) -> _Access:
    if hasattr(emulator, "read_register_raw"):
        return _SymbolicAccess(emulator)
    return _Access(emulator)


def _instruction(emulator) -> int:
    return int.from_bytes(emulator.current_instruction_bytes(), "little")


def _illegal(emulator, error: XtensaIllegalInstruction):
    pc = emulator.read_register_content("pc")
    return exceptions.EmulationExecInvalidFailure(str(error), pc, None)


def _userop(function) -> Userop:
    def userop(emulator, mnemonic: str, args: typing.Sequence[int]):
        try:
            result = function(_access(emulator), _instruction(emulator), args)
        except XtensaIllegalInstruction as e:
            raise _illegal(emulator, e) from e
        if isinstance(result, _Moved):
            # A userop's result goes to the p-code as a number.
            raise exceptions.SymbolicValueError(
                f"{mnemonic} reads a symbolic register, which this emulator's "
                "userops can't return"
            )
        return result

    return userop


@_userop
def _rsr(access, instruction, args):
    return xtensa_read_special(access, xtensa_rsr_fields(instruction)[0])


@_userop
def _wsr(access, instruction, args):
    xtensa_write_special(access, xtensa_rsr_fields(instruction)[0], args[-1])


@_userop
def _xsr(access, instruction, args):
    number = xtensa_rsr_fields(instruction)[0]
    return xtensa_exchange_special(access, number, args[-1])


@_userop
def _rur(access, instruction, args):
    return xtensa_read_user(access, xtensa_rur_fields(instruction)[0])


@_userop
def _wur(access, instruction, args):
    xtensa_write_user(access, xtensa_rsr_fields(instruction)[0], args[-1])


@_userop
def _rsil(access, instruction, args):
    return xtensa_rsil(access, args[0])


@_userop
def _rotate_window(access, instruction, args):
    # ENTRY's rotation; ENTRY then sets the callee's stack pointer itself.
    xtensa_entry_fields(instruction)
    xtensa_window_entry(access, args[0])


@_userop
def _restore_window(access, instruction, args):
    # RETW's rotation; RETW has already read where it returns to.
    xtensa_window_return(access)


def _ill(emulator, mnemonic: str, args: typing.Sequence[int]):
    # ILL and ILL.N: an IllegalInstructionCause exception.
    pc = emulator.read_register_content("pc")
    raise exceptions.EmulationExecInvalidFailure(
        f"{mnemonic} at {pc:#x} is an illegal instruction", pc, None
    )


# Instructions that take an exception or wait for an interrupt, which
# SmallWorld doesn't emulate; nor do the Ghidra emulators hook syscalls.
_TRAPS = {
    "break": "takes a debug exception",
    "syscall": "takes a syscall exception",
    "waiti": "waits for an interrupt",
}


def _trap(emulator, mnemonic: str, args: typing.Sequence[int]):
    pc = emulator.read_register_content("pc")
    # BREAK and BREAK.N both call breakpoint.
    what = _TRAPS[mnemonic.lower().split(".")[0]]
    raise exceptions.EmulationExecExceptionFailure(
        f"{mnemonic} at {pc:#x} {what}, which isn't emulated", pc
    )


class XTensaMachineDef(GhidraMachineDef):
    arch = Architecture.XTENSA
    _registers: typing.Dict[str, typing.Optional[str]] = {}
    _registers |= {f"a{i}": f"a{i}" for i in range(0, 16)}
    _registers |= {"pc": "pc", "sar": "SAR", "sp": "a1"}

    # Barriers, cache and TLB operations, and external-register writes, which
    # change nothing SmallWorld models; and the register-window swaps that CALL4/8/12 wrap around the
    # call for Ghidra's decompiler, which the window rotation at ENTRY and
    # RETW replaces.
    nop_userops = frozenset(
        {
            "memw",
            "extw",
            "excw",
            "isync",
            "dsync",
            "esync",
            "rsync",
            "dhi",
            "dhu",
            "dhwb",
            "dhwbi",
            "dii",
            "diu",
            "diwb",
            "diwbi",
            "dpfl",
            "dpfr",
            "dpfro",
            "dpfw",
            "dpfwo",
            "ihi",
            "ihu",
            "iii",
            "iiu",
            "ipf",
            "ipfl",
            "idtlb",
            "iitlb",
            "wdtlb",
            "witlb",
            "wer",
            "simcall",
            "swap4",
            "swap8",
            "swap12",
            "restore4",
            "restore8",
            "restore12",
        }
    )

    userops: typing.Mapping[str, Userop] = {
        "rsr": _rsr,
        "wsr": _wsr,
        "xsr": _xsr,
        "rur": _rur,
        "wur": _wur,
        "rsil": _rsil,
        "rotateRegWindow": _rotate_window,
        "restoreRegWindow": _restore_window,
        "ill": _ill,
        "breakpoint": _trap,
        "syscall": _trap,
        "waiti": _trap,
    }


class XTensaELMachineDef(XTensaMachineDef):
    byteorder = Byteorder.LITTLE


class XTensaBEMachineDef(XTensaMachineDef):
    byteorder = Byteorder.BIG


class XTensaESP8266MachineDef(XTensaELMachineDef):
    arch = Architecture.XTENSA_ESP8266
    _registers = {
        **XTensaMachineDef._registers,
        **{
            name: xtensa_sleigh_register(name)
            for name in XtensaESP8266.option_registers
        },
    }


class XTensaESP32MachineDef(XTensaELMachineDef):
    arch = Architecture.XTENSA_ESP32
    _registers = {
        **XTensaMachineDef._registers,
        **{name: xtensa_sleigh_register(name) for name in XtensaESP32.option_registers},
    }

    def after_instruction(self, emulator, address: int, fell_through: bool) -> None:
        """Close a zero-overhead loop, as the instruction that just ran
        reaches its end.

        Ghidra's language loops back through the SLEIGH context that LOOP
        sets at LEND, which its emulator doesn't keep; see
        :func:`xtensa_loop_back`. Doing it here, rather than before the
        next instruction, means the emulator never stops at LEND, an exit
        point or past a bound, while the loop still has iterations to run.
        """
        if not fell_through:
            # A branch to LEND leaves the loop.
            return
        data = emulator.read_memory_content(address, 2)
        end = address + xtensa_instruction_length(data[0])
        pc = emulator.read_register("pc")
        if pc != end:
            return
        exception_mode = bool(emulator.read_register("ps") & 0x10)
        target = xtensa_loop_back(
            _access(emulator),
            pc,
            end,
            xtensa_is_loop_instruction(data),
            exception_mode,
        )
        if target is not None:
            emulator.write_register("pc", target)
