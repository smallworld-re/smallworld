import typing

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.xtensa import (
    XtensaESP32,
    XtensaESP8266,
    XtensaIllegalInstruction,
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


def _instruction(emulator) -> int:
    return int.from_bytes(emulator.current_instruction_bytes(), "little")


def _illegal(emulator, error: XtensaIllegalInstruction):
    pc = emulator.read_register_content("pc")
    return exceptions.EmulationExecInvalidFailure(str(error), pc, None)


def _userop(function) -> Userop:
    def userop(emulator, mnemonic: str, args: typing.Sequence[int]):
        try:
            return function(_Access(emulator), _instruction(emulator), args)
        except XtensaIllegalInstruction as e:
            raise _illegal(emulator, e) from e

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
    old = xtensa_read_special(access, number)
    xtensa_write_special(access, number, args[-1])
    return old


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
    xtensa_window_entry(access, args[0])


@_userop
def _restore_window(access, instruction, args):
    # RETW's rotation; RETW has already read where it returns to.
    xtensa_window_return(access)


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

    def __init__(self):
        super().__init__()
        # (address, length, is a loop instruction) of the last instruction.
        self._previous: typing.Optional[typing.Tuple[int, int, bool]] = None

    def before_instruction(self, emulator) -> None:
        """Close a zero-overhead loop.

        Ghidra's language loops back through the SLEIGH context that LOOP
        sets at LEND, which its emulator doesn't keep; see
        :func:`xtensa_loop_back`.
        """
        pc = emulator.read_register("pc")
        if self._previous is not None:
            address, length, was_loop = self._previous
            exception_mode = bool(emulator.read_register("ps") & 0x10)
            target = xtensa_loop_back(
                _Access(emulator), pc, address + length, was_loop, exception_mode
            )
            if target is not None:
                emulator.write_register("pc", target)
                pc = target
        try:
            data = emulator.read_memory_content(pc, 2)
        except Exception:
            # Unmapped; the fetch will fail.
            self._previous = None
            return
        self._previous = (
            pc,
            xtensa_instruction_length(data[0]),
            xtensa_is_loop_instruction(data),
        )
