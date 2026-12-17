import typing

import angr
import claripy
from angr.engines.pcode.lifter import IRSB_MAX_SIZE
from angr.errors import AngrError
from angr.utils.constants import DEFAULT_STATEMENT

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.avr8 import (
    AVR8_ADDRESS_SPACES,
    AVR8_DATA_BASE,
    AVR8_POINTER_REGISTERS,
    AVR8_REGISTER_FILE,
    AVR8_REGISTER_MEMORY,
    AVR8_REGISTER_PAIRS,
    AVR8_SREG,
    AVR8_SREG_FLAGS,
    AVR8_STATUS_REGISTER,
    avr8_initialize_state,
    avr8_register_halves,
    avr8_return_address,
)
from .machdef import _LIFT_PCODE, GhidraMachineDef
from .pcode_spaces import FlatSpacesPcodeEngine

# The flat map runs past 64 KiB, to data memory at 0x800000, so angr's
# addresses must be wider than the AVR's 16-bit pointers.
_FLAT_BITS = 32

# Program memory is addressed in 2-byte words, and SmallWorld's code
# addresses are bytes.
_CODE_UNIT = 2

# Userops the engine steps over: sleep waits for an interrupt and wdr resets
# the watchdog, neither of which SmallWorld models; break stops for an on-chip
# debugger, which is not there; spm's store_program_mem is self-programming,
# which SmallWorld doesn't model either, so spm leaves flash as it is.
_NOP_USEROPS = frozenset({"sleep", "watchdog_reset", "break", "store_program_mem"})

# The general registers, and their halves, by name: where each lies in data
# memory, and its size.
_REGISTERS_IN_MEMORY: typing.Dict[str, typing.Tuple[int, int]] = {
    **{name: (first, 2) for name, first in AVR8_REGISTER_PAIRS.items()},
    **{
        name: (AVR8_REGISTER_PAIRS[pair] + offset, 1)
        for name, (pair, offset) in avr8_register_halves().items()
    },
}


class AVR8EnginePcode(FlatSpacesPcodeEngine):
    """SmallWorld's p-code engine, with the AVR8's address spaces on a flat map.

    The language holds the target of an indirect jump, call or return as a
    word address, which this engine turns into the byte address SmallWorld's
    code addresses are; its direct branches already name byte addresses.
    """

    address_spaces = AVR8_ADDRESS_SPACES
    space_units = {"code": _CODE_UNIT}
    register_memory = AVR8_REGISTER_MEMORY
    flat_bits = _FLAT_BITS

    def lift_pcode(self, *args, **kwargs):
        # A skip instruction branches to inst_next2, so pypcode decodes the
        # instruction after it too, and fails the whole block - angr makes it
        # an empty Ijk_NoDecode block - when that instruction runs past the
        # bytes the block is lifted from.  The skip instruction is then
        # within their last 4 bytes, so end the block 2 bytes sooner, and
        # again, until it ends before the skip instruction; the next block
        # starts at it, with room to decode both.
        irsb = super().lift_pcode(*args, **kwargs)
        bound = _LIFT_PCODE.bind(self, *args, **kwargs)
        insn_bytes = bound.arguments.get("insn_bytes")
        size = bound.arguments.get("size")
        if insn_bytes is not None:
            limit = len(insn_bytes)
        elif size is None:
            limit = IRSB_MAX_SIZE
        else:
            limit = min(size, IRSB_MAX_SIZE)
        for _ in range(2):
            if irsb.size or irsb.jumpkind != "Ijk_NoDecode" or limit <= 2:
                break
            limit -= 2
            if insn_bytes is not None:
                bound.arguments["insn_bytes"] = insn_bytes[:limit]
            else:
                bound.arguments["size"] = limit
            retry = super().lift_pcode(*bound.args[1:], **bound.kwargs)
            if retry.size:
                return retry
        return irsb

    def _indirect_target(self):
        op = self._current_op
        assert op is not None
        target = self._get_value(op.inputs[0])
        return target.zero_extend(_FLAT_BITS - target.size()) * _CODE_UNIT

    def _jump_indirect(self, jumpkind: str) -> None:
        # As angr's own indirect branches do, with the target in bytes.
        assert self.successors is not None
        self.successors.add_successor(
            self.state,
            self._indirect_target(),
            self.state.scratch.guard,
            jumpkind,
            exit_stmt_idx=DEFAULT_STATEMENT,
            exit_ins_addr=self.state.scratch.ins_addr,
        )
        self.state.scratch.exit_handled = True  # type: ignore[attr-defined]

    def _execute_ret(self) -> None:
        self._jump_indirect("Ijk_Ret")

    def _execute_branchind(self) -> None:
        self._jump_indirect("Ijk_Boring")

    def _execute_callind(self) -> None:
        self._jump_indirect("Ijk_Call")

    def _execute_callother(self) -> None:
        op = self._current_op
        assert op is not None
        name = op.inputs[0].getUserDefinedOpName()
        if name not in _NOP_USEROPS:
            raise AngrError(f"Undefined user op {name}")


class AVR8MachineDef(GhidraMachineDef):
    arch = Architecture.AVR8
    byteorder = Byteorder.LITTLE
    pcode_language = "avr8:LE:16:default"
    angr_engine = AVR8EnginePcode

    # The general registers and sreg are synthesized; see below.  They are
    # listed under the names archinfo gives them, which nothing reads.
    _registers = {
        "pc": "pc",
        "sp": "sp",
        "spl": "spl",
        "sph": "sph",
        **{name: name for name in AVR8_REGISTER_PAIRS},
        **{
            name: (
                f"{pair}{'lo' if offset == 0 else 'hi'}"
                if pair in AVR8_POINTER_REGISTERS
                else name
            )
            for name, (pair, offset) in avr8_register_halves().items()
        },
        AVR8_STATUS_REGISTER: "sreg",
    }

    # The general registers live in data memory, and SREG's flags in
    # registers of their own; the language sets SREG itself only for `in`
    # and `out`.
    synthesized_registers = frozenset({*_REGISTERS_IN_MEMORY, AVR8_STATUS_REGISTER})
    labeled_synthesized_registers = synthesized_registers

    # The general registers' bytes in data memory; memory may not be written
    # over them.
    register_file = (AVR8_REGISTER_FILE,)

    def read_synthesized(self, state: angr.SimState, name: str) -> claripy.ast.bv.BV:
        if name == AVR8_STATUS_REGISTER:
            sreg = claripy.BVV(0, 8)
            for bit, flag in enumerate(AVR8_SREG_FLAGS):
                value = getattr(state.regs, f"{flag}flg")
                sreg |= claripy.If(
                    value != 0, claripy.BVV(1 << bit, 8), claripy.BVV(0, 8)
                )
            return sreg
        if name not in _REGISTERS_IN_MEMORY:
            raise exceptions.UnsupportedRegisterError(f"No {name} for {self.arch}")
        offset, size = _REGISTERS_IN_MEMORY[name]
        return typing.cast(
            claripy.ast.bv.BV,
            state.memory.load(
                AVR8_DATA_BASE + offset,
                size,
                endness=self.angr_arch.memory_endness,
                inspect=False,
                disable_actions=True,
            ),
        )

    def write_synthesized(
        self, state: angr.SimState, name: str, value: claripy.ast.bv.BV
    ) -> None:
        if name == AVR8_STATUS_REGISTER:
            for bit, flag in enumerate(AVR8_SREG_FLAGS):
                setattr(state.regs, f"{flag}flg", value[bit].zero_extend(7))
            address, size = AVR8_DATA_BASE + AVR8_SREG, 1
        elif name in _REGISTERS_IN_MEMORY:
            offset, size = _REGISTERS_IN_MEMORY[name]
            address = AVR8_DATA_BASE + offset
        else:
            raise exceptions.UnsupportedRegisterError(f"No {name} for {self.arch}")
        state.memory.store(
            address,
            value,
            size=size,
            endness=self.angr_arch.memory_endness,
            inspect=False,
            disable_actions=True,
        )

    def initialize_state(self, emulator: typing.Any) -> None:
        avr8_initialize_state(emulator)

    def function_return_address(self, emulator: typing.Any) -> typing.Optional[int]:
        # The return address is a word address on the stack, high byte first,
        # which no angr calling convention can describe.
        return avr8_return_address(emulator, pop=True)

    def __init__(self):
        super().__init__()
        # angr sizes memory addresses by the architecture's bit width, which
        # the AVR's 16-bit pointers would make too narrow for the flat map.
        self._angr_arch.bits = _FLAT_BITS


__all__ = ["AVR8MachineDef"]
