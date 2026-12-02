import typing

import angr
import claripy

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import (
    TRICORE_CONTEXT_REGISTERS,
    TRICORE_INTEGER_ARGUMENT_REGISTERS,
    TRICORE_POINTER_ARGUMENT_REGISTERS,
    TRICORE_PROGRAM_COUNTER_REGISTER,
    TRICORE_REGISTER_ALIASES,
    TRICORE_RETURN_ADDRESS_REGISTER,
    TRICORE_RETURN_VALUE_REGISTER,
    TRICORE_STATUS_REGISTER,
)
from .machdef import GhidraMachineDef, PcodeEngine
from .pcode_rewrite import pcode_arch

# The upper context, in the order `call` stores it to a context save area
# block.
_UPPER_CONTEXT = (
    "pcxi",
    "psw",
    "a10",
    "a11",
    "d8",
    "d9",
    "d10",
    "d11",
    "a12",
    "a13",
    "a14",
    "a15",
    "d12",
    "d13",
    "d14",
    "d15",
)

# A context link (FCX, LCX and PCXI's low bits) holds a block's address
# bits 31:28 in bits 19:16 and its bits 21:6 in bits 15:0.
_LINK_MASK = 0xFFFFF

# PCXI's upper-context bit, for TriCore 1.6. `ret` traps if it's clear.
_PCXI_UL = 1 << 20

# `ret` keeps PSW bits 25:24 rather than restore them.
_PSW_KEPT_BY_RET = 0x03000000


def _block_address(link: int) -> int:
    return ((link & 0xF0000) << 12) | ((link & 0xFFFF) << 6)


class TriCoreEnginePcode(PcodeEngine):
    """SmallWorld's p-code engine, plus TriCore's `saveCallerState` and
    `restoreCallerState` user ops.

    Sleigh lowers the context save in `call` (and `calla` and `calli`) to
    `saveCallerState`, and the restore in `ret` and `rfe` to
    `restoreCallerState`, and leaves both to the emulator. They are evaluated
    here as the TriCore 1.6 architecture manual describes: `call` stores the
    upper context to the context save area block that FCX names, links it
    from PCXI and takes the block off the free list; `ret` reloads it and
    puts the block back. The traps for an empty free list (FCX zero), a
    depleted one (the block LCX names) and a return with no saved context
    (PCXI zero) raise instead of vectoring through BTV. The call depth
    counter in PSW is not kept.
    """

    def _execute_callother(self) -> None:
        op = self._current_op
        assert op is not None
        name = op.inputs[0].getUserDefinedOpName()
        if name == "saveCallerState":
            self._save_upper_context()
        elif name == "restoreCallerState":
            self._restore_upper_context()
        else:
            super()._execute_callother()

    def _pc(self) -> int:
        return self.state.scratch.ins_addr

    def _register(self, name: str) -> claripy.ast.BV:
        return getattr(self.state.regs, name)

    def _concrete_link(self, name: str, mask: int = _LINK_MASK) -> int:
        # Only the link (and, for PCXI, the UL bit) must be concrete; PCXI's
        # priority and interrupt-enable bits come from ICR, which may not be.
        values = self.state.solver.eval_upto(self._register(name) & mask, 2)
        if len(values) != 1:
            raise exceptions.EmulationExecFailure(
                f"TriCore {name} is not set; set up a context save area "
                "(TriCoreContextSaveArea) for code that calls functions",
                self._pc(),
            )
        return values[0]

    def _concrete_if_possible(self, value: claripy.ast.BV) -> claripy.ast.BV:
        values = self.state.solver.eval_upto(value, 2)
        return claripy.BVV(values[0], 32) if len(values) == 1 else value

    def _save_upper_context(self) -> None:
        fcx = self._concrete_link("fcx")
        if not fcx & _LINK_MASK:
            raise exceptions.EmulationExecExceptionFailure(
                "TriCore free context list underflow: FCX is zero", self._pc()
            )
        address = _block_address(fcx)
        new_fcx = self.state.memory.load(address, 4, endness="Iend_LE")
        for i, name in enumerate(_UPPER_CONTEXT):
            self.state.memory.store(
                address + 4 * i, self._register(name), endness="Iend_LE"
            )

        # PCXI links the saved block, and records the interrupted priority
        # (ICR.CCPN) and interrupt enable (ICR.IE).
        icr = self._register("icr")
        self.state.regs.pcxi = (
            ((icr & 0xFF) << 22)
            | (((icr >> 15) & 1) << 21)
            | _PCXI_UL
            | (fcx & _LINK_MASK)
        )
        # FCX's bits above the link read as zero.
        self.state.regs.fcx = self._concrete_if_possible(new_fcx & _LINK_MASK)

        lcx = self.state.solver.eval_upto(self._register("lcx") & _LINK_MASK, 2)
        if lcx == [fcx]:
            raise exceptions.EmulationExecExceptionFailure(
                "TriCore free context list depleted: FCX reached LCX", self._pc()
            )

    def _restore_upper_context(self) -> None:
        pcxi = self._concrete_link("pcxi", _LINK_MASK | _PCXI_UL)
        if not pcxi & _LINK_MASK:
            raise exceptions.EmulationExecExceptionFailure(
                "TriCore context list underflow: PCXI is zero", self._pc()
            )
        if not pcxi & _PCXI_UL:
            raise exceptions.EmulationExecExceptionFailure(
                "TriCore context type error: PCXI names a lower context",
                self._pc(),
            )
        address = _block_address(pcxi)
        saved = [
            self.state.memory.load(address + 4 * i, 4, endness="Iend_LE")
            for i in range(len(_UPPER_CONTEXT))
        ]
        self.state.memory.store(address, self._register("fcx"), endness="Iend_LE")
        self.state.regs.fcx = claripy.BVV(pcxi & _LINK_MASK, 32)

        for name, value in zip(_UPPER_CONTEXT, saved):
            if name == "psw":
                psw = self._register("psw")
                value = (value & ~_PSW_KEPT_BY_RET) | (psw & _PSW_KEPT_BY_RET)
            setattr(self.state.regs, name, value)


class TriCoreMachineDef(GhidraMachineDef):
    arch = Architecture.TRICORE
    byteorder = Byteorder.LITTLE
    pcode_language = "tricore:LE:32:default"
    angr_engine = TriCoreEnginePcode
    _registers = {
        **{f"a{i}": f"a{i}" for i in range(0, 16)},
        **{f"d{i}": f"d{i}" for i in range(0, 16)},
        **TRICORE_REGISTER_ALIASES,
        TRICORE_PROGRAM_COUNTER_REGISTER: TRICORE_PROGRAM_COUNTER_REGISTER,
        TRICORE_STATUS_REGISTER: TRICORE_STATUS_REGISTER,
        **{name: name for name in TRICORE_CONTEXT_REGISTERS},
    }


class SimCCTriCore(angr.calling_conventions.SimCC):
    ARG_REGS = list(
        TRICORE_INTEGER_ARGUMENT_REGISTERS + TRICORE_POINTER_ARGUMENT_REGISTERS
    )
    FP_ARG_REGS: typing.List[str] = []
    RETURN_VAL = angr.calling_conventions.SimRegArg(TRICORE_RETURN_VALUE_REGISTER, 4)
    RETURN_ADDR = angr.calling_conventions.SimRegArg(TRICORE_RETURN_ADDRESS_REGISTER, 4)
    ARCH = pcode_arch("tricore:LE:32:default")  # type: ignore


angr.calling_conventions.register_default_cc("tricore:LE:32:default", SimCCTriCore)
