import typing

import angr
import claripy

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import (
    TRICORE_CONTEXT_REGISTERS,
    TRICORE_CSA_LINK_MASK,
    TRICORE_INTEGER_ARGUMENT_REGISTERS,
    TRICORE_PCXI_UL,
    TRICORE_POINTER_ARGUMENT_REGISTERS,
    TRICORE_PROGRAM_COUNTER_REGISTER,
    TRICORE_PSW_KEPT_BY_RET,
    TRICORE_REGISTER_ALIASES,
    TRICORE_RETURN_ADDRESS_REGISTER,
    TRICORE_RETURN_VALUE_REGISTER,
    TRICORE_STATUS_REGISTER,
    TRICORE_UPPER_CONTEXT,
    tricore_csa_address,
)
from .machdef import GhidraMachineDef, PcodeEngine
from .pcode_rewrite import pcode_arch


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
            _save_upper_context(self.state, self.state.scratch.ins_addr)
        elif name == "restoreCallerState":
            _restore_upper_context(self.state, self.state.scratch.ins_addr)
        else:
            super()._execute_callother()


def _concrete_link(
    state: angr.SimState, name: str, pc: int, mask: int = TRICORE_CSA_LINK_MASK
) -> int:
    # Only the link (and, for PCXI, the UL bit) must be concrete; PCXI's
    # priority and interrupt-enable bits come from ICR, which may not be.
    values = state.solver.eval_upto(getattr(state.regs, name) & mask, 2)
    if len(values) != 1:
        raise exceptions.EmulationExecFailure(
            f"TriCore {name} is not set; set up a context save area "
            "(TriCoreContextSaveArea) for code that calls functions",
            pc,
        )
    return values[0]


def _concrete_if_possible(
    state: angr.SimState, value: claripy.ast.BV
) -> claripy.ast.BV:
    values = state.solver.eval_upto(value, 2)
    return claripy.BVV(values[0], 32) if len(values) == 1 else value


def _save_upper_context(state: angr.SimState, pc: int) -> None:
    fcx = _concrete_link(state, "fcx", pc)
    if not fcx & TRICORE_CSA_LINK_MASK:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore free context list underflow: FCX is zero", pc
        )
    address = tricore_csa_address(fcx)
    new_fcx = state.memory.load(address, 4, endness="Iend_LE")
    for i, name in enumerate(TRICORE_UPPER_CONTEXT):
        state.memory.store(
            address + 4 * i, getattr(state.regs, name), endness="Iend_LE"
        )

    # PCXI links the saved block, and records the interrupted priority
    # (ICR.CCPN) and interrupt enable (ICR.IE).
    icr = state.regs.icr
    state.regs.pcxi = (
        ((icr & 0xFF) << 22)
        | (((icr >> 15) & 1) << 21)
        | TRICORE_PCXI_UL
        | (fcx & TRICORE_CSA_LINK_MASK)
    )
    # FCX's bits above the link read as zero.
    state.regs.fcx = _concrete_if_possible(state, new_fcx & TRICORE_CSA_LINK_MASK)

    lcx = state.solver.eval_upto(state.regs.lcx & TRICORE_CSA_LINK_MASK, 2)
    if lcx == [fcx]:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore free context list depleted: FCX reached LCX", pc
        )


def _restore_upper_context(state: angr.SimState, pc: int) -> None:
    pcxi = _concrete_link(state, "pcxi", pc, TRICORE_CSA_LINK_MASK | TRICORE_PCXI_UL)
    if not pcxi & TRICORE_CSA_LINK_MASK:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore context list underflow: PCXI is zero", pc
        )
    if not pcxi & TRICORE_PCXI_UL:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore context type error: PCXI names a lower context", pc
        )
    address = tricore_csa_address(pcxi)
    saved = [
        state.memory.load(address + 4 * i, 4, endness="Iend_LE")
        for i in range(len(TRICORE_UPPER_CONTEXT))
    ]
    state.memory.store(address, state.regs.fcx, endness="Iend_LE")
    state.regs.fcx = claripy.BVV(pcxi & TRICORE_CSA_LINK_MASK, 32)

    for name, value in zip(TRICORE_UPPER_CONTEXT, saved):
        if name == "psw":
            psw = state.regs.psw
            value = (value & ~TRICORE_PSW_KEPT_BY_RET) | (psw & TRICORE_PSW_KEPT_BY_RET)
        setattr(state.regs, name, value)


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

    def function_return_address(self, emulator: typing.Any) -> typing.Optional[int]:
        # Return as `ret` does: to A11, restoring the caller's upper context
        # from the CSA. angr's calling convention would only jump to A11.
        state = emulator.state
        ret = state.solver.eval_upto(state.regs.a11 & ~1, 2)
        if len(ret) != 1:
            raise exceptions.EmulationExecFailure(
                "TriCore return address (a11) is symbolic", state.addr
            )
        _restore_upper_context(state, state.addr)
        return ret[0]


class SimCCTriCore(angr.calling_conventions.SimCC):
    ARG_REGS = list(
        TRICORE_INTEGER_ARGUMENT_REGISTERS + TRICORE_POINTER_ARGUMENT_REGISTERS
    )
    FP_ARG_REGS: typing.List[str] = []
    RETURN_VAL = angr.calling_conventions.SimRegArg(TRICORE_RETURN_VALUE_REGISTER, 4)
    RETURN_ADDR = angr.calling_conventions.SimRegArg(TRICORE_RETURN_ADDRESS_REGISTER, 4)
    ARCH = pcode_arch("tricore:LE:32:default")  # type: ignore


angr.calling_conventions.register_default_cc("tricore:LE:32:default", SimCCTriCore)
