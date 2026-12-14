import functools
import logging
import typing

import angr
import claripy
import pypcode

from .... import exceptions
from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import (
    TRICORE_CONTEXT_REGISTERS,
    TRICORE_CONTEXT_TRAPS,
    TRICORE_CONTEXT_FIRST_LOADED,
    TRICORE_CSA_LINK_MASK,
    TRICORE_INTEGER_ARGUMENT_REGISTERS,
    TRICORE_LOWER_CONTEXT,
    TRICORE_NOP_USEROPS,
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
from .pcode_rewrite import lift_for_rewrite, pcode_arch, rewrite_as_syscall

logger = logging.getLogger(__name__)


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

    It also runs the sleigh's other user ops that emulation can follow:
    synchronization and cache maintenance do nothing; `crc32`, `bmerge`,
    `bsplit` and the explicit context loads and stores (`ldlcx`, `lducx`,
    `stlcx` and `stucx`) are evaluated; and `trapv`, `trapsv`, `debug` and
    `wait` raise if they trap, since nothing here handles a trap, as does
    `context_trap`, which SmallWorld's language patch adds for the context
    management traps of `svlcx`, `rslcx` and `bisr`. `syscall` never gets
    here; `TriCoreMachineDef` ends the block with it.
    """

    def _execute_callother(self) -> None:
        op = self._current_op
        assert op is not None
        name = op.inputs[0].getUserDefinedOpName()
        pc = self.state.scratch.ins_addr
        if name == "saveCallerState":
            _save_upper_context(self.state, pc)
        elif name == "restoreCallerState":
            _restore_upper_context(self.state, pc)
        elif name in TRICORE_NOP_USEROPS:
            pass
        elif name == "crc32":
            assert op.output is not None
            initial = self._get_value(op.inputs[1])
            data = self._get_value(op.inputs[2])
            self._set_value(op.output, _crc32(initial, data))
        elif name == "bmerge":
            # Bit 2i of the result is bit i of the second operand, and bit
            # 2i+1 is bit i of the first.
            a = self._get_value(op.inputs[2])
            b = self._get_value(op.inputs[3])
            bits = [bit for i in range(15, -1, -1) for bit in (a[i], b[i])]
            self._set_value(op.inputs[1], claripy.Concat(*bits))
        elif name == "bsplit":
            # The even bits go to the low register, and the odd to the high.
            a = self._get_value(op.inputs[2])
            odd = claripy.Concat(*[a[i] for i in range(31, 0, -2)])
            even = claripy.Concat(*[a[i] for i in range(30, -1, -2)])
            zero = claripy.BVV(0, 16)
            self._set_value(op.inputs[1], claripy.Concat(zero, odd, zero, even))
        elif name in _CONTEXT_STORES:
            address = self._get_value(op.inputs[1])
            for i, register in enumerate(_CONTEXT_STORES[name]):
                self.state.memory.store(
                    address + 4 * i,
                    getattr(self.state.regs, register),
                    endness="Iend_LE",
                )
        elif name in _CONTEXT_LOADS:
            address = self._get_value(op.inputs[1])
            context = _CONTEXT_LOADS[name]
            for i in range(TRICORE_CONTEXT_FIRST_LOADED, len(context)):
                value = self.state.memory.load(address + 4 * i, 4, endness="Iend_LE")
                setattr(self.state.regs, context[i], value)
        elif name in _TRAPS:
            # Sleigh skips a trap whose condition doesn't hold with a branch
            # past it, but angr's engine runs on to here regardless, on a
            # path it marks unsatisfiable.
            if name == "debug" and self.state.regs.dbgsr.symbolic:
                # `debug` traps only with debug mode enabled, in DBGSR.
                # SmallWorld doesn't expose DBGSR, so unless the program set
                # it with `mtcr`, it holds its reset value, with debug mode
                # off; angr would take it as unconstrained.
                pass
            elif self.state.solver.satisfiable():
                raise exceptions.EmulationExecExceptionFailure(_TRAPS[name], pc)
        elif name == "context_trap":
            # The trap's condition is an argument, which can only be
            # possible, not certain, if it's symbolic.
            tin = self.state.solver.eval(self._get_value(op.inputs[1]))
            condition = self._get_value(op.inputs[2])
            if self.state.solver.satisfiable(extra_constraints=[condition != 0]):
                raise exceptions.EmulationExecExceptionFailure(
                    TRICORE_CONTEXT_TRAPS[tin], pc
                )
        else:
            super()._execute_callother()


_CONTEXT_STORES = {
    "store_lower_context": TRICORE_LOWER_CONTEXT,
    "store_upper_context": TRICORE_UPPER_CONTEXT,
}
_CONTEXT_LOADS = {
    "load_lower_context": TRICORE_LOWER_CONTEXT,
    "load_upper_context": TRICORE_UPPER_CONTEXT,
}
_TRAPS = {
    "trap": "TriCore overflow trap",
    "debug": "TriCore debug event",
    "wait": "TriCore wait: nothing here will wake the processor",
}

# The reflected CRC-32 polynomial.
_CRC32_POLY = 0xEDB88320


def _crc32(initial: claripy.ast.BV, data: claripy.ast.BV) -> claripy.ast.BV:
    """CRC-32 of `data`'s bytes, most significant first, from `initial`, as
    zlib computes it."""
    crc = ~initial
    for shift in (24, 16, 8, 0):
        crc = crc ^ (claripy.LShR(data, shift) & 0xFF)
        for _ in range(8):
            shifted = claripy.LShR(crc, 1)
            crc = claripy.If(crc[0] == 1, shifted ^ _CRC32_POLY, shifted)
    return ~crc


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


# SVLCX, which the stock language leaves empty and
# nix/patches/pypcode-tricore.patch fills in.
_PATCHED_PROBE = bytes.fromhex("0d000002")


@functools.lru_cache(maxsize=None)
def _check_language(language: str) -> None:
    """Warn if pypcode's TriCore language lacks SmallWorld's fixes."""
    context = pypcode.Context(language)
    ops = context.translate(_PATCHED_PROBE, 0, max_instructions=1).ops
    if all(op.opcode == pypcode.OpCode.IMARK for op in ops):
        logger.warning(
            "pypcode's TriCore language is unpatched, so angr runs SVLCX, "
            "RSLCX, BISR, PACK, UNPACK and the floating-point conversions to "
            "and from unsigned and Q31 values as no-ops, and FTOI and FTOIZ "
            "wrongly; "
            "SmallWorld's Nix build patches it (nix/patches/pypcode-tricore.patch)"
        )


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

    def __init__(self):
        super().__init__()
        _check_language(self.pcode_language)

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

    def successors(self, state: angr.SimState, **kwargs) -> typing.Any:
        """End a block at `syscall`, as a syscall that `hook_syscall` can
        catch.

        Sleigh lowers `syscall` to the `trap` user op, which it also uses for
        `trapv` and `trapsv`; only `syscall`'s passes the trap number.
        """
        irsb = lift_for_rewrite(state, kwargs)
        imark_index = None
        for i, op in enumerate(irsb._ops):
            if op.opcode == pypcode.OpCode.IMARK:
                imark_index = i
            elif (
                op.opcode == pypcode.OpCode.CALLOTHER
                and op.inputs[0].getUserDefinedOpName() == "trap"
                and len(op.inputs) == 2
            ):
                assert imark_index is not None
                address = irsb._ops[imark_index].inputs[0].offset
                rewrite_as_syscall(irsb, imark_index + 1, address + 4)
                break
        kwargs["irsb"] = irsb
        return super().successors(state, **kwargs)


class SimCCTriCore(angr.calling_conventions.SimCC):
    ARG_REGS = list(
        TRICORE_INTEGER_ARGUMENT_REGISTERS + TRICORE_POINTER_ARGUMENT_REGISTERS
    )
    FP_ARG_REGS: typing.List[str] = []
    RETURN_VAL = angr.calling_conventions.SimRegArg(TRICORE_RETURN_VALUE_REGISTER, 4)
    RETURN_ADDR = angr.calling_conventions.SimRegArg(TRICORE_RETURN_ADDRESS_REGISTER, 4)
    ARCH = pcode_arch("tricore:LE:32:default")  # type: ignore


angr.calling_conventions.register_default_cc("tricore:LE:32:default", SimCCTriCore)


class SimCCTriCoreSyscall(angr.calling_conventions.SimCCSyscall):
    """`syscall`'s convention: its number is the instruction's immediate.

    TriCore has no system call ABI of its own, so the arguments and return
    value are those of a function call.
    """

    ARG_REGS = list(
        TRICORE_INTEGER_ARGUMENT_REGISTERS + TRICORE_POINTER_ARGUMENT_REGISTERS
    )
    FP_ARG_REGS: typing.List[str] = []
    RETURN_VAL = angr.calling_conventions.SimRegArg(TRICORE_RETURN_VALUE_REGISTER, 4)
    # As on SuperH, angr has no `ip_at_syscall` for p-code; the syscall
    # resumes at `state._ip`, which the block rewrite set past `syscall`.
    RETURN_ADDR = angr.calling_conventions.SimRegArg("ip_at_syscall", 4)
    ARCH = pcode_arch("tricore:LE:32:default")  # type: ignore

    @classmethod
    def _match(cls, arch, args, sp_data):
        return False

    @staticmethod
    def syscall_num(state):
        # `syscall` is 4 bytes, and holds its number in bits 20:12.
        insn = state.memory.load(state._ip - 4, 4, endness="Iend_LE")
        return claripy.LShR(insn, 12) & 0x1FF


angr.calling_conventions.register_syscall_cc(
    "tricore:LE:32:default", "default", SimCCTriCoreSyscall
)
