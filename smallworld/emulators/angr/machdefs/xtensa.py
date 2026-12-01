import math
import struct
import typing

import angr
import claripy
import pypcode
from angr.state_plugins.inspect import BP_AFTER, BP_BEFORE

from ....exceptions import (
    EmulationError,
    EmulationExecInvalidFailure,
    SymbolicValueError,
)
from ....platforms import Architecture, Byteorder
from ....platforms.defs.xtensa import (
    XTENSA_PS_CALLINC_SHIFT,
    Xtensa,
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
from .machdef import GhidraMachineDef, PcodeEngine
from .pcode_float import FloatBehaviorFactory
from .pcode_rewrite import lift_for_rewrite, rewrite_as_syscall

_M32 = 0xFFFFFFFF


class _SignedDivide(angr.engines.pcode.behavior.OpBehavior):
    # angr's INT_SDIV and INT_SREM divide unsigned: claripy's / and % are
    # unsigned. This affects every p-code language on angr; only Xtensa's
    # engine fixes it for now.
    def __init__(self, opcode, remainder: bool):
        super().__init__(opcode, False)
        self.remainder = remainder

    def evaluate_binary(self, size_out, size_in, in1, in2):
        return in1.SMod(in2) if self.remainder else in1.SDiv(in2)


class _XtensaBehaviorFactory(FloatBehaviorFactory):
    def _register_behaviors(self) -> None:
        super()._register_behaviors()
        self._behaviors[pypcode.OpCode.INT_SDIV] = _SignedDivide(
            pypcode.OpCode.INT_SDIV, False
        )
        self._behaviors[pypcode.OpCode.INT_SREM] = _SignedDivide(
            pypcode.OpCode.INT_SREM, True
        )


_XTENSA_BEHAVIORS = _XtensaBehaviorFactory()


class XtensaPcodeEngine(PcodeEngine):
    """angr's p-code engine, following branches within an instruction's
    p-code.

    Many Xtensa instructions branch within their own p-code (ABS, MOVT,
    S32C1I, the floating-point conversions). angr runs such a branch by
    starting a new block at the same instruction, part way through its
    p-code, and then asserts it never has to. This runs the branch in place
    instead, when its condition is concrete; this block loop is angr's own,
    otherwise unchanged. It also divides signed correctly; see
    `_SignedDivide`.
    """

    def handle_pcode_block(self, irsb) -> None:
        irsb.behaviors = _XTENSA_BEHAVIORS
        self.irsb = irsb
        # angr's engine keeps state on the scratch plugin it doesn't declare.
        scratch = typing.cast(typing.Any, self.state.scratch)
        scratch.exit_handled = False
        self._pcode_tmps = {}

        fallthru_addr = irsb.addr
        scratch.ins_addr = irsb.addr
        last_imark_op_idx = 0
        scratch.statement_offset = 0

        ops = irsb._ops
        op_idx = 0
        while op_idx < len(ops):
            op = ops[op_idx]
            if op.opcode == pypcode.OpCode.IMARK:
                if op_idx > 0:
                    self.state._inspect("instruction", BP_AFTER)
                last_imark_op_idx = op_idx
                for vn in op.inputs:
                    self.state._inspect("instruction", BP_BEFORE, instruction=vn.offset)
                self._pcode_tmps = {}
                scratch.ins_addr = op.inputs[0].offset
                fallthru_addr = op.inputs[-1].offset + op.inputs[-1].size
                op_idx += 1
                continue

            self._current_op = op
            self._current_op_idx = op_idx - last_imark_op_idx
            self._relative_target: typing.Optional[int] = None
            self._execute_current_op()
            self._current_op = None
            if self._relative_target is not None:
                op_idx = last_imark_op_idx + self._relative_target
            else:
                op_idx += 1

        self.state._inspect("instruction", BP_AFTER)

        if not scratch.exit_handled:
            assert self.successors is not None
            self.successors.add_successor(
                self.state,
                fallthru_addr,
                scratch.guard,
                irsb.jumpkind,
                exit_stmt_idx=angr.utils.constants.DEFAULT_STATEMENT,
                exit_ins_addr=scratch.ins_addr,
            )

    def _relative(self) -> typing.Optional[int]:
        assert self._current_op is not None
        dest = self._current_op.inputs[0]
        if dest.space.name != "const":
            return None
        offset = dest.offset
        if offset >= 1 << 63:
            offset -= 1 << 64
        return self._current_op_idx + offset

    def _execute_branch(self) -> None:
        target = self._relative()
        if target is None:
            super()._execute_branch()
        else:
            self._relative_target = target

    def _execute_cbranch(self) -> None:
        target = self._relative()
        if target is None:
            super()._execute_cbranch()
            return
        assert self._current_op is not None
        condition = self._get_value(self._current_op.inputs[1])
        if condition.symbolic:
            raise SymbolicValueError(
                f"Instruction at {typing.cast(typing.Any, self.state.scratch).ins_addr:#x} branches "
                "within its p-code on a symbolic condition"
            )
        if self.state.solver.eval(condition) != 0:
            self._relative_target = target


class _Access:
    """`XtensaAccess` for an angr state."""

    def __init__(self, state: angr.SimState, machdef: "XTensaMachineDef"):
        self.state = state
        self.machdef = machdef

    def has(self, name: str) -> bool:
        return name in self.machdef.platform_registers

    def _bits(self, name: str) -> int:
        return self.machdef.platform_registers[name] * 8

    def read(self, name: str):
        value = getattr(self.state.regs, self.machdef.angr_register(name))
        if value.size() < 32:
            value = value.zero_extend(32 - value.size())
        return value

    def write(self, name: str, value) -> None:
        bits = self._bits(name)
        if isinstance(value, int):
            value = claripy.BVV(value & ((1 << bits) - 1), bits)
        elif value.size() > bits:
            value = value[bits - 1 : 0]
        setattr(self.state.regs, self.machdef.angr_register(name), value)

    def load(self, address):
        return self.state.memory.load(address, 4, endness="Iend_LE")

    def store(self, address, value) -> None:
        if isinstance(value, int):
            value = claripy.BVV(value & _M32, 32)
        self.state.memory.store(address, value, endness="Iend_LE")

    def concrete(self, value, what: str) -> int:
        if isinstance(value, int):
            return value
        if value.symbolic:
            raise SymbolicValueError(f"{what} is symbolic")
        return self.state.solver.eval(value)


def _register(state: angr.SimState, name: str) -> claripy.ast.bv.BV:
    """A register of ``state``, by angr's name."""
    return typing.cast(claripy.ast.bv.BV, getattr(state.regs, name))


def _float(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits & _M32))[0]


def _round_even(value: float) -> int:
    # Python's round() rounds halves to even.
    return round(value)


def _to_fixed(value: float, kind: str) -> int:
    """TRUNC.S, ROUND.S or UTRUNC.S of an already-scaled value."""
    if value != value:  # NaN
        return 0x7FFFFFFF if kind != "utrunc" else _M32
    if kind == "utrunc":
        if value < 0:
            return 0x80000000
        result = int(value)
        return _M32 if result > _M32 else result
    result = _round_even(value) if kind == "round" else int(value)
    if result > 0x7FFFFFFF:
        return 0x7FFFFFFF
    if result < -0x80000000:
        return 0x80000000
    return result & _M32


def _fields(insn: int) -> typing.Dict[str, int]:
    return {
        "op0": insn & 0xF,
        "t": (insn >> 4) & 0xF,
        "s": (insn >> 8) & 0xF,
        "r": (insn >> 12) & 0xF,
        "op1": (insn >> 16) & 0xF,
        "op2": (insn >> 20) & 0xF,
    }


# A fix runs after the instruction's remaining p-code, on each successor
# state. It takes the access to that state, the instruction as an integer,
# its address and register values from before it ran.
_Fix = typing.Callable[[_Access, int, int, typing.Dict[str, typing.Any]], None]


def _fix_none(access, insn, pc, before) -> None:
    pass


def _fix_nsa(access, insn, pc, before) -> None:
    f = _fields(insn)
    value = access.concrete(access.read(f"a{f['s']}"), "nsa operand")
    if f["r"] == 0xF:  # NSAU
        result = 32 - value.bit_length()
    else:
        if value & 0x80000000:
            value = ~value & _M32
        result = 31 if value == 0 else 32 - value.bit_length() - 1
    access.write(f"a{f['t']}", result)


def _fix_reduce(access, insn, pc, before) -> None:
    # ANY4, ALL4, ANY8, ALL8.
    f = _fields(insn)
    count = 4 if f["r"] in (8, 9) else 8
    bits = [
        access.concrete(access.read(f"b{f['s'] + i}"), "Boolean register") & 1
        for i in range(count)
    ]
    result = any(bits) if f["r"] in (8, 0xA) else all(bits)
    access.write(f"b{f['t']}", int(result))


_TO_FIXED_KINDS = {8: "round", 9: "trunc", 0xE: "utrunc"}


def _fix_to_fixed(access, insn, pc, before) -> None:
    f = _fields(insn)
    value = _float(access.concrete(access.read(f"f{f['s']}"), "float operand"))
    scaled = value * (1 << f["t"])
    access.write(f"a{f['r']}", _to_fixed(scaled, _TO_FIXED_KINDS[f["op2"]]))


def _fix_mac16(access, insn, pc, before) -> None:
    # Ghidra's MAC16 multiplies stage their operands in M1 and M2; put them
    # back, unless the instruction also loads one of them.
    f = _fields(insn)
    loaded = f["r"] & 3 if f["op2"] in (0, 1, 4, 5) else None
    for m in (1, 2):
        if m != loaded:
            access.write(f"m{m}", before[f"m{m}"])


def _fix_call(access, insn, pc, before) -> None:
    # CALL4/8/12 and CALLX4/8/12 both keep the call increment in bits 5:4.
    # Ghidra's language drops bits 28 and 29 of the return address, and puts
    # PS.CALLINC in PS bits 13:12.
    callinc = (insn >> 4) & 3
    access.write(f"a{4 * callinc}", ((pc + 3) & 0x3FFFFFFF) | (callinc << 30))
    if "ps" in before:
        shift = XTENSA_PS_CALLINC_SHIFT
        access.write("ps", (before["ps"] & ~(3 << shift) & _M32) | (callinc << shift))


def _fix_entry(access, insn, pc, before) -> None:
    if "ps" not in before:
        raise XtensaIllegalInstruction("this core has no register windows")
    # CALL4/8/12 set PS.CALLINC; the rest of PS may never have been set.
    shift = XTENSA_PS_CALLINC_SHIFT
    callinc = access.concrete(before["ps"][shift + 1 : shift], "PS.CALLINC")
    frame = ((insn >> 12) & 0xFFF) * 8
    register = (insn >> 8) & 0xF
    stack_pointer = before["a1"]
    xtensa_window_entry(access, callinc)
    access.write(f"a{register}", stack_pointer - frame)


def _fix_retw(access, insn, pc, before) -> None:
    xtensa_window_return(access)


def _fix_rsr(access, insn, pc, before) -> None:
    number, at = xtensa_rsr_fields(insn)
    access.write(f"a{at}", xtensa_read_special(access, number))


def _fix_wsr(access, insn, pc, before) -> None:
    number, at = xtensa_rsr_fields(insn)
    xtensa_write_special(access, number, access.read(f"a{at}"))


def _fix_xsr(access, insn, pc, before) -> None:
    number, at = xtensa_rsr_fields(insn)
    old = xtensa_read_special(access, number)
    xtensa_write_special(access, number, access.read(f"a{at}"))
    access.write(f"a{at}", old)


def _fix_rur(access, insn, pc, before) -> None:
    number, ar = xtensa_rur_fields(insn)
    access.write(f"a{ar}", xtensa_read_user(access, number))


def _fix_rsil(access, insn, pc, before) -> None:
    f = _fields(insn)
    access.write(f"a{f['t']}", xtensa_rsil(access, f["s"]))


def _fix_l32r(access, insn, pc, before) -> None:
    # Extended L32R: the literal is at a negative offset from LITBASE.
    offset = (((insn >> 8) | 0xFFFF0000) << 2) & _M32
    base = before["litbase"] & 0xFFFFF000
    access.write(f"a{(insn >> 4) & 0xF}", access.load(base + offset))


def _fix_wur(access, insn, pc, before) -> None:
    number, at = xtensa_rsr_fields(insn)
    xtensa_write_user(access, number, access.read(f"a{at}"))


# Userops that change nothing SmallWorld models: barriers, caches and TLBs,
# and the register-window swaps CALL4/8/12 wrap around the call for Ghidra's
# decompiler, which the rotation at ENTRY and RETW replaces.
_NOP_USEROPS = frozenset(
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

# Userops that end the block with a signal or a syscall.
_TRAP_USEROPS = {
    "breakpoint": "Ijk_SigTRAP",
    "waiti": "Ijk_SigTRAP",
    "ill": "Ijk_SigILL",
    "syscall": "Ijk_Sys_syscall",
}

# Userops SmallWorld runs itself, after the rest of the instruction's p-code
# (which, for all but RETW, is nothing else), and whether the instruction's
# own p-code must be dropped.
_PYTHON_USEROPS: typing.Dict[str, typing.Tuple[_Fix, bool]] = {
    "rsr": (_fix_rsr, True),
    "wsr": (_fix_wsr, True),
    "xsr": (_fix_xsr, True),
    "rur": (_fix_rur, True),
    "wur": (_fix_wur, True),
    "rsil": (_fix_rsil, True),
    "rotateRegWindow": (_fix_entry, True),
    "restoreRegWindow": (_fix_retw, False),
}


def _instruction_fix(insn: int) -> typing.Optional[typing.Tuple[_Fix, bool]]:
    """The fix for an instruction pypcode's Xtensa language gets wrong, and
    whether its p-code must be dropped; or None.

    These are the instructions nix/patches/ghidra-xtensa.patch fixes for the
    Ghidra emulator; this angr's pypcode can't be patched.
    """
    f = _fields(insn)
    if f["op0"] == 0 and f["op1"] == 0 and f["op2"] == 4 and f["r"] in (0xE, 0xF):
        return _fix_nsa, True
    if f["op0"] == 0 and f["op1"] == 0 and f["op2"] == 0 and f["r"] in (8, 9, 0xA, 0xB):
        return _fix_reduce, True
    if f["op0"] == 0 and f["op1"] == 0xA and f["op2"] in _TO_FIXED_KINDS:
        return _fix_to_fixed, True
    if f["op0"] == 4 and not (f["op1"] == 0 and f["op2"] in (8, 9)):
        return _fix_mac16, False
    if f["op0"] == 5 and (insn >> 4) & 3:
        return _fix_call, False
    if (
        f["op0"] == 0
        and f["op1"] == 0
        and f["op2"] == 0
        and f["r"] == 0
        and f["t"] >> 2 == 3
        and f["t"] & 3
    ):
        return _fix_call, False
    return None


def _float32(value: float) -> int:
    """The bits of ``value`` rounded to single precision.

    Python computes in double precision, whose 53 bits make a rounded
    single-precision quotient or square root correctly rounded.
    """
    try:
        return struct.unpack("<I", struct.pack("<f", value))[0]
    except OverflowError:
        return 0x7F800000 if value > 0 else 0xFF800000


def _divide(dividend: float, divisor: float) -> float:
    if divisor == 0:
        if dividend == 0 or dividend != dividend:
            return math.nan
        negative = (math.copysign(1, dividend) < 0) != (math.copysign(1, divisor) < 0)
        return -math.inf if negative else math.inf
    return dividend / divisor


def _sqrt(value: float) -> float:
    return math.nan if value < 0 else math.sqrt(value)


# The ESP32's division and square root acceleration (dfpaccel), by the t
# field of op2 15, op1 10, as nix/patches/ghidra-xtensa.patch and QEMU model
# them: the toolchain's sequences get correctly rounded results, not the
# hardware's intermediate ones. None leaves the destination alone.
_DFPACCEL_FP1 = {
    0x3: "const",
    0x7: None,  # DIV0.S
    0x8: "recip0",
    0x9: None,  # SQRT0.S
    0xA: "rsqrt0",
    0xB: None,  # NEXP01.S
    0xC: "mksadj",
    0xD: "mkdadj",
    0xE: None,  # ADDEXP.S
    0xF: "addexpm",
}
_CONSTANTS = (0x00000000, 0x3F800000, 0x40000000, 0x3F000000)


def _dfpaccel(insn: int) -> typing.Optional[str]:
    """Which dfpaccel instruction ``insn`` is ("nop" for one that leaves its
    destination alone), or None; pypcode's language has none of them."""
    f = _fields(insn)
    if f["op0"] != 0 or f["op1"] != 0xA:
        return None
    if f["op2"] in (6, 7):  # MADDN.S, DIVN.S
        return "nop"
    if f["op2"] == 0xF and f["t"] in _DFPACCEL_FP1:
        return _DFPACCEL_FP1[f["t"]] or "nop"
    return None


def _fix_dfpaccel(access, insn, pc, before) -> None:
    f = _fields(insn)
    kind = _dfpaccel(insn)
    if kind == "nop":
        return
    if kind == "const":
        access.write(f"f{f['r']}", _CONSTANTS[f["s"] % len(_CONSTANTS)])
        return
    source = access.concrete(access.read(f"f{f['s']}"), "float operand")
    if kind == "addexpm":
        access.write(f"f{f['r']}", source)
        return
    value = _float(source)
    if kind == "recip0":
        result = _divide(1.0, value)
    elif kind == "rsqrt0":
        result = _divide(1.0, _sqrt(value))
    elif kind == "mksadj":
        result = _sqrt(value)
    else:  # mkdadj
        divisor = _float(access.concrete(access.read(f"f{f['r']}"), "float operand"))
        result = _divide(value, divisor)
    access.write(f"f{f['r']}", _float32(result))


def _is_muls(insn: int) -> bool:
    """Whether ``insn`` is a MAC16 multiply/subtract, MULS.*, which pypcode's
    Xtensa language doesn't have."""
    f = _fields(insn)
    return f["op0"] == 4 and f["op1"] >= 0xC and f["op2"] in (2, 3, 6, 7)


def _fix_muls(access, insn, pc, before) -> None:
    # The block ran the MULA with the same operands, which added the
    # product; subtract it instead.
    _fix_mac16(access, insn, pc, before)
    after = access.state.regs.acc
    access.state.regs.acc = before["acc"] * 2 - after


# Registers a fix needs from before its instruction ran.
_BEFORE = ("ps", "a1", "m1", "m2", "litbase")


# Angr doesn't have a syscall calling convention for xtensa.
# Remedy that situation.
class SimCCXtensaLinuxSyscall(angr.calling_conventions.SimCCSyscall):
    ARG_REGS = ["a6", "a3", "a4", "a5", "a8", "a9"]
    FP_ARG_REGS: typing.List[str] = []
    RETURN_VAL = angr.calling_conventions.SimRegArg("a2", 4)
    RETURN_ADDR = angr.calling_conventions.SimRegArg("ip_at_syscall", 4)
    ARCH = None

    @classmethod
    def _match(cls, arch, args, sp_data):
        # Never match; only occurs durring syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.a2


angr.calling_conventions.register_syscall_cc(
    "Xtensa:LE:32:default", "default", SimCCXtensaLinuxSyscall
)


def _sleigh_name(name: str) -> str:
    # angr names Ghidra's registers in lower case.
    return xtensa_sleigh_register(name).lower()


class XTensaMachineDef(GhidraMachineDef):
    arch = Architecture.XTENSA
    angr_engine = XtensaPcodeEngine

    _registers: typing.Dict[str, typing.Union[str, typing.Tuple[str, int]]] = {
        **{f"a{i}": f"a{i}" for i in range(0, 16)},
        "pc": "pc",
        "sar": "sar",
        "sp": "a1",
    }

    # The registers' sizes, by SmallWorld name.
    platform_registers: typing.Dict[str, int] = {
        name: register.size for name, register in Xtensa.registers.items()
    }

    def angr_register(self, name: str) -> str:
        return _sleigh_name(name)

    def _instruction(self, state: angr.SimState, address: int, size: int) -> int:
        data = state.memory.load(address, size)
        return int.from_bytes(state.solver.eval(data, cast_to=bytes), "little")

    def _litbase_enabled(self, state: angr.SimState) -> bool:
        if "litbase" not in self.platform_registers:
            return False
        enabled = _register(state, "litbase")[0:0]
        return not enabled.symbolic and state.solver.eval(enabled) == 1

    def _plan(self, state, irsb) -> typing.Optional[typing.Tuple[int, int, int, _Fix]]:
        """Rewrite irsb's userops, and find the first instruction that needs
        a fix.

        Returns (address, instruction, length, fix) for that instruction,
        having cut irsb down to it alone; or None.
        """
        # Writing LITBASE ends the block, so it can't change within one.
        litbase = self._litbase_enabled(state)
        i = 0
        imark = 0
        address = irsb.addr
        size = 0
        while i < len(irsb._ops):
            op = irsb._ops[i]
            if op.opcode == pypcode.OpCode.IMARK:
                imark = i
                address = op.inputs[0].offset
                size = op.inputs[0].size
                insn = self._instruction(state, address, size)
                fix = _instruction_fix(insn)
                if fix is None and litbase and insn & 0xF == 1:
                    # L32R, which pypcode's language resolves from PC alone.
                    fix = (_fix_l32r, True)
                if fix is None and xtensa_is_loop_instruction(
                    insn.to_bytes(3, "little")
                ):
                    # End the block after it, so the next lift knows the
                    # loop's end; see successors().
                    fix = (_fix_none, False)
                if fix is not None:
                    return self._isolate(irsb, imark, address, size, insn, *fix)
                i += 1
                continue
            if op.opcode != pypcode.OpCode.CALLOTHER:
                i += 1
                continue
            name = op.inputs[0].getUserDefinedOpName()
            if name in _NOP_USEROPS:
                irsb._ops.pop(i)
            elif name in _TRAP_USEROPS:
                rewrite_as_syscall(
                    irsb, imark + 1, address + size, jumpkind=_TRAP_USEROPS[name]
                )
                return None
            elif name in _PYTHON_USEROPS:
                irsb._ops.pop(i)
                insn = self._instruction(state, address, size)
                return self._isolate(
                    irsb, imark, address, size, insn, *_PYTHON_USEROPS[name]
                )
            else:
                raise EmulationError(f"Unsupported Xtensa user op {name}")
        return None

    def _isolate(self, irsb, imark, address, size, insn, fix, drop):
        """Make the instruction at irsb's op ``imark`` a block of its own."""
        if imark > 0:
            # Run what comes before it first.
            rewrite_as_syscall(irsb, imark, address, jumpkind="Ijk_Boring")
            return None
        end = 1
        while end < len(irsb._ops) and irsb._ops[end].opcode != pypcode.OpCode.IMARK:
            end += 1
        if drop:
            del irsb._ops[1:end]
            end = 1
        else:
            i = 1
            while i < end:
                op = irsb._ops[i]
                if op.opcode == pypcode.OpCode.CALLOTHER:
                    name = op.inputs[0].getUserDefinedOpName()
                    if name not in _NOP_USEROPS:
                        raise EmulationError(f"Unsupported Xtensa user op {name}")
                    irsb._ops.pop(i)
                    end -= 1
                else:
                    i += 1
        if end < len(irsb._ops):
            rewrite_as_syscall(irsb, end, address + size, jumpkind="Ijk_Boring")
        return address, insn, size, fix

    def _loop_back(self, state: angr.SimState) -> None:
        """Close a zero-overhead loop; see :func:`xtensa_loop_back`."""
        globals_map = typing.cast(typing.MutableMapping[str, typing.Any], state.globals)
        previous = globals_map.get("xtensa_previous")
        if previous is None:
            return
        if _register(state, "lend").symbolic or _register(state, "lcount").symbolic:
            # Never set: no loop is running.
            return
        # PS.EXCM is set only in exception handlers, so take it as clear
        # if the harness never set PS.
        excm = _register(state, "ps")[4:4]
        exception_mode = not excm.symbolic and state.solver.eval(excm) != 0
        pc = state.solver.eval(_register(state, "pc"))
        previous_end, previous_was_loop = previous
        target = xtensa_loop_back(
            _Access(state, self), pc, previous_end, previous_was_loop, exception_mode
        )
        if target is not None:
            state.regs.pc = claripy.BVV(target, 32)

    def _stop_at_loop_end(self, state: angr.SimState, kwargs) -> None:
        lend = _register(state, "lend")
        if not lend.symbolic:
            stops = set(kwargs.get("extra_stop_points", ()))
            stops.add(state.solver.eval(lend))
            kwargs["extra_stop_points"] = stops

    def successors(self, state: angr.SimState, **kwargs) -> typing.Any:
        has_loops = "lend" in self.platform_registers
        if has_loops:
            self._loop_back(state)
            self._stop_at_loop_end(state, kwargs)

        pc = state.solver.eval(_register(state, "pc"))
        muls = None
        if "f0" in self.platform_registers:
            insn = self._instruction(state, pc, 3)
            if _dfpaccel(insn) is not None:
                # Lift a NOP in its place, and run it in _fix_dfpaccel.
                kwargs["byte_string"] = bytes.fromhex("f02000")
                kwargs["num_inst"] = 1
                muls = (pc, insn, 3, _fix_dfpaccel)
        if "acclo" in self.platform_registers and muls is None:
            insn = self._instruction(state, pc, 3)
            if _is_muls(insn):
                # Lift the MULA with the same operands in its place; see
                # _fix_muls.
                kwargs["byte_string"] = (insn - (4 << 16)).to_bytes(3, "little")
                kwargs["num_inst"] = 1
                muls = (pc, insn, 3, _fix_muls)

        irsb = lift_for_rewrite(state, kwargs)
        planned = self._plan(state, irsb)
        if muls is not None:
            planned = muls
        before = {}
        if planned is not None:
            access = _Access(state, self)
            before = {name: access.read(name) for name in _BEFORE if access.has(name)}
            if muls is not None:
                before["acc"] = state.regs.acc
        kwargs["irsb"] = irsb
        successors = super().successors(state, **kwargs)

        last = None
        for op in irsb._ops:
            if op.opcode == pypcode.OpCode.IMARK:
                last = op.inputs[0]
        for successor in successors.all_successors:
            if planned is not None:
                address, insn, size, fix = planned
                try:
                    fix(_Access(successor, self), insn, address, before)
                except XtensaIllegalInstruction as e:
                    raise EmulationExecInvalidFailure(str(e), address, None) from e
            if has_loops and last is not None:
                data = self._instruction(successor, last.offset, 2).to_bytes(
                    2, "little"
                )
                globals_map = typing.cast(
                    typing.MutableMapping[str, typing.Any], successor.globals
                )
                globals_map["xtensa_previous"] = (
                    last.offset + xtensa_instruction_length(data[0]),
                    xtensa_is_loop_instruction(data),
                )
        return successors


class XTensaELMachineDef(XTensaMachineDef):
    byteorder = Byteorder.LITTLE
    pcode_language = "Xtensa:LE:32:default"


class XTensaBEMachineDef(XTensaMachineDef):
    byteorder = Byteorder.BIG
    pcode_language = "Xtensa:BE:32:default"


class XTensaESP8266MachineDef(XTensaELMachineDef):
    arch = Architecture.XTENSA_ESP8266
    _registers = {
        **XTensaMachineDef._registers,
        **{name: _sleigh_name(name) for name in XtensaESP8266.option_registers},
    }
    platform_registers = {
        name: register.size for name, register in XtensaESP8266.registers.items()
    }


class XTensaESP32MachineDef(XTensaELMachineDef):
    arch = Architecture.XTENSA_ESP32
    _registers = {
        **XTensaMachineDef._registers,
        **{name: _sleigh_name(name) for name in XtensaESP32.option_registers},
    }
    platform_registers = {
        name: register.size for name, register in XtensaESP32.registers.items()
    }
