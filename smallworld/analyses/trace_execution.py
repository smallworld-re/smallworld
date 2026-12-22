import copy
import hashlib
import logging
import typing
from enum import Enum

import capstone
import unicorn

import smallworld
from smallworld.analyses.trace_execution_types import (
    BlockFacts,
    BlockTrace,
    CmpEntry,
    InstructionFacts,
    TraceElement,
    TraceRes,
)
from smallworld.instructions import BSIDMemoryReferenceOperand, RegisterOperand

from .. import platforms
from ..emulators.unicorn.unicorn import EmulatorState, SparseHookMiss
from ..hinting.hints import TraceExecutionHint
from . import analysis

logger = logging.getLogger(__name__)


class TraceExecutionCBPoint(Enum):
    BEFORE_INSTRUCTION = 1
    AFTER_INSTRUCTION = 2


class TraceMode(Enum):
    """How TraceExecution drives the emulator.

    Every mode gives the same trace; they differ in speed and in what they
    can serve.
    """

    AUTO = "auto"
    """By block where that is supported and nothing needs every
    instruction; otherwise instructions.
    """

    STEP = "step"
    """Single-step, decoding each instruction as it is reached. The
    slowest by far. This is what we used to have and its the reference
    against which the other modes are judged. They must match
    output.
    """

    FREE_RUN = "free_run"
    """Run free, recording from a hook on every instruction."""

    FREE_RUN_BLOCK = "free_run_block"
    """Run free, recording only which blocks ran; instruction trace can be
    computed afterwards, and hooks are placed on just the compares, if
    needed.
    """


# Mnemonics that always raise an interrupt and that a harness commonly handles
# and runs on past (system calls, breakpoints), for instruction sets whose
# Capstone model does not put them in the interrupt group. Block tracing hooks
# these so it can record through them.
#
# This is not every instruction that can trap, and is not meant to be. An
# interrupt from one not listed here (a divide by zero, a conditional trap)
# makes block tracing trace the run again by instruction, which gives the same
# trace more slowly. Listing a conditional trap would cost a hook on each one
# to save that for the few that fire.
_INTERRUPT_MNEMONICS = {
    "bkpt",
    "break",
    "brk",
    "ebreak",
    "ecall",
    "hvc",
    "int",
    "int1",
    "int3",
    "into",
    "sc",
    "smc",
    "svc",
    "swi",
    "syscall",
    "sysenter",
    "trap",
    "udf",
}

# Block tracing hooks each compare it meets (and each instruction that may or
# may not run). Unicorn walks all its code hooks whenever one of them fires,
# at a few nanoseconds each, so past some number of them the hooks cost more
# than hooking every instruction would.
MAX_COMPARE_HOOKS = 1024


class _Stop(Exception):
    """Raised from a hook to end a run where the trace ends."""


class _Retrace(Exception):
    """Block tracing met something it cannot record; trace again by instruction."""


def _concrete_cmp_value(
    operand,
    emulator: smallworld.emulators.Emulator,
    byteorder: typing.Literal["little", "big"],
) -> typing.Optional[int]:
    """Concrete integer value of a cmp operand, read from the live emulator.

    A register operand yields its current value; a memory operand yields the
    integer loaded from its effective address (decoded with `byteorder`).
    Returns None if the value can't be read -- e.g. the memory operand's address
    is unmapped -- so a bad read degrades to "unknown" rather than aborting the
    trace.
    """
    try:
        v = operand.concretize(emulator)
    except Exception:
        return None
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray)):
        return int.from_bytes(v, byteorder)
    return int(v)


def _cmp_sources(
    platform: smallworld.platforms.Platform,
    cs_insn: capstone.CsInsn,
) -> typing.Tuple[typing.List[typing.Any], typing.List[int]]:
    """What a comparison instruction compares: the locations it reads and
    its immediates. Both empty if it is not a compare, or is one whose
    use/def could not be interpreted.

    This is the part of :func:`get_cmp_info` that is the same every time the
    instruction runs.
    """
    pdefs = platforms.defs.PlatformDef.for_platform(platform)
    is_compare = cs_insn.mnemonic in pdefs.compare_mnemonics
    is_compare_branch = cs_insn.mnemonic in pdefs.compare_branch_mnemonics
    if not (is_compare or is_compare_branch):
        return [], []
    try:
        # from_bytes with the caller's platform -- from_capstone selects by
        # capstone arch/mode, which is ambiguous across the ARM variants.
        # The expected ValueError is an ISA with no Instruction subclass;
        # anything else is a bug and propagates.
        sw_insn = smallworld.instructions.Instruction.from_bytes(
            bytes(cs_insn.bytes), cs_insn.address, platform
        )
        reads = sw_insn.reads
        address_regs = sw_insn.address_only_reads()
    except ValueError as exc:
        logger.info(f"get_cmp_info: no Instruction for {cs_insn.mnemonic}: {exc}")
        return [], []
    # Compared locations: reads, minus non-value roles -- registers the
    # analysis says were read ONLY to form an address (rbp in
    # `cmp [rbp-0x1c], 47`; dual-role rax in `cmp rax, [rax]` is kept)
    # and the status register (a plain ARM cmp reads the carry via the
    # barrel shifter).
    locations = sorted(
        (
            op
            for op in reads
            if isinstance(op, (RegisterOperand, BSIDMemoryReferenceOperand))
            and not (
                isinstance(op, RegisterOperand)
                and (op.name in address_regs or op.name == pdefs.status_register)
            )
        ),
        key=repr,
    )
    imm_ops = [op for op in cs_insn.operands if op.type == capstone.CS_OP_IMM]
    if is_compare_branch and imm_ops:
        imm_ops = imm_ops[:-1]  # drop the branch target
    return locations, [int(op.value.imm) for op in imm_ops]


def _byteorder(
    platform: smallworld.platforms.Platform,
) -> typing.Literal["little", "big"]:
    pdefs = platforms.defs.PlatformDef.for_platform(platform)
    return "little" if pdefs.byteorder is platforms.Byteorder.LITTLE else "big"


def get_cmp_info(
    platform: smallworld.platforms.Platform,
    emulator: smallworld.emulators.Emulator,
    cs_insn: capstone.CsInsn,
) -> typing.List[CmpEntry]:
    """What a comparison instruction compares: one CmpEntry per compared
    thing, each carrying the value observed at this point in the trace.

    Locations come from Instruction.reads, deduplicated and repr-sorted
    (test al, al reports al once; no lhs/rhs order is promised);
    immediates follow in decode order. Compare-and-branch instructions
    (compare_branch_mnemonics) are included, minus their final immediate
    -- the branch target. Empty means not a compare, or one whose use/def
    could not be interpreted (degrade, never abort the trace).
    """
    locations, immediates = _cmp_sources(platform, cs_insn)
    if not locations and not immediates:
        return []
    byteorder = _byteorder(platform)
    return [
        CmpEntry(source=op, value=_concrete_cmp_value(op, emulator, byteorder))
        for op in locations
    ] + [CmpEntry(source=imm, value=imm) for imm in immediates]


def _raises_interrupt(cs_insn: capstone.CsInsn) -> bool:
    if cs_insn.mnemonic in _INTERRUPT_MNEMONICS:
        return True
    try:
        return bool(cs_insn.group(capstone.CS_GRP_INT))
    except capstone.CsError:
        return False


def _it_length(cs_insn: capstone.CsInsn) -> int:
    """How many instructions a Thumb IT instruction governs; 0 if not one."""
    mnemonic = cs_insn.mnemonic
    if (
        mnemonic.startswith("it")
        and len(mnemonic) <= 5
        and not mnemonic[2:].strip("te")
        and not cs_insn.op_str.startswith(("r", "#", "["))
    ):
        return len(mnemonic) - 1
    return 0


class _Disassembly:
    """A block as it was disassembled when the CPU was about to run it.

    Both ways of tracing a free run work from this: by instruction, to look
    up each one as it is reached; by block, to record the block whole.
    """

    __slots__ = (
        "address",
        "raw",
        "it_state",
        "cs_insns",
        "complete",
        "by_pc",
        "facts",
        "block",
        "block_decided",
        "hooked",
    )

    def __init__(self, address: int, raw: bytes, it_state: int, cs_insns):
        self.address = address
        self.raw = raw
        # The Thumb ITSTATE the block was entered in
        self.it_state = it_state
        end = address + len(raw)
        cs_insns = [i for i in cs_insns if i.address < end]
        self.cs_insns = cs_insns
        # Do the instructions end where the block does? The emulator can end
        # a block part of the way through an instruction it will not run (a
        # privileged one, say).
        self.complete = sum(i.size for i in cs_insns) == len(raw)
        self.by_pc = {i.address: i for i in cs_insns}
        # What a trace needs of each instruction, worked out when first asked
        # for: working it out can fail, and that has to happen where stepping
        # would have had it happen.
        self.facts: typing.Dict[int, InstructionFacts] = {}
        # The block as block tracing records it; None if it cannot.
        self.block: typing.Optional[BlockFacts] = None
        self.block_decided = False
        # Has block tracing placed its hooks in it?
        self.hooked = False


class _WriteGuard:
    """Notices a write into the block that is executing.

    Unicorn translates a block before running it, and a free run carries on
    with the translation after the code under it changes where a stepped one
    would not. This stops emulation at such a write, before it lands, so the
    instruction making it can be stepped.
    """

    def __init__(self, emulator):
        self.emulator = emulator
        self.lo = 0
        self.hi = 0
        self.hit = False
        # Set while the instruction already stopped for is run again
        self.exempt = False
        # Write hooks, each over a run of pages some block has been in
        self.spans: typing.List[typing.Tuple[int, int, int]] = []

    def enter(self, address: int, size: int) -> None:
        """Note the block now executing, and watch its pages for writes."""
        self.lo = address
        self.hi = address + size
        page = self.emulator.PAGE_SIZE - 1
        first = address & ~page
        last = (address + size - 1) | page
        for lo, hi, _ in self.spans:
            if lo <= first and last <= hi:
                return
        engine = self.emulator.engine
        spans = []
        for lo, hi, handle in self.spans:
            if lo <= last + 1 and first <= hi + 1:
                engine.hook_del(handle)
                first = min(first, lo)
                last = max(last, hi)
            else:
                spans.append((lo, hi, handle))
        handle = engine.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self._written, begin=first, end=last
        )
        spans.append((first, last, handle))
        self.spans = spans

    def _written(self, uc, access, address, size, value, user_data) -> None:
        if address < self.hi and address + size > self.lo and not self.exempt:
            if self.emulator.state is not EmulatorState.EXIT:
                self.hit = True
                self.emulator.state = EmulatorState.EXIT
                uc.emu_stop()

    def close(self) -> None:
        for _, _, handle in self.spans:
            self.emulator.engine.hook_del(handle)
        self.spans = []


class TraceExecution(analysis.Analysis):
    """Run a machine once and report what it executed.

    The "run" method results in the sending of one
    :class:`~smallworld.hinting.hints.TraceExecutionHint`: the
    instructions executed, in order, with how the run ended.

    Arguments:
        num_insns: The most instructions to execute.
        seed: Passed through to the hint; the trace does not use it.
        compare_values: Default True. Collect the values each compare instruction compared
            (``TraceElement.cmp_values``). Without them a block trace has no
            hooks to place and nothing to stop for; what is compared
            (``cmp``, ``immediates``) is reported either way.
        mode: A :class:`TraceMode`. The default picks the
            fastest that can serve this run.
        expand_trace: Default True.  Give the hint's trace as a list of elements, which matches original behavior.
            If False, a block trace is given as a
            :class:`~smallworld.analyses.trace_execution_types.BlockTrace`,
            which reads the same but builds elements only when asked.

    The modes agree on the trace. ``STEP`` is the original implementation:
    each instruction is disassembled, recorded and single-stepped. The other
    two run the emulator freely and decode each distinct instruction once;
    they start with one stepped instruction, and fall back to stepping at any
    point they cannot account for, so that the stepped trace stays the
    definition of the result.

    Callbacks registered with :meth:`register_cb` need every instruction, so
    they are served by ``FREE_RUN`` (or ``STEP``), never ``FREE_RUN_BLOCK``.

    Block tracing has these limits, none of which change the trace:

    * An interrupt from an instruction not known to raise one, or a stop
      from inside a hook, cannot be placed within its block. The run is
      abandoned and traced again by instruction, so hooks and models with
      effects outside the machine see the start of the run twice.
    * A hook, bound or exit point registered during the run takes effect at
      the next block, not the next instruction.
    * Code that rewrites the block it is executing is traced as it was when
      the block was entered.

    """

    name = "trace_execution"
    description = "perform one concrete execution given a machine state, collecting trace, coverage, and errors"
    version = "0.1.0"

    def __init__(
        self,
        *args,
        num_insns: int,
        seed: int = 1234567,
        compare_values: bool = True,
        mode: TraceMode = TraceMode.AUTO,
        expand_trace: bool = True,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.num_insns = num_insns
        self.seed = seed
        self.compare_values = compare_values
        if not isinstance(mode, TraceMode):
            raise TypeError(f"mode must be a TraceMode, not {type(mode).__name__}")
        self.mode = mode
        self.expand_trace = expand_trace
        self.before_instruction_cbs: typing.List[typing.Any] = []
        self.after_instruction_cbs: typing.List[typing.Any] = []
        self.mode_used: typing.Optional[TraceMode] = None
        """The mode the last run traced in; ``mode`` unless that was AUTO or
        could not be honoured."""

    def register_emu_summary(self):
        pdefs = platforms.defs.PlatformDef.for_platform(self.platform)
        m = hashlib.md5()
        for reg in pdefs.general_purpose_registers:
            vs = (str(self.emulator.read_register(reg))).encode("utf-8")
            m.update(vs)
        return m.hexdigest()

    def register_cb(self, cb_point, cb_function):
        assert isinstance(cb_point, TraceExecutionCBPoint)
        if cb_point == TraceExecutionCBPoint.BEFORE_INSTRUCTION:
            self.before_instruction_cbs.append(cb_function)
        if cb_point == TraceExecutionCBPoint.AFTER_INSTRUCTION:
            self.after_instruction_cbs.append(cb_function)

    # -- setting up ---------------------------------------------------------

    def _setup(self, machine: smallworld.state.Machine) -> None:
        self.machine = copy.deepcopy(machine)
        self.platform = machine.get_platform()
        self.emulator = smallworld.emulators.unicorn.UnicornEmulator(self.platform)
        self.machine.apply(self.emulator)

        self._pdefs = platforms.defs.PlatformDef.for_platform(self.platform)
        self._byteorder = _byteorder(self.platform)
        # Thumb has instructions (IT) that change how those after them
        # decode, and whether they run.
        self._arm = self._pdefs.capstone_arch == capstone.CS_ARCH_ARM

        # The elements recorded one at a time, the latest last. Block
        # tracing puts what it records between _head and this.
        self._trace: typing.List[TraceElement] = []
        self._head: typing.List[TraceElement] = []
        self._count = 0
        self._result = TraceRes.ER_NONE
        self._exception: typing.Optional[Exception] = None
        # An exception from the tracing itself, as opposed to the emulation.
        # It is raised from run(), as it always was, once emulation has
        # stopped.
        self._error: typing.Optional[BaseException] = None

        # Blocks disassembled so far, and the one running now
        self._decoded: typing.Dict[typing.Any, _Disassembly] = {}
        self._here: typing.Optional[_Disassembly] = None
        self._pending_after: typing.Optional[typing.Tuple[int, TraceElement]] = None
        self._in_delay_slot = False

        self._blocks: typing.List[BlockFacts] = []
        self._cuts: typing.Dict[int, int] = {}
        self._values: typing.Dict[
            typing.Tuple[int, int], typing.List[typing.Optional[int]]
        ] = {}
        self._ran: typing.Set[typing.Tuple[int, int]] = set()
        self._optional_addresses: typing.Set[int] = set()
        self._guard = _WriteGuard(self.emulator)
        self._block_request: typing.Optional[typing.Tuple[str, int, int]] = None
        self._special_address: typing.Optional[int] = None
        self._last_special: typing.Optional[int] = None
        # The pc of an instruction being run again that is already recorded
        self._replaying: typing.Optional[int] = None
        self._skip_hooks_at: typing.Optional[int] = None
        self._special_points: typing.Set[int] = set()
        self._interrupt_addresses: typing.Set[int] = set()
        self._compare_addresses: typing.Set[int] = set()
        self._block_hooks: typing.List[int] = []

    def _pick_mode(self) -> TraceMode:
        """The mode to trace in, given the one asked for.

        Block tracing is the fastest and what AUTO asks for, but there are
        two things it cannot do. Where either is called for, FREE_RUN is
        used in its place.
        """
        mode = self.mode
        if mode not in (TraceMode.AUTO, TraceMode.FREE_RUN_BLOCK):
            return mode
        why_not = None
        if (
            self.before_instruction_cbs
            or self.after_instruction_cbs
            or self.emulator.all_instructions_hook is not None
        ):
            why_not = "block tracing cannot serve per-instruction callbacks"
        elif self._pdefs.delay_slot_mnemonics:
            why_not = "block tracing does not support delay slots"
        if why_not is None:
            return TraceMode.FREE_RUN_BLOCK
        if mode is TraceMode.FREE_RUN_BLOCK:
            # It was asked for by name.
            logger.info(why_not)
        return TraceMode.FREE_RUN

    def run(self, machine: smallworld.state.Machine) -> None:
        self._setup(machine)
        logger.debug(f"starting regs in emu {self.register_emu_summary()}")

        mode = self._pick_mode()
        if mode is TraceMode.FREE_RUN_BLOCK:
            try:
                self._trace_blocks()
            except _Retrace as why:
                logger.info(
                    f"tracing by block failed; tracing again by instruction: {why}"
                )
                mode = TraceMode.FREE_RUN
                self._setup(machine)
                self._trace_instructions()
        elif mode is TraceMode.FREE_RUN:
            self._trace_instructions()
        else:
            self._step_loop()
        self.mode_used = mode

        trace: typing.Sequence[TraceElement]
        if self._blocks:
            block_trace = BlockTrace(
                self._head,
                self._blocks,
                self._cuts,
                self._values,
                self._trace,
                self._ran,
            )
            digest = block_trace.digest()
            trace = list(block_trace) if self.expand_trace else block_trace
        else:
            trace = self._head + self._trace
            m = hashlib.md5()
            for te in trace:
                m.update((str(te.pc).encode("utf-8")))
            digest = m.hexdigest()
        if logger.isEnabledFor(logging.DEBUG):
            for te in trace:
                logger.debug(te)

        logger.info(
            f"captured trace of {self._count} instructions, res={self._result} trace_digest={digest}"
        )

        assert self._result is not None

        hint = TraceExecutionHint(
            message="A single execution trace",
            trace=trace,  # type: ignore[arg-type]
            trace_digest=digest,
            seed=self.seed,
            emu_result=self._result,
            exception=self._exception,
            exception_class=str(type(self._exception)),
        )

        self.hinter.send(hint)

    # -- stepping -----------------------------------------------------------

    def _step_loop(
        self, limit: typing.Optional[int] = None, resume: bool = False
    ) -> bool:
        """Trace by single-stepping, from wherever the emulator is.

        This is the trace as first implemented, and what every other way of
        tracing has to agree with.

        Arguments:
            limit: Stop after this many instructions, if the trace has not
                ended by then.
            resume: The instruction at the pc is the last one in the trace:
                it was recorded and then interrupted before it finished.
                Step it without recording it again.

        Returns:
            True if the trace ended (the result is set); False if `limit`
            instructions ran and it has not.
        """

        def get_insn(pc):
            code = self.emulator.read_memory(pc, 15)
            if code is None:
                raise smallworld.exceptions.AnalysisRunError(
                    "Unable to read next instruction out of emulator memory"
                )
            cs_insns, disas = self.emulator._disassemble(code, pc, 1)
            # capstone may decode zero instructions even though the bytes were
            # readable -- pc is in-bounds but points at something that is not a
            # valid instruction (data, or a placeholder/dispatch region such as
            # the libc-model area).  Signal that with None so the trace loop can
            # terminate cleanly instead of letting `cs_insns[0]` raise an
            # IndexError that escapes run() and aborts the caller.
            if not cs_insns:
                return None
            return cs_insns[0]

        pdefs = self._pdefs
        trace = self._trace
        steps = 0
        while True:
            pc = self.emulator.read_register("pc")
            # happens that pc may have been set to a value out of
            # bounds by prev instruction.  If so, we'll get here and
            # should detect that.
            if (
                not self.emulator._bounds.is_empty()
                and not self.emulator._bounds.contains_value(pc)
            ):
                self._result = TraceRes.ER_BOUNDS
                return True
            if resume:
                resume = False
                te = trace[-1]
                self._count -= 1
            else:
                cs_insn = get_insn(pc)
                if cs_insn is None:
                    # In-bounds pc with no decodable instruction.  Treat it as an
                    # emulation failure (control reached non-code) and stop, rather
                    # than crashing the whole analysis.  Recorded like any faulting
                    # step: ER_FAIL with a descriptive exception for hinting.
                    self._result = TraceRes.ER_FAIL
                    self._exception = smallworld.exceptions.AnalysisRunError(
                        f"no decodable instruction at pc {pc:#x}"
                    )
                    return True
                cmp_entries = get_cmp_info(self.platform, self.emulator, cs_insn)
                branch_info = cs_insn.mnemonic in pdefs.conditional_branch_mnemonics
                # TraceElement keeps its historical parallel-list shape (cmp /
                # immediates / index-aligned cmp_values): its pickled form and
                # its consumers (magrathea) depend on it. Derived here from the
                # self-contained entries; immediates are the int-sourced ones.
                te = TraceElement(
                    pc,
                    self._count,
                    cs_insn.mnemonic,
                    cs_insn.op_str,
                    [e.source for e in cmp_entries],
                    branch_info,
                    [e.source for e in cmp_entries if isinstance(e.source, int)],
                    [e.value for e in cmp_entries] if self.compare_values else [],
                )
                trace.append(te)
                # run any callbacks

                if pc not in self.emulator.function_hooks:
                    for before_cb in self.before_instruction_cbs:
                        before_cb(self.emulator, pc, te)
                logger.debug(cs_insn)
            try:
                self._count += 1
                self.emulator.step()
            except smallworld.exceptions.EmulationExitpoint:
                # Reached a designated exit point (the harnessed function's
                # ret/end): a clean, intended completion. Kept distinct from
                # ER_BOUNDS so callers can tell "the function returned" from
                # "control escaped the allowed region."
                self._result = TraceRes.ER_EXITPOINT
                return True
            except smallworld.exceptions.EmulationBounds:
                # Execution left the allowed bounds without hitting an exit
                # point -- e.g. an indirect jump through a garbage pointer. Not
                # a hard emulation fault, but not a clean return either.
                self._result = TraceRes.ER_BOUNDS
                return True
            except Exception as e:
                # grab the exception and save it for hinting
                self._result = TraceRes.ER_FAIL
                self._exception = e
                return True
            # run any after callbacks
            if pc not in self.emulator.function_hooks:
                for after_cb in self.after_instruction_cbs:
                    after_cb(self.emulator, pc, te)
            if self._count == self.num_insns:
                self._result = TraceRes.ER_MAX_INSNS
                return True
            steps += 1
            if limit is not None and steps >= limit:
                return False

    # -- decoding once ------------------------------------------------------

    def _disassembler_mode(self) -> int:
        emu = self.emulator
        return emu.machdef.disassembler_mode(emu.engine, emu.platdef.capstone_mode)

    def _make_facts(self, cs_insn: capstone.CsInsn) -> InstructionFacts:
        locations, immediates = _cmp_sources(self.platform, cs_insn)
        pdefs = self._pdefs
        return InstructionFacts(
            cs_insn.address,
            bytes(cs_insn.bytes),
            cs_insn.mnemonic,
            cs_insn.op_str,
            cs_insn.mnemonic in pdefs.conditional_branch_mnemonics,
            cs_insn.mnemonic in pdefs.delay_slot_mnemonics,
            _raises_interrupt(cs_insn),
            locations,
            immediates,
        )

    def _it_state(self) -> int:
        """The CPU's Thumb ITSTATE: nonzero part of the way through an IT block."""
        if not self._arm:
            return 0
        try:
            cpsr = self.emulator.engine.reg_read(unicorn.arm_const.UC_ARM_REG_CPSR)
        except unicorn.UcError:
            return 0
        return ((cpsr >> 25) & 0x3) | ((cpsr >> 8) & 0xFC)

    def _disassembly(
        self, uc, address: int, size: int
    ) -> typing.Optional[_Disassembly]:
        """Disassemble the block the CPU is about to run, front to back.

        The instruction set (ARM or Thumb) is the one the CPU is in, which
        does not change inside a block. Called from a block hook.
        """
        if size <= 0:
            return None
        # Read on past the end of the block, in case it ends part of the way
        # through an instruction: the disassembler makes something up for
        # one that is cut short. 15 bytes is the longest instruction there is.
        try:
            code = bytes(uc.mem_read(address, size + 15))
        except unicorn.UcError:
            code = bytes(uc.mem_read(address, size))
        it_state = self._it_state()
        # The bytes are part of the key, so code that has been written over
        # is disassembled again.
        key = (address, size, code, self._disassembler_mode(), it_state)
        found = self._decoded.get(key)
        if found is None:
            emu = self.emulator
            if it_state & 0xF:
                # The block starts part of the way through an IT block. What
                # the rest of it decodes as depends on the IT instruction,
                # which is not here; one that leaves the CPU in this state
                # stands in.
                stand_in = (0xBF00 | it_state).to_bytes(2, self._byteorder)
                cs_insns, _ = emu._disassemble(stand_in + code, address - 2)
                cs_insns = cs_insns[1:]
            else:
                cs_insns, _ = emu._disassemble(code, address)
            found = _Disassembly(address, code[:size], it_state, cs_insns)
            self._decoded[key] = found
        return found

    def _facts_in(self, block: _Disassembly, cs_insn) -> InstructionFacts:
        facts = block.facts.get(cs_insn.address)
        if facts is None:
            facts = self._make_facts(cs_insn)
            block.facts[cs_insn.address] = facts
        return facts

    def _enter_block(self, uc, address: int, size: int) -> None:
        """Note the block about to run, for the instruction hook to use."""
        try:
            self._here = self._disassembly(uc, address, size)
        except (unicorn.UcError, capstone.CsError):
            self._here = None

    def _facts_at(self, pc: int) -> typing.Optional[InstructionFacts]:
        """The instruction at `pc`, which is about to run."""
        here = self._here
        if here is not None:
            cs_insn = here.by_pc.get(pc)
            if cs_insn is not None:
                return self._facts_in(here, cs_insn)
        # Not in the block that was disassembled: decode it by itself.
        emu = self.emulator
        # The longest instruction on any platform is 15 bytes (x86), but code
        # may end closer than that to the end of its mapping.
        size = 15
        mapped, found = emu.memory_map.find_closest_range(pc)
        if found and mapped is not None:
            size = min(size, mapped[1] - pc)
        code = emu.read_memory(pc, size)
        cs_insns, _ = emu._disassemble(code, pc, 1)
        if not cs_insns:
            return None
        return self._make_facts(cs_insns[0])

    def _compared(self, facts: InstructionFacts) -> typing.List[typing.Optional[int]]:
        """The values a compare is about to compare."""
        emu = self.emulator
        byteorder = self._byteorder
        values = [_concrete_cmp_value(op, emu, byteorder) for op in facts.locations]
        values.extend(facts.immediates)
        return values

    # -- tracing by instruction ---------------------------------------------

    def _trace_instructions(self) -> None:
        # The first instruction is stepped: what the trace says about it when
        # the run ends before it does (an exit point at the entry, nothing to
        # stop emulation, ...) is then right by construction.
        if self._step_loop(limit=1):
            return
        self._free_run()

    def _instruction_hook(self, emu) -> None:
        """Record the instruction about to run. Called before each one."""
        if self._replaying is not None:
            if emu.curr_pc == self._replaying:
                return
            self._replaying = None
            self._guard.exempt = False
        if self._in_delay_slot:
            # A branch and its delay slot are one step: the slot has no
            # element of its own and the branch is not over until it runs.
            self._in_delay_slot = False
            return
        pending = self._pending_after
        if pending is not None:
            # The instruction before this one has now run.
            self._pending_after = None
            try:
                for after_cb in self.after_instruction_cbs:
                    after_cb(emu, pending[0], pending[1])
            except Exception as e:
                # A callback's exception is not the emulation failing.
                self._error = e
                emu.state = EmulatorState.EXIT
                raise _Stop()
        if self._count == self.num_insns:
            self._result = TraceRes.ER_MAX_INSNS
            emu.state = EmulatorState.EXIT
            raise _Stop()
        pc = emu.curr_pc
        try:
            facts = self._facts_at(pc)
        except Exception as e:
            self._error = e
            emu.state = EmulatorState.EXIT
            raise _Stop()
        if facts is None:
            self._result = TraceRes.ER_FAIL
            self._exception = smallworld.exceptions.AnalysisRunError(
                f"no decodable instruction at pc {pc:#x}"
            )
            emu.state = EmulatorState.EXIT
            raise _Stop()
        if facts.sources and self.compare_values:
            te = facts.element(self._count, self._compared(facts))
        else:
            te = facts.element(self._count)
        self._trace.append(te)
        self._count += 1
        if pc not in emu.function_hooks:
            try:
                for before_cb in self.before_instruction_cbs:
                    before_cb(emu, pc, te)
            except Exception as e:
                self._error = e
                emu.state = EmulatorState.EXIT
                raise _Stop()
            if self.after_instruction_cbs:
                self._pending_after = (pc, te)
        if facts.delay_slot:
            self._in_delay_slot = True

    def _free_run(self) -> None:
        """Trace from here to the end with a hook on every instruction."""
        emu = self.emulator
        others = emu.all_instructions_hook

        # Block tracing can stop at an instruction whose hooks have already
        # run. They must not run again when it is reached a second time,
        # which is the first thing that happens here.
        skip = self._skip_hooks_at
        self._skip_hooks_at = None
        held: typing.List[typing.Tuple[typing.Dict, int, typing.Any]] = []

        def restore() -> None:
            while held:
                table, address, function = held.pop()
                table[address] = function

        def hook(emulator) -> None:
            nonlocal skip
            restore()
            if skip is not None:
                if emulator.curr_pc == skip:
                    for table in (emu.instruction_hooks, emu.function_hooks):
                        if skip in table:
                            held.append((table, skip, table.pop(skip)))
                skip = None
            self._instruction_hook(emulator)
            if others is not None:
                others(emulator)

        guard = self._guard
        guard.hit = False

        def block_hook(uc, address, size, user_data) -> None:
            guard.enter(address, size)
            self._enter_block(uc, address, size)

        block_handle = emu.engine.hook_add(unicorn.UC_HOOK_BLOCK, block_hook)
        # A block translated before the hook existed would not call it.
        emu.engine.ctl_flush_tb()
        try:
            while True:
                self._pending_after = None
                self._in_delay_slot = False
                emu.all_instructions_hook = hook
                try:
                    emu._resume()
                except _Stop:
                    if self._error is not None:
                        raise self._error
                    return
                except smallworld.exceptions.EmulationExitpoint:
                    self._result = TraceRes.ER_EXITPOINT
                    return
                except smallworld.exceptions.EmulationBounds:
                    self._result = TraceRes.ER_BOUNDS
                    return
                except Exception as e:
                    self._result = TraceRes.ER_FAIL
                    self._exception = e
                    return
                finally:
                    emu.all_instructions_hook = others
                    restore()
                if not guard.hit:
                    break
                # An instruction is about to write into the block it is in.
                # If it is the last one recorded, it is the one that stopped
                # part of the way through: step it, and carry on after it.
                guard.hit = False
                self._pending_after = None
                pc = emu.read_register("pc")
                if self._trace and self._trace[-1].pc == pc:
                    if self._step_written():
                        return
                elif self._step_loop(limit=1):
                    return
        finally:
            emu.engine.hook_del(block_handle)
            guard.close()

        # Emulation stopped and nothing said why: a hook asked for it, or
        # Unicorn gave up quietly. Single-stepping would have carried on from
        # here, so do that.
        pending = self._pending_after
        if pending is not None:
            self._pending_after = None
            for after_cb in self.after_instruction_cbs:
                after_cb(emu, pending[0], pending[1])
        if self._count == self.num_insns:
            self._result = TraceRes.ER_MAX_INSNS
            return
        logger.debug("emulation stopped by itself; stepping from here")
        self._step_loop()

    def _step_written(self) -> bool:
        """Step the last instruction recorded, which was stopped as it was
        about to write into the block it is in.

        Returns:
            True if the trace ended.
        """
        emu = self.emulator
        guard = self._guard
        te = self._trace[-1]
        pc = te.pc
        # Stepping translates afresh, so the write lands on a block that is
        # no longer the one running, and the guard has nothing to say.
        guard.lo = guard.hi = 0
        try:
            emu.step()
        except smallworld.exceptions.EmulationExitpoint:
            self._result = TraceRes.ER_EXITPOINT
            return True
        except smallworld.exceptions.EmulationBounds:
            self._result = TraceRes.ER_BOUNDS
            return True
        except Exception as e:
            self._result = TraceRes.ER_FAIL
            self._exception = e
            return True
        guard.hit = False
        if emu.read_register("pc") == pc:
            # It did not run: it writes into what follows it, and Unicorn
            # starts such an instruction again each time it is stepped. Let
            # it run freely instead, where the second start is one more call
            # of the instruction hook for an instruction already recorded.
            self._replaying = pc
            guard.exempt = True
            return False
        if pc not in emu.function_hooks:
            for after_cb in self.after_instruction_cbs:
                after_cb(emu, pc, te)
        if self._count == self.num_insns:
            self._result = TraceRes.ER_MAX_INSNS
            return True
        return False

    def _record_from_block(self, pc: int) -> None:
        """Take the instruction at `pc`, which the last block stopped before,
        out of the block and record it by itself."""
        block = self._blocks[-1]
        facts = block.instructions[block.index[pc]]
        self._cut_last_block(pc, False)
        if facts.sources and self.compare_values:
            te = facts.element(self._count, self._compared(facts))
        else:
            te = facts.element(self._count)
        self._trace.append(te)
        self._count += 1

    # -- tracing by block ---------------------------------------------------

    def _trace_blocks(self) -> None:
        if self._step_loop(limit=1):
            return
        emu = self.emulator
        if not emu._sparse_hooks_enter(self._special_hook):
            self._free_run()
            return
        self._head = self._trace
        self._trace = []
        self._special_points = set(emu._exit_points)
        self._special_points.update(emu.instruction_hooks)
        self._special_points.update(emu.function_hooks)
        self._block_hooks = [
            emu.engine.hook_add(unicorn.UC_HOOK_BLOCK, self._block_hook)
        ]
        try:
            outcome = self._block_loop()
        finally:
            for handle in self._block_hooks:
                emu.engine.hook_del(handle)
            self._block_hooks = []
            self._guard.close()
            emu._sparse_hooks_leave()
        if outcome == "instructions":
            # Stopped where every instruction has to be hooked from here on:
            # the last few before the limit, or something this cannot record.
            self._free_run()
        elif outcome == "step":
            self._step_loop()
        elif outcome == "step written":
            if not self._step_written():
                self._free_run()

    def _block_loop(self) -> str:
        """Run, recording blocks.

        Returns:
            "ended" if the trace ended; otherwise how to carry on from where
            emulation stopped: "instructions", "step" or "step written".
        """
        emu = self.emulator
        self._guard.hit = False
        while True:
            self._block_request = None
            self._special_address = None
            self._last_special = None
            try:
                emu._resume()
            except _Retrace:
                raise
            except SparseHookMiss as e:
                raise _Retrace(str(e))
            except smallworld.exceptions.EmulationExitpoint:
                self._cut_last_block(self._special_address, False)
                self._result = TraceRes.ER_EXITPOINT
                return "ended"
            except smallworld.exceptions.EmulationBounds:
                self._cut_last_block(self._special_address, False)
                self._result = TraceRes.ER_BOUNDS
                return "ended"
            except Exception as e:
                # The instruction that failed is in the trace: stepping
                # records an instruction before running it.
                self._cut_last_block(emu.read_register("pc"), True)
                self._result = TraceRes.ER_FAIL
                self._exception = e
                return "ended"
            request = self._block_request
            if request is None:
                # Something other than this stopped emulation. If it was the
                # hook that last ran, the stop is before its instruction, and
                # stepping carries on from there as it always did. Anywhere
                # else in a block, there is no telling how far it got.
                pc = emu.read_register("pc")
                if self._guard.hit:
                    # The instruction at the pc is about to write into this
                    # block. It has not run; step it.
                    self._guard.hit = False
                    if not self._blocks or pc not in self._blocks[-1].index:
                        raise _Retrace("a write into a block this lost track of")
                    self._record_from_block(pc)
                    return "step written"
                if (
                    pc == self._last_special
                    and self._blocks
                    and pc in self._blocks[-1].index
                ):
                    # That was one step, as stepping counts them: the
                    # instruction is recorded, and nothing ran.
                    self._record_from_block(pc)
                    if self._count == self.num_insns:
                        self._result = TraceRes.ER_MAX_INSNS
                        return "ended"
                    return "step"
                raise _Retrace("emulation stopped inside a block")
            what, address, size = request
            if what == "retranslate":
                # The block was translated before its hooks existed.
                emu.engine.ctl_remove_cache(address, address + size)
                continue
            return "instructions"

    def _cut_last_block(self, pc: typing.Optional[int], inclusive: bool) -> None:
        """Note that the last block stopped at `pc`, if `pc` is in it."""
        if pc is None or not self._blocks:
            return
        seq = len(self._blocks) - 1
        block = self._blocks[seq]
        index = block.index.get(pc)
        if index is None:
            return
        ran = index + 1 if inclusive else index
        before = self._cuts.get(seq, len(block.instructions))
        if ran < before:
            self._cuts[seq] = ran
            # Optional instructions are counted as they run, not with the block.
            self._count -= sum(
                1
                for facts in block.instructions[ran:before]
                if facts.pc not in block.optional
            )

    def _stop_at_block(self, uc, address: int, size: int, what: str) -> None:
        emu = self.emulator
        if address != emu.read_register("pc"):
            # As in the emulator's own block hook: after a jump between ARM
            # and Thumb the pc is still that of the jump.
            emu.write_register("pc", address)
        self._block_request = (what, address, size)
        emu.state = EmulatorState.EXIT
        uc.emu_stop()

    def _block_hook(self, uc, address: int, size: int, user_data) -> None:
        emu = self.emulator
        if emu.state is EmulatorState.EXIT:
            return
        if emu._sparse_stale:
            self._stop_at_block(uc, address, size, "instructions")
            return
        try:
            found = self._disassembly(uc, address, size)
            block = None if found is None else self._recordable(found)
        except Exception:
            # Whatever is wrong with it, stepping is what should find it.
            found = block = None
        if found is None or block is None:
            self._stop_at_block(uc, address, size, "instructions")
            return
        if not found.hooked:
            found.hooked = True
            if self._hook_block(uc, block):
                self._stop_at_block(uc, address, size, "retranslate")
                return
        if self._count + len(block.instructions) >= self.num_insns:
            # The limit falls in this block, or just after it.
            self._stop_at_block(uc, address, size, "instructions")
            return
        self._guard.enter(address, size)
        emu._sparse_pc_valid = False
        self._last_special = None
        self._blocks.append(block)
        self._count += len(block.instructions) - len(block.optional)

    def _recordable(self, found: _Disassembly) -> typing.Optional[BlockFacts]:
        """A disassembled block as block tracing records it; None if it is
        not one it can record."""
        if not found.block_decided:
            found.block = self._as_block(found)
            found.block_decided = True
        return found.block

    def _as_block(self, found: _Disassembly) -> typing.Optional[BlockFacts]:
        cs_insns = found.cs_insns
        if not cs_insns or not found.complete:
            return None
        instructions = [self._facts_in(found, i) for i in cs_insns]
        for facts in instructions[:-1]:
            if facts.interrupts:
                # Where the run goes after an interrupt is up to its
                # handler, so it has to be what ends a block.
                return None
        optional: typing.Set[int] = set()
        if self._arm:
            if found.it_state:
                # Entered part of the way through an IT block, which this
                # does not record.
                return None
            governed = 0
            for cs_insn in cs_insns:
                if governed:
                    optional.add(cs_insn.address)
                    governed -= 1
                else:
                    governed = _it_length(cs_insn)
            if governed:
                # The IT block runs on into the next block.
                return None
            if optional and not self._special_points.isdisjoint(optional):
                # An exit point or a hook on an instruction an IT governs:
                # stopping there loses track of which of the rest run.
                return None
        return BlockFacts(found.address, found.raw, instructions, optional)

    def _hook_block(self, uc, block: BlockFacts) -> bool:
        """Hook what needs it in a block not seen before.

        Returns:
            True if hooks were added, in which case the block has to be
            translated again for them to run.
        """
        added = False
        last = block.instructions[-1]
        if last.interrupts and last.pc not in self._interrupt_addresses:
            self._interrupt_addresses.add(last.pc)
            if last.pc not in self._special_points:
                self._special_points.add(last.pc)
                self._block_hooks.append(
                    uc.hook_add(
                        unicorn.UC_HOOK_CODE,
                        self._special_hook,
                        begin=last.pc,
                        end=last.pc,
                    )
                )
                added = True
        for pc in block.optional:
            if pc not in self._optional_addresses:
                if len(self._block_hooks) >= MAX_COMPARE_HOOKS:
                    raise _Retrace("too many instructions to hook each one")
                self._optional_addresses.add(pc)
                self._block_hooks.append(
                    uc.hook_add(
                        unicorn.UC_HOOK_CODE, self._optional_hook, begin=pc, end=pc
                    )
                )
                added = True
        if self.compare_values:
            for facts in block.instructions:
                if facts.sources and facts.pc not in self._compare_addresses:
                    if len(self._block_hooks) >= MAX_COMPARE_HOOKS:
                        raise _Retrace("too many compares to hook each one")
                    self._compare_addresses.add(facts.pc)
                    self._block_hooks.append(
                        uc.hook_add(
                            unicorn.UC_HOOK_CODE,
                            self._compare_hook,
                            begin=facts.pc,
                            end=facts.pc,
                        )
                    )
                    added = True
        return added

    def _optional_hook(self, uc, address: int, size: int, user_data) -> None:
        """Record that the optional instruction at `address` is running."""
        if self.emulator.state is EmulatorState.EXIT or not self._blocks:
            return
        seq = len(self._blocks) - 1
        if address in self._blocks[seq].optional and (seq, address) not in self._ran:
            self._ran.add((seq, address))
            self._count += 1

    def _compare_hook(self, uc, address: int, size: int, user_data) -> None:
        """Record what the compare at `address` is about to compare."""
        if self.emulator.state is EmulatorState.EXIT or not self._blocks:
            return
        seq = len(self._blocks) - 1
        block = self._blocks[seq]
        index = block.index.get(address)
        if index is None:
            return
        facts = block.instructions[index]
        if facts.sources:
            self._values[(seq, address)] = self._compared(facts)

    def _special_hook(self, uc, address: int, size: int, user_data) -> None:
        """The emulator's code hook, at the few addresses it still runs at."""
        emu = self.emulator
        if address in self._interrupt_addresses:
            # The interrupt hook may trust curr_pc for this instruction.
            emu._sparse_pc_valid = True
        hooked = address in emu.function_hooks or address in emu.instruction_hooks
        before = emu.read_register("pc") if hooked else None
        # If this raises, it is the exit point or bound at `address`.
        self._special_address = address
        emu._code_callback(uc, address, size, user_data)
        self._special_address = None
        self._last_special = address
        if hooked and emu.read_register("pc") != before:
            # A hook sent execution elsewhere: the rest of the block does
            # not run. The hooked instruction itself is in the trace.
            self._cut_last_block(address, True)
        elif emu._sparse_stale and emu.state is not EmulatorState.EXIT:
            # A hook here registered a hook, bound or exit point, which
            # takes effect at once only if every instruction is hooked. Stop
            # before this instruction and carry on that way, without running
            # its hooks a second time.
            self._cut_last_block(address, False)
            self._skip_hooks_at = address
            self._stop_at_block(uc, address, size, "instructions")
