import collections.abc
import hashlib
import json
import typing
from dataclasses import dataclass, field
from enum import Enum

from smallworld.instructions import BSIDMemoryReferenceOperand, RegisterOperand

CmpInfo = typing.Union[RegisterOperand, BSIDMemoryReferenceOperand, int]


@dataclass(frozen=True)
class CmpEntry:
    """One thing a comparison compares, with its observed value.

    `source` is a register or memory Operand for a location, or the int
    itself for an immediate. `value` is the concrete value read from the
    live emulator at the moment the compare was about to execute -- an
    immediate maps to itself; None means the location could not be read.

    Self-contained on purpose: the previous contract returned parallel
    lists ("cmp_values is index-aligned with cmp_info"), pushing the
    bookkeeping onto every consumer. The entries carry no lhs/rhs order
    -- they come from the use/def read SET, deduplicated (test al, al
    reports al once) and repr-sorted for run-to-run stability -- so no
    order is promised.
    """

    source: CmpInfo
    value: typing.Optional[int]


class TraceRes(Enum):
    ER_NONE = 0
    ER_BOUNDS = 1
    ER_MAX_INSNS = 2
    ER_FAIL = 3
    # Reached a designated exit point (e.g. the harnessed function's ret) -- a
    # clean, intended completion. Distinct from ER_BOUNDS, which is execution
    # escaping the allowed region (e.g. an indirect jump through a garbage
    # pointer). Both were formerly collapsed into ER_BOUNDS.
    ER_EXITPOINT = 4


# one element in a trace
@dataclass
class TraceElement:
    pc: int
    ic: int  # instruction count
    mnemonic: str
    op_str: str
    cmp: typing.List[CmpInfo]
    branch: bool
    immediates: typing.List[int]
    # Concrete value of each entry in `cmp`, read from the live emulator at the
    # moment this compare is about to execute (see get_cmp_info).  Index-aligned
    # with `cmp`: an immediate maps to itself, a register/memory operand to its
    # concrete integer value, or None if it could not be read.  Excluded from
    # eq/repr so it does not affect trace identity, comparison, or logging/golden
    # output, and so older pickled traces (which lack it) stay compatible.
    cmp_values: typing.List[typing.Optional[int]] = field(
        default_factory=list, compare=False, repr=False
    )

    def __str__(self):
        return f"{self.ic} 0x{self.pc:x} [{self.mnemonic} {self.op_str}] {self.cmp} {self.branch} {self.immediates}"

    # NOTE this is just used for logging. Can't un-jsonify
    def to_json(self):
        d = {
            "instruction_count": self.ic,
            "pc": self.pc,
            "instr": f"{self.mnemonic} {self.op_str}",
            "cmp": str(self.cmp),
            "branch": self.branch,
            "immediates": self.immediates,
        }
        return json.dumps(d)


class InstructionFacts:
    """What is the same every time one instruction runs.

    A trace decodes each distinct instruction once and keeps the result
    here; a :class:`TraceElement` is these facts plus where the instruction
    fell in the trace and, for a compare, the values it compared.
    """

    __slots__ = (
        "pc",
        "size",
        "raw",
        "mnemonic",
        "op_str",
        "branch",
        "delay_slot",
        "interrupts",
        "locations",
        "immediates",
        "sources",
    )

    def __init__(
        self,
        pc: int,
        raw: bytes,
        mnemonic: str,
        op_str: str,
        branch: bool,
        delay_slot: bool,
        interrupts: bool,
        locations: typing.Sequence[typing.Any],
        immediates: typing.Sequence[int],
    ):
        self.pc = pc
        self.raw = raw
        self.size = len(raw)
        self.mnemonic = mnemonic
        self.op_str = op_str
        # A conditional branch
        self.branch = branch
        # The next instruction is this one's delay slot
        self.delay_slot = delay_slot
        # This instruction raises an interrupt when it runs (svc, int, ...)
        self.interrupts = interrupts
        # What a compare reads: register and memory operands, then immediates
        self.locations = tuple(locations)
        self.immediates = tuple(immediates)
        self.sources: typing.Tuple[CmpInfo, ...] = self.locations + self.immediates

    @property
    def compare(self) -> bool:
        """True if this instruction compares something."""
        return bool(self.sources)

    def element(
        self, ic: int, values: typing.Optional[typing.List[typing.Optional[int]]] = None
    ) -> TraceElement:
        """The trace element for one execution of this instruction."""
        return TraceElement(
            self.pc,
            ic,
            self.mnemonic,
            self.op_str,
            list(self.sources),
            self.branch,
            list(self.immediates),
            values if values is not None else [],
        )


class BlockFacts:
    """A run of instructions the emulator executes as one unit."""

    __slots__ = (
        "address",
        "size",
        "raw",
        "instructions",
        "index",
        "pc_digest",
        "optional",
    )

    def __init__(
        self,
        address: int,
        raw: bytes,
        instructions: typing.Sequence[InstructionFacts],
        optional: typing.Collection[int] = (),
    ):
        self.address = address
        self.raw = raw
        self.size = len(raw)
        self.instructions = tuple(instructions)
        # The pcs of instructions that do not run every time the block does
        # (those under a Thumb IT instruction); a trace has to say which did.
        self.optional = frozenset(optional)
        # Where in the block the instruction at a pc is
        self.index = {f.pc: i for i, f in enumerate(self.instructions)}
        # What the block adds to a trace digest when all of it ran
        self.pc_digest = b"".join(str(f.pc).encode("utf-8") for f in self.instructions)

    def __len__(self) -> int:
        return len(self.instructions)


class BlockTrace(collections.abc.Sequence):
    """A trace kept as the blocks that ran, read as its instructions.

    Reads like the list of :class:`TraceElement` a trace has always been
    (length, iteration, indexing), but holds one reference per block
    executed, so a long trace costs little until something walks it.
    :meth:`pcs` and :attr:`executed` answer the common questions without
    building any elements.

    The parts, in order: ``head``, elements recorded before block tracing
    began; the blocks; ``tail``, elements recorded after it ended.
    """

    def __init__(
        self,
        head: typing.List[TraceElement],
        blocks: typing.List[BlockFacts],
        cuts: typing.Dict[int, int],
        values: typing.Dict[typing.Tuple[int, int], typing.List[typing.Optional[int]]],
        tail: typing.List[TraceElement],
        ran: typing.Optional[typing.Set[typing.Tuple[int, int]]] = None,
    ):
        self.head = head
        self.blocks = blocks
        # For a block that did not run to its end, by its position in
        # ``blocks``: how far it got, as a count of its instructions.
        self.cuts = cuts
        # Compared values, by (position in ``blocks``, pc). Empty if they
        # were not collected.
        self.values = values
        self.tail = tail
        # Which of the blocks' optional instructions ran, as (position in
        # ``blocks``, pc).
        self.ran = ran if ran is not None else set()
        self._length = len(head) + len(tail)
        for seq, block in enumerate(blocks):
            if block.optional:
                self._length += sum(1 for _ in self._executed(seq, block))
            else:
                self._length += cuts.get(seq, len(block.instructions))
        self._elements: typing.Optional[typing.List[TraceElement]] = None

    def _executed(
        self, seq: int, block: BlockFacts
    ) -> typing.Iterator[InstructionFacts]:
        """The instructions of the block at `seq` that ran."""
        instructions = block.instructions
        if seq in self.cuts:
            instructions = instructions[: self.cuts[seq]]
        if not block.optional:
            return iter(instructions)
        optional = block.optional
        ran = self.ran
        return (f for f in instructions if f.pc not in optional or (seq, f.pc) in ran)

    @property
    def executed(
        self,
    ) -> typing.Iterator[typing.Tuple[BlockFacts, typing.List[InstructionFacts]]]:
        """Each block entered, with those of its instructions that ran."""
        for seq, block in enumerate(self.blocks):
            yield block, list(self._executed(seq, block))

    def pcs(self) -> typing.Iterator[int]:
        """The pc of each instruction, in order."""
        for te in self.head:
            yield te.pc
        for seq, block in enumerate(self.blocks):
            for facts in self._executed(seq, block):
                yield facts.pc
        for te in self.tail:
            yield te.pc

    def digest(self) -> str:
        """The digest of the pcs, as a trace hint carries it."""
        m = hashlib.md5()
        for te in self.head:
            m.update(str(te.pc).encode("utf-8"))
        cuts = self.cuts
        for seq, block in enumerate(self.blocks):
            if seq in cuts or block.optional:
                for facts in self._executed(seq, block):
                    m.update(str(facts.pc).encode("utf-8"))
            else:
                m.update(block.pc_digest)
        for te in self.tail:
            m.update(str(te.pc).encode("utf-8"))
        return m.hexdigest()

    def __len__(self) -> int:
        return self._length

    def __iter__(self) -> typing.Iterator[TraceElement]:
        if self._elements is not None:
            yield from self._elements
            return
        yield from self.head
        ic = len(self.head)
        values = self.values
        for seq, block in enumerate(self.blocks):
            for facts in self._executed(seq, block):
                if facts.sources:
                    yield facts.element(ic, values.get((seq, facts.pc)))
                else:
                    yield facts.element(ic)
                ic += 1
        yield from self.tail

    def __getitem__(self, index):
        if self._elements is None:
            self._elements = list(self)
        return self._elements[index]
