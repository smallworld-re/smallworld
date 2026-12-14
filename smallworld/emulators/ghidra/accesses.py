import typing

from ghidra.pcode.exec import PcodeExecutorStatePiece

# A space SmallWorld maps, as (Ghidra address space, flat base address).
MappedSpace = typing.Tuple[typing.Any, int]

# A varnode an op reaches memory through, and the space it lies in.
DirectAccess = typing.Tuple[typing.Any, MappedSpace]


def direct_accesses(
    op: typing.Any,
    mapped_space: typing.Callable[[int], typing.Optional[MappedSpace]],
) -> typing.Tuple[typing.List[DirectAccess], typing.Optional[DirectAccess]]:
    """Find the memory a p-code op reads and writes through its varnodes.

    A language reaches memory at a fixed address through a varnode in a
    memory space, which any op may take as an input or output: x86's
    ``inc dword [0x2000]`` adds to one, and the AVR's ``sbi`` ORs into one.
    LOAD and STORE are not covered here: they reach memory through an
    address they compute.

    Arguments:
        op: The p-code op.
        mapped_space: Finds the space SmallWorld maps for a Ghidra space ID,
            or None for a space it doesn't, such as registers or temporaries.

    Returns:
        The memory the op reads, once per varnode, and the memory it writes,
        if any.
    """
    inputs = list(op.getInputs())
    if op.getOpcode() in (op.BRANCH, op.CBRANCH, op.CALL):
        # The first input names where to go; the op doesn't read it.
        inputs = inputs[1:]

    reads: typing.List[DirectAccess] = []
    seen = set()
    for var in inputs:
        space = mapped_space(var.getSpace())
        if space is None:
            continue
        key = _key(var)
        if key not in seen:
            seen.add(key)
            reads.append((var, space))

    write = None
    out = op.getOutput()
    if out is not None:
        space = mapped_space(out.getSpace())
        if space is not None:
            write = (out, space)
    return reads, write


def _key(var: typing.Any) -> typing.Tuple[int, int, int]:
    return (var.getSpace(), var.getOffset(), var.getSize())


class InstructionAccesses:
    """The memory one instruction has reached through varnodes so far.

    An instruction reads memory once and writes it once, but its p-code may
    take the same varnode as an input to several ops - x86's ``inc dword
    [0x2000]`` reads it to add and to compute flags, and reads it again,
    once written, for more flags.  Only the first read runs the read hooks;
    later ones see the data they returned, or what the instruction wrote.
    A read that overlaps an earlier access without matching it exactly runs
    the hooks again.
    """

    def __init__(self) -> None:
        self.reads: typing.Dict[typing.Tuple[int, int, int], typing.Any] = {}
        self.written: typing.Set[typing.Tuple[int, int, int]] = set()


def step_direct_accesses(
    thread: typing.Any,
    op: typing.Any,
    reads: typing.List[DirectAccess],
    write: typing.Optional[DirectAccess],
    run: typing.Optional[typing.Callable[[typing.Any], None]],
    accesses: InstructionAccesses,
    read_hooks: typing.Callable[[typing.Any, MappedSpace], None],
    write_hooks: typing.Callable[[int, typing.Any], None],
) -> None:
    """Run a thread's current op, which reaches memory through varnodes, as
    a load and a store would: a read checks that the memory is mapped and
    runs the read hooks, whose data the op uses, and the write does the same
    with the write hooks before it lands.

    Arguments:
        thread: The Ghidra thread.
        op: The op; the thread's current one.
        reads: The memory it reads; see `direct_accesses`.
        write: The memory it writes, if any.
        run: Runs the op in place of Ghidra, as a userop SmallWorld
            implements; None lets Ghidra run it.
        accesses: What the instruction has reached so far.
        read_hooks: Checks a read and runs the read hooks, leaving what they
            return in its varnode.
        write_hooks: Checks a write and runs the write hooks, given its flat
            address and data, before it lands.
    """
    inspect = PcodeExecutorStatePiece.Reason.INSPECT
    state = thread.getState()
    touched = [var for var, _ in reads]
    if write is not None:
        touched.append(write[0])
    saved = [(var, state.getVar(var, inspect)) for var in touched]

    # Put what the read hooks return where the op reads it.
    for var, space in reads:
        key = _key(var)
        if key in accesses.written:
            continue
        if key in accesses.reads:
            state.setVar(var, accesses.reads[key])
            continue
        read_hooks(var, space)
        accesses.reads[key] = state.getVar(var, inspect)

    if run is None:
        thread.stepPcodeOp()
    else:
        run(op)
        thread.skipPcodeOp()

    result = None
    if write is not None:
        result = state.getVar(write[0], inspect)

    # A read leaves memory as it was, and the write hooks see memory before
    # the write, as they do a store's.
    for var, data in reversed(saved):
        state.setVar(var, data)
    if write is not None:
        var, (_, base) = write
        write_hooks(base + var.getOffset(), result)
        state.setVar(var, result)
        accesses.written.add(_key(var))
        accesses.reads.pop(_key(var), None)


__all__ = [
    "direct_accesses",
    "DirectAccess",
    "InstructionAccesses",
    "MappedSpace",
    "step_direct_accesses",
]
