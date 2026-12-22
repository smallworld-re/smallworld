import copy
import logging
import pathlib
import random

import smallworld
from smallworld import hinting
from smallworld.analyses import TraceExecution
from smallworld.analyses.trace_execution import TraceMode
from smallworld.hinting.hints import TraceExecutionHint

# Every way of tracing has to give the trace that stepping gives: stepping is
# the reference, and the others exist only to be faster.

smallworld.logging.setup_logging(level=logging.ERROR)

platform = smallworld.platforms.Platform(
    smallworld.platforms.Architecture.X86_64, smallworld.platforms.Byteorder.LITTLE
)
path = pathlib.Path(__file__).parent.resolve()

ENTRY_POINT = 0x2159
EXIT_POINT = 0x225A
UNMAPPED = 0x7000000


def make_machine(buflen, seed, map_buffer=True):
    machine = smallworld.state.Machine()
    cpu = smallworld.state.cpus.CPU.for_platform(platform)
    code = smallworld.state.memory.code.Executable.from_elf(
        open(f"{path}/ahme-x86_64", "rb"), address=0x1000
    )
    machine.add(code)
    stack = smallworld.state.memory.stack.Stack.for_platform(platform, 0x10000, 0x4000)
    machine.add(stack)
    cpu.rsp.set(stack.get_pointer())
    cpu.rip.set(ENTRY_POINT)
    machine.add(cpu)
    machine.add_exit_point(EXIT_POINT)
    if map_buffer:
        heap = smallworld.state.memory.heap.BumpAllocator(0x20000, 0x10000)
        machine.add(heap)
        random.seed(seed)
        # the program takes different branches on bytes that are 42
        data = bytes(random.choice([42, random.randint(0, 255)]) for _ in range(buflen))
        cpu.rdi.set_content(heap.allocate_bytes(data, "buf"))
    else:
        cpu.rdi.set_content(UNMAPPED)
    cpu.esi.set_content(buflen)
    cpu.rdx.set_content(0)
    return machine


def trace(machine, num_insns, **kwargs):
    hints = []
    hinter = hinting.Hinter()
    hinter.register(TraceExecutionHint, hints.append)
    analysis = TraceExecution(hinter, num_insns=num_insns, **kwargs)
    analysis.run(copy.deepcopy(machine))
    assert len(hints) == 1
    return hints[0], analysis


def summary(hint):
    return (
        hint.emu_result,
        hint.trace_digest,
        type(hint.exception).__name__,
        str(hint.exception),
        [
            (
                te.pc,
                te.ic,
                te.mnemonic,
                te.op_str,
                repr(te.cmp),
                te.branch,
                list(te.immediates),
                list(te.cmp_values),
            )
            for te in hint.trace
        ],
    )


MODES = [
    ("free_run", {"mode": TraceMode.FREE_RUN}),
    ("free_run_block", {"mode": TraceMode.FREE_RUN_BLOCK}),
    (
        "free_run_block, lazy trace",
        {"mode": TraceMode.FREE_RUN_BLOCK, "expand_trace": False},
    ),
    ("default", {}),
]

# (label, buflen, map the buffer, instruction budget)
CASES = [
    ("runs to the exit point", 47, True, 100000),
    ("runs out of budget", 47, True, 100),
    ("budget of one", 47, True, 1),
    ("budget of two", 47, True, 2),
    ("budget ends inside a loop", 200, True, 1234),
    ("one byte buffer", 1, True, 100000),
    ("reads an unmapped buffer", 20, False, 100000),
]

if __name__ == "__main__":
    num_expected = 0
    num_unexpected = 0

    def expected(cond, msge, msgu):
        global num_expected, num_unexpected
        if cond:
            print(f"EXPECTED  {msge}")
            num_expected += 1
            return True
        else:
            print(f"UNEXPECTED {msgu}")
            num_unexpected += 1
            return False

    for label, buflen, map_buffer, num_insns in CASES:
        machine = make_machine(buflen, 1234, map_buffer)
        for compare_values in (True, False):
            what = f"{label}, compare_values={compare_values}"
            reference, _ = trace(
                machine, num_insns, mode=TraceMode.STEP, compare_values=compare_values
            )
            want = summary(reference)
            for name, kwargs in MODES:
                hint, analysis = trace(
                    machine, num_insns, compare_values=compare_values, **kwargs
                )
                expected(
                    summary(hint) == want,
                    f"{what}: {name} trace is the stepped trace "
                    f"({reference.emu_result.name}, {len(reference.trace)} instructions)",
                    f"{what}: {name} trace is not the stepped trace",
                )
            if not compare_values:
                expected(
                    all(len(te.cmp_values) == 0 for te in reference.trace),
                    f"{what}: no compare values collected",
                    f"{what}: compare values collected",
                )

    # the values compared are there by default
    hint, _ = trace(make_machine(47, 1234), 200)
    expected(
        any(len(te.cmp_values) > 0 for te in hint.trace),
        "compare values are collected by default",
        "no compare values collected by default",
    )

    # the lazy trace acts as a list
    hint, _ = trace(
        make_machine(47, 1234), 500, mode=TraceMode.FREE_RUN_BLOCK, expand_trace=False
    )
    full, _ = trace(make_machine(47, 1234), 500, mode=TraceMode.STEP)
    expected(
        len(hint.trace) == len(full.trace)
        and hint.trace[-1].pc == full.trace[-1].pc
        and [te.pc for te in hint.trace[10:20]] == [te.pc for te in full.trace[10:20]],
        "lazy trace supports len, indexing and slicing",
        "lazy trace does not act as a list",
    )

    expected(
        num_unexpected == 0,
        "No unexpected results",
        f"{num_unexpected} unexpected results",
    )
