import typing

import capstone

from ... import exceptions
from ..platforms import Architecture, Byteorder
from .platformdef import PlatformDef, RegisterAliasDef, RegisterDef

TRICORE_PROGRAM_COUNTER_REGISTER = "pc"
TRICORE_STATUS_REGISTER = "psw"
TRICORE_STACK_POINTER_ALIAS = "sp"
TRICORE_STACK_POINTER_REGISTER = "a10"
TRICORE_RETURN_ADDRESS_ALIAS = "ra"
TRICORE_LINK_REGISTER_ALIAS = "lr"
TRICORE_RETURN_ADDRESS_REGISTER = "a11"
TRICORE_RETURN_VALUE_REGISTER = "d2"
TRICORE_INTEGER_ARGUMENT_REGISTERS = ("d4", "d5", "d6", "d7")
TRICORE_POINTER_ARGUMENT_REGISTERS = ("a4", "a5", "a6", "a7")

# Core special-function registers that calls, returns and traps use. `call`
# saves the upper context to the context save area (CSA) block that FCX names
# and links it from PCXI; `ret` restores it. LCX marks the last free block.
# Traps vector through BTV, interrupts through BIV, and ISP is the interrupt
# stack. A harness that runs code making calls has to set up FCX and LCX.
TRICORE_CONTEXT_REGISTERS = (
    "pcxi",
    "fcx",
    "lcx",
    "btv",
    "biv",
    "isp",
    "icr",
    "syscon",
)

# The upper context, in the order `call` stores it to a CSA block.
TRICORE_UPPER_CONTEXT = (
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

# The lower context, in the order `stlcx` stores it.
TRICORE_LOWER_CONTEXT = (
    "pcxi",
    "a11",
    "a2",
    "a3",
    "d0",
    "d1",
    "d2",
    "d3",
    "a4",
    "a5",
    "a6",
    "a7",
    "d4",
    "d5",
    "d6",
    "d7",
)

# `ldlcx` and `lducx` load all but their context's first two words: PCXI,
# and A11 or PSW.
TRICORE_CONTEXT_FIRST_LOADED = 2

# User ops in Ghidra's TriCore sleigh for instructions that only synchronize
# or maintain caches, which have no effect in emulation.
TRICORE_NOP_USEROPS = frozenset(
    {
        "isync",
        "dsync",
        "cache_address_ivld",
        "cache_address_wb",
        "cache_address_wi",
        "cache_index_ivld",
        "cache_index_wb",
        "cache_index_wi",
    }
)

# The context management (class 3) traps, by trap identification number,
# that SmallWorld's TriCore language patch raises with its `context_trap`
# user op from `svlcx`, `rslcx` and `bisr`.
TRICORE_CONTEXT_TRAPS = {
    1: "TriCore free context list depleted: FCX reached LCX",
    4: "TriCore free context list underflow: FCX is zero",
    5: "TriCore context list underflow: PCXI is zero",
    6: "TriCore context type error: PCXI names an upper context",
}

# A context link (FCX, LCX and PCXI's low bits) holds a CSA block's address
# bits 31:28 in bits 19:16 and its bits 21:6 in bits 15:0.
TRICORE_CSA_LINK_MASK = 0xFFFFF

# PCXI's upper-context bit, for TriCore 1.6. `ret` traps if it's clear.
TRICORE_PCXI_UL = 1 << 20

# `ret` keeps PSW bits 25:24 rather than restore them.
TRICORE_PSW_KEPT_BY_RET = 0x03000000


def tricore_csa_address(link: int) -> int:
    """The address of the CSA block that a context link names."""
    return ((link & 0xF0000) << 12) | ((link & 0xFFFF) << 6)


def tricore_return_address(emulator: typing.Any, pop: bool = False) -> int:
    """Read the return address a TriCore `call` left, or return as `ret` does.

    `call` leaves the return address in A11 and saves the caller's upper
    context to the CSA block that PCXI then names. With ``pop``, this also
    does the rest of `ret`: it restores the upper context from that block
    (including A11 and PCXI, but not PSW bits 25:24) and puts the block back
    on the free list. A function hook that returns without it leaves the
    caller's context saved, and the caller's own `ret` then returns to the
    hook's return address a second time.

    This assumes the function was reached by `call`, `calla` or `calli`, not
    by `fcall`, which saves only A11, to the stack.

    Unlike `ret`, this does not check PCXI's UL bit, which says the block
    holds an upper context: a Unicorn without SmallWorld's patch keeps it
    where TriCore 1.3 has it, in bit 22 rather than 20. The `call` that
    reached the function always saves an upper context, so only a harness
    that starts at the function, or a model that changes PCXI, can make the
    block a lower one; that block is then restored as if it were upper.

    Arguments:
        emulator: The emulator to read from.
        pop: Whether to also restore the caller's context, as `ret` does.

    Returns:
        The return address.

    Raises:
        EmulationExecExceptionFailure: If ``pop`` and there is no saved
            context to restore (PCXI is zero), where `ret` would trap.
    """
    ret = emulator.read_register("a11") & ~1
    if not pop:
        return ret

    pcxi = emulator.read_register("pcxi")
    pc = emulator.read_register("pc")
    if not pcxi & TRICORE_CSA_LINK_MASK:
        raise exceptions.EmulationExecExceptionFailure(
            "TriCore context list underflow: PCXI is zero", pc
        )
    address = tricore_csa_address(pcxi)
    block = emulator.read_memory(address, 4 * len(TRICORE_UPPER_CONTEXT))
    fcx = emulator.read_register("fcx")
    emulator.write_memory(address, fcx.to_bytes(4, "little"))
    emulator.write_register("fcx", pcxi & TRICORE_CSA_LINK_MASK)

    psw = emulator.read_register("psw")
    for i, name in enumerate(TRICORE_UPPER_CONTEXT):
        value = int.from_bytes(block[4 * i : 4 * i + 4], "little")
        if name == "psw":
            value = (value & ~TRICORE_PSW_KEPT_BY_RET) | (psw & TRICORE_PSW_KEPT_BY_RET)
        emulator.write_register(name, value)
    return ret


# SmallWorld uses both `ra` and `lr` names for the same architectural A11
# register. Keep the alias mapping centralized so every engine exposes the same
# ABI surface and return-register vocabulary.
TRICORE_REGISTER_ALIASES = {
    TRICORE_STACK_POINTER_ALIAS: TRICORE_STACK_POINTER_REGISTER,
    TRICORE_RETURN_ADDRESS_ALIAS: TRICORE_RETURN_ADDRESS_REGISTER,
    TRICORE_LINK_REGISTER_ALIAS: TRICORE_RETURN_ADDRESS_REGISTER,
}


class TriCore(PlatformDef):
    architecture = Architecture.TRICORE
    byteorder = Byteorder.LITTLE
    ghidra_language_id = "tricore:LE:32:default"

    address_size = 4

    capstone_arch = capstone.CS_ARCH_TRICORE
    # TriCore 1.6.1 (AURIX TC2xx): PANDA and Unicorn run QEMU's tc27x, and
    # Ghidra's sleigh lacks TriCore 1.6.2's additions, such as popcnt.w.
    capstone_mode = capstone.CS_MODE_TRICORE_161

    conditional_branch_mnemonics = {
        "jge",
        "jgez",
        "jgtz",
        "jle",
        "jlez",
        "jlt",
        "jltz",
        "jne",
        "jnz",
        "jz",
    }

    compare_mnemonics = {
        "eq",
        "ge",
        "ge.u",
        "lt",
        "lt.u",
        "ne",
    }

    pc_register = TRICORE_PROGRAM_COUNTER_REGISTER
    sp_register = TRICORE_STACK_POINTER_ALIAS

    general_purpose_registers = (
        [f"d{i}" for i in range(0, 16)]
        + [f"a{i}" for i in range(0, 10)]
        + [f"a{i}" for i in range(12, 16)]
    )

    registers = {
        **{f"d{i}": RegisterDef(name=f"d{i}", size=4) for i in range(0, 16)},
        **{f"a{i}": RegisterDef(name=f"a{i}", size=4) for i in range(0, 16)},
        **{
            alias: RegisterAliasDef(name=alias, parent=parent, size=4, offset=0)
            for alias, parent in TRICORE_REGISTER_ALIASES.items()
        },
        TRICORE_PROGRAM_COUNTER_REGISTER: RegisterDef(
            name=TRICORE_PROGRAM_COUNTER_REGISTER, size=4
        ),
        TRICORE_STATUS_REGISTER: RegisterDef(name=TRICORE_STATUS_REGISTER, size=4),
        **{name: RegisterDef(name=name, size=4) for name in TRICORE_CONTEXT_REGISTERS},
    }
