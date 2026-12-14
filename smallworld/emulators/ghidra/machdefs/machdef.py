import abc
import typing

import claripy
from ghidra.app.plugin.processors.sleigh import SleighLanguageProvider
from ghidra.program.model.lang import Language, LanguageID, Register
from ghidra.program.model.pcode import PcodeOp
from java.math import BigInteger

from .... import exceptions, platforms, utils
from ....platforms.defs.platformdef import PlatformDef

Userop = typing.Callable[[typing.Any, str, typing.Sequence[int]], typing.Optional[int]]
"""A userop SmallWorld runs itself: ``(emulator, mnemonic, args) -> output``."""


class GhidraWrites:
    """What changed machine state, for a machine definition to act on.

    The Ghidra emulator records every register and memory write - by an
    instruction's p-code, or through its API by a hook, a model or the
    harness - and hands the record to
    :meth:`GhidraMachineDef.update_derived_state`.
    """

    def __init__(self) -> None:
        self.registers: typing.Set[typing.Tuple[int, int]] = set()
        """Registers written, as (offset, size) in Ghidra's register space."""

        self.memory: typing.Set[typing.Tuple[int, int]] = set()
        """Memory written, as (flat address, size)."""

    def __bool__(self) -> bool:
        return bool(self.registers or self.memory)

    def wrote_register(self, offset: int) -> bool:
        """Whether the register byte at offset was written."""
        return any(start <= offset < start + size for start, size in self.registers)

    def wrote_memory(self, start: int, end: int) -> typing.Set[int]:
        """The flat addresses in [start, end) that were written."""
        written: typing.Set[int] = set()
        for address, size in self.memory:
            written.update(range(max(address, start), min(address + size, end)))
        return written


class GhidraMachineDef:
    """Container class for ghdra architecture-specific definitions"""

    @property
    @abc.abstractmethod
    def arch(self) -> platforms.Architecture:
        """The architecture ID"""
        raise NotImplementedError("This is an abstract method")

    @property
    @abc.abstractmethod
    def byteorder(self) -> platforms.Byteorder:
        """The byte order"""
        raise NotImplementedError("This is an abstract method")

    @property
    def language_id(self) -> str:
        """The Pcode (SLEIGH) language id for this machine.

        Sourced from the platform definition -- the single, JVM-free home
        for this datum -- rather than duplicated on each machine def.
        """
        platdef = PlatformDef.for_platform(
            platforms.Platform(self.arch, self.byteorder)
        )
        lang = platdef.ghidra_language_id
        assert lang is not None, (
            f"{type(platdef).__name__} has no ghidra_language_id for "
            f"{self.arch}:{self.byteorder}"
        )
        return lang

    # Does Pcode support single-instruction stepping for this ISA.
    #
    # Instructions with delay slots can't be lifted into Pcode
    # without also lifting the instruction in the delay slot.
    #
    # This flag indicates that this machine uses such instructions,
    # and is not safe to step in this manner
    supports_single_step: bool = True

    # Does this machine correct the p-code Ghidra produces for an instruction.
    #
    # When set, the emulators ask `pcode_fixes()` for replacements before
    # running each instruction's p-code.
    fixes_pcode: bool = False

    def pcode_fixes(self, code: typing.Sequence[PcodeOp]) -> typing.Dict[int, PcodeOp]:
        """Replacements for ops in one instruction's p-code.

        Any op can be replaced, the first included.  A replacement runs as
        it is, without the emulator's usual inspection of the op it stands
        in for: it gets no memory hooks, no unmapped-memory check, and no
        symbolic fork.  So a replacement must not branch and must not
        access the default (memory) space.

        Arguments:
            code: The p-code ops of the instruction about to run

        Returns:
            A map from an index in `code` to the op to run in its place.
        """
        return {}

    #: Address spaces SmallWorld's flat memory map covers, as
    #: (Ghidra space name, flat base address, size).  None means the
    #: language's default space alone, at flat address 0, which is every
    #: von Neumann machine.  A Harvard machine such as the 8051 lists each of
    #: its spaces, and the emulator translates between the two.  The default
    #: (code) space must sit at flat address 0, so the program counter is a
    #: flat address too.  A space listed with the same flat range as an
    #: earlier one is a view of its bytes, as the AVR's byte-addressed
    #: ``codebyte`` is of its word-addressed ``code``.
    address_spaces: typing.Optional[typing.Tuple[typing.Tuple[str, int, int], ...]] = (
        None
    )

    #: Flat ranges, as (start, end), of memory the language uses as
    #: registers, as the AVR's maps r0-r31 into data memory.  An
    #: instruction's register operands there are not memory accesses: no
    #: memory hook sees them.  A load or store through a pointer that
    #: reaches them is.  The machine definition maps them, in
    #: :meth:`initialize_state`.
    register_memory: typing.Tuple[typing.Tuple[int, int], ...] = ()

    #: Flat ranges, as (start, end), that hold the CPU's general registers
    #: and nothing else, as the AVR's r0-r31 do.  Writing memory there would
    #: overwrite registers the harness set through the CPU - which is
    #: applied first - so the emulator refuses it.
    register_file: typing.Tuple[typing.Tuple[int, int], ...] = ()

    def initialize_state(self, emulator: typing.Any) -> None:
        """Set machine state the hardware fixes before emulation starts.

        Called once, when the emulator is created, before any state is
        applied to it, so the harness can still override what this writes.
        Most machines have nothing to set.

        Arguments:
            emulator: The emulator.
        """
        pass

    def before_instruction(self, emulator: typing.Any) -> None:
        """Act between two instructions, before the next one is fetched.

        Called once before every instruction, before the emulator reads PC,
        so it may redirect execution - as an interrupt does.  Most machines
        have nothing to do.

        Arguments:
            emulator: The emulator.
        """
        pass

    def after_instruction(
        self, emulator: typing.Any, address: int, fell_through: bool
    ) -> None:
        """Act after an instruction, before the emulator checks where it
        went against its exit points and bounds.

        Called once after every instruction the emulator runs (not after a
        function hook), so it may redirect execution, as a zero-overhead
        loop does at its end.  Most machines have nothing to do.

        Arguments:
            emulator: The emulator.
            address: The instruction's address.
            fell_through: Whether it continued to the next instruction,
                rather than taking a branch; a branch to the very next
                instruction is still taken.
        """
        pass

    def redirect_store(self, emulator: typing.Any, address: int, data: bytes) -> bool:
        """Perform an instruction's store some other way, as the hardware does.

        Called for each store an instruction makes through a computed
        address, before memory hooks see it.  A machine whose hardware sends
        such a store elsewhere - as an 8051 device writing its own flash
        sends MOVX stores to code memory rather than XDATA - performs it, and
        the emulator skips the store.  Most machines never redirect one.

        Arguments:
            emulator: The emulator.
            address: The flat address stored to.
            data: The bytes stored.

        Returns:
            Whether the store was performed, so the emulator must skip it.
        """
        return False

    def update_derived_state(
        self, emulator: typing.Any, writes: typing.Optional["GhidraWrites"] = None
    ) -> None:
        """Recompute machine state the SLEIGH language leaves out.

        Called after every instruction, and before one whenever anything
        was written since - by the harness, by taking an interrupt, or by
        an instruction hook - so state the hardware derives continuously
        from other state - such as the 8051's parity flag, a function of
        the accumulator - is current whenever an instruction reads it, and
        whenever the user reads it after a step.  What the harness writes
        between steps updates derived state at the next step.  Most machines
        have none.

        Arguments:
            emulator: The emulator.
            writes: What was written since the last call, by instructions,
                hooks, models or the harness; None if unknown, as on the
                first call.  What this method itself writes is left out.
        """
        pass

    # Size in bytes of an offset into the default address space, where that
    # differs from the platform's pointer size (`PlatformDef.address_size`).
    ram_address_size: typing.Optional[int] = None

    # Userops the emulator steps over instead of running,
    # for SLEIGH that calls a userop Ghidra's emulator can't run
    # on this language.
    nop_userops: typing.FrozenSet[str] = frozenset()

    # Userops SmallWorld runs itself, for SLEIGH that calls a userop Ghidra's
    # emulator can't run on this language. Each maps to a function taking the
    # emulator, the instruction's mnemonic and the userop's arguments as
    # unsigned integers, and returning its output's value, or None for a
    # userop with no output.
    userops: typing.Mapping[str, Userop] = {}

    @property
    def context(self) -> typing.Dict[str, int]:
        """Starting values for context fields, as {name: value}, where they
        differ from the language's defaults.

        Some sleigh languages hold several encodings and pick one with a
        context field that branches can change. The emulator sets these once,
        when it creates its thread; after that the program's own jumps change
        them. Sourced from the platform definition, which the p-code use/def
        analysis also reads.
        """
        platdef = PlatformDef.for_platform(
            platforms.Platform(self.arch, self.byteorder)
        )
        return platdef.ghidra_context

    # A context field that a pc written with its low bit set selects.
    #
    # On ISAs that mark the instruction set in the low bit of a jump target
    # (MIPS's ISA bit), writing an odd pc sets this field to 1 and stores the
    # even address. An even pc leaves the field as it is.
    isa_bit_context: typing.Optional[str] = None

    # Registers whose halves Ghidra holds in the opposite order to the
    # architecture, for a language that lays out its registers for the other
    # byte order.
    swapped_halves: typing.FrozenSet[str] = frozenset()

    # Bits of a register that the language keeps in registers of their own,
    # as {register: {bit: SLEIGH register}}. Each SLEIGH register holds its
    # bit as a 0 or 1 byte, or is a one-bit context field; reads merge the
    # bits in, and writes split them back out.
    split_bits: typing.Mapping[str, typing.Mapping[int, str]] = {}

    _registers: typing.Dict[str, typing.Optional[str]]

    def apply_context(self, thread) -> None:
        """Set this machine's starting context fields on a p-code thread."""
        for name, field in self.context.items():
            self.write_context(thread, self.language.getRegister(name), field)

    def read_context(self, thread, reg: Register) -> int:
        """Read a context field from a p-code thread's decode context."""
        value = thread.getContext().getRegisterValue(reg)
        if value is None or not value.hasValue():
            return 0
        return int(value.getUnsignedValue().longValue())

    def write_context(self, thread, reg: Register, field: int) -> None:
        """Write a context field into a p-code thread's decode context."""
        bits = reg.getBitLength()
        if not 0 <= field < 1 << bits:
            # Ghidra would keep only the field's low bits, without a word.
            raise ValueError(
                f"context field {reg.getName()} is {bits} bits wide; "
                f"{field} does not fit"
            )
        value = thread.getContext().assign(reg, BigInteger.valueOf(field))
        thread.overrideContext(value)

    def pc_to_engine(self, thread, pc: int) -> int:
        """Convert SmallWorld's pc to the address to store in a p-code thread.

        Applies the ISA bit: an odd pc selects the alternate instruction set,
        and the address stored is even.

        Arguments:
            thread: The p-code thread
            pc: The address of the next instruction, with any ISA bit

        Returns:
            The value to write to the pc register
        """
        if self.isa_bit_context is not None and pc & 1:
            self.write_context(
                thread, self.language.getRegister(self.isa_bit_context), 1
            )
            return pc & ~1
        return pc

    def __init__(self):
        # Load the Pcode language definition
        slp = SleighLanguageProvider.getSleighLanguageProvider()
        langID = LanguageID(self.language_id)
        self.language: Language = slp.getLanguage(langID)
        assert self.language is not None

    def userop_name(self, op) -> typing.Optional[str]:
        """The name of the userop this p-code op calls, if it calls one."""
        if op.getOpcode() != op.CALLOTHER:
            return None
        return str(self.language.getUserDefinedOpName(int(op.getInput(0).getOffset())))

    def is_nop_userop(self, op) -> bool:
        """Whether this p-code op calls one of `nop_userops`."""
        if not self.nop_userops:
            return False
        return self.userop_name(op) in self.nop_userops

    def userop(self, op) -> typing.Optional["Userop"]:
        """The implementation of the userop this p-code op calls, if SmallWorld
        has one."""
        if not self.userops:
            return None
        name = self.userop_name(op)
        return None if name is None else self.userops.get(name)

    def pcode_reg(self, name: str) -> Register:
        if name not in self._registers:
            raise KeyError(f"Unknown register for {self.arch}:{self.byteorder}: {name}")
        if self._registers[name] is None:
            raise exceptions.UnsupportedRegisterError(
                f"Register {name} not recognized by pcode for {self.arch}:{self.byteorder}"
            )
        reg = self.language.getRegister(self._registers[name])
        assert reg is not None, name
        return reg

    def fix_register_bytes(self, name: str, data: bytes) -> bytes:
        """Convert a register's bytes between Ghidra's order and ours

        This is its own inverse, so it serves for reads and writes.
        """
        if name not in self.swapped_halves:
            return data
        half = len(data) // 2
        return data[half:] + data[:half]

    def fix_register_bv(self, name: str, bv: claripy.ast.bv.BV) -> claripy.ast.bv.BV:
        """:meth:`fix_register_bytes` for a symbolic value"""
        if name not in self.swapped_halves:
            return bv
        half = bv.size() // 2
        return claripy.Concat(bv[half - 1 : 0], bv[bv.size() - 1 : half])

    @classmethod
    def for_platform(cls, platform: platforms.Platform):
        """Find the appropriate MachineDef for your architecture

        Arguments:
            arch: The architecture ID you want
            byteorder: The byteorderness you want

        Returns:
            An instance of the appropriate MachineDef

        Raises:
            ValueError: If no MachineDef subclass matches your request
        """
        try:
            return utils.find_subclass(
                cls,
                lambda x: x.arch == platform.architecture
                and x.byteorder == platform.byteorder,
            )
        except ValueError as e:
            # find_subclass raises ValueError for the no-match case; narrow to
            # it so a genuine error from the matched MachineDef's __init__ (or
            # KeyboardInterrupt/SystemExit) propagates instead of being masked.
            raise ValueError(f"No machine model for {platform}") from e
