import functools
import logging
import typing

import claripy
import jpype
from ghidra.pcode.emu import PcodeEmulator, PcodeThread
from ghidra.pcode.emulate import InstructionDecodeException
from ghidra.pcode.exec import (
    DecodePcodeExecutionException,
    PcodeExecutionException,
    PcodeExecutorStatePiece,
    SleighLinkException,
)
from ghidra.program.model.address import AddressRangeImpl
from ghidra.program.model.pcode import Varnode

from ... import exceptions, platforms, utils
from ..emulator import Emulator
from ..hookable import check_hookable_range, ranges_overlap
from .accesses import InstructionAccesses, direct_accesses, step_direct_accesses
from .machdefs import GhidraMachineDef
from .machdefs.machdef import GhidraWrites
from .typing import AbstractGhidraEmulator

log = logging.getLogger(__name__)


def missing_userop(error) -> bool:
    """Whether a ``PcodeExecutionException`` is Ghidra's for a userop that
    neither its emulator nor the machine definition implements."""
    return isinstance(error.getCause(), SleighLinkException)


def unsupported_userop(error, pc: int) -> exceptions.EmulationExecUnsupportedFailure:
    """The SmallWorld exception for a `missing_userop`. The instruction is
    the platform's, so this is the emulator falling short, not the program."""
    return exceptions.EmulationExecUnsupportedFailure(
        f"Instruction at {hex(pc)} isn't supported: {error.getMessage()}", pc
    )


class GhidraEmulator(AbstractGhidraEmulator):
    name = "pcode-emulator"
    description = "Emulator based on pyghidra and pcode"
    version = "0.0.1"

    # Convert bytes into a JPype byte[]
    # bytes and bytearray are considered variants of String by JPype
    bytes_py_to_java = jpype.JByte[:]

    @staticmethod
    def bytes_java_to_py(val: jpype.JByte[:]):
        # Convert a JPype byte[] into a bytes object
        bytelist = list(
            map(lambda x: x.numerator if x.numerator >= 0 else 256 + x.numerator, val)
        )
        return bytes(bytelist)

    def __init__(self, platform: platforms.Platform):
        super().__init__(platform)
        self.platform: platforms.Platform = platform
        self.platdef: platforms.PlatformDef = platforms.PlatformDef.for_platform(
            platform
        )
        self.machdef: GhidraMachineDef = GhidraMachineDef.for_platform(platform)
        # Whether the machine may redirect stores, and whether it derives
        # state from what instructions write; most do neither, and asking
        # costs every store a read of its address and data, and every op a
        # look at what it writes.
        self._redirects_stores = (
            type(self.machdef).redirect_store is not GhidraMachineDef.redirect_store
        )
        self._tracks_writes = (
            type(self.machdef).update_derived_state
            is not GhidraMachineDef.update_derived_state
        )

        self._emu: PcodeEmulator = PcodeEmulator(self.machdef.language)
        # The default address space is fixed for the emulator's lifetime;
        # cache it so per-pcode-op handlers don't re-cross the JPype boundary.
        self._default_space = self.machdef.language.getDefaultSpace()
        # The pc register holds an address in the default space's units -
        # words on a word-addressed machine such as the AVR - but SmallWorld's
        # pc is a byte address, as code addresses in the flat map are.
        self._pc_unit: int = int(self._default_space.getAddressableUnitSize())
        self._init_address_spaces()
        # Set up the context configuration.
        # This includes execution mode information,
        # and isn't automatically propagated to the thread.
        self._thread.overrideContextWithDefault()
        self.machdef.apply_context(self._thread)

        self._memory_map = utils.RangeCollection()

        # What has been written since the machine definition last updated
        # derived state; None until its first update.  Its own writes there
        # are not recorded.
        self._writes: typing.Optional[GhidraWrites] = None
        self._recording_writes = True

        # Instruction hooking callbacks
        self._instructions_hook: typing.Optional[typing.Callable[[Emulator], None]] = (
            None
        )
        self._instruction_hooks: typing.Dict[int, typing.Callable[[Emulator], None]] = (
            dict()
        )

        # Function hooking callbacks
        self._function_hooks: typing.Dict[int, typing.Callable[[Emulator], None]] = (
            dict()
        )

        # Memory hooking callbacks
        self._mem_reads_hook: typing.Optional[
            typing.Callable[[Emulator, int, int, bytes], typing.Optional[bytes]]
        ] = None
        self._mem_read_hooks: typing.Dict[
            typing.Tuple[int, int],
            typing.Callable[[Emulator, int, int, bytes], typing.Optional[bytes]],
        ] = dict()
        self._mem_writes_hook: typing.Optional[
            typing.Callable[[Emulator, int, int, bytes], None]
        ] = None
        self._mem_write_hooks: typing.Dict[
            typing.Tuple[int, int], typing.Callable[[Emulator, int, int, bytes], None]
        ] = dict()

        self.machdef.initialize_state(self)

    def _init_address_spaces(self) -> None:
        # The address spaces SmallWorld's flat memory map covers, as
        # (space, flat base, size, width of an offset in bytes); a size of
        # None covers everything.  See GhidraMachineDef.address_spaces.
        self._spaces: typing.List[
            typing.Tuple[typing.Any, int, typing.Optional[int], int]
        ] = []
        if self.machdef.address_spaces is None:
            # An offset into the default space is as wide as a pointer,
            # unless the machine says otherwise (x86-16's linear addresses).
            width = self.machdef.ram_address_size or self.platdef.address_size
            self._spaces.append((self._default_space, 0, None, width))
        else:
            factory = self.machdef.language.getAddressFactory()
            for name, base, size in self.machdef.address_spaces:
                space = factory.getAddressSpace(name)
                if space is None:
                    raise exceptions.ConfigurationError(
                        f"{self.machdef.language_id} has no address space {name}"
                    )
                self._spaces.append((space, base, size, space.getPointerSize()))
            if not any(
                space == self._default_space and base == 0
                for space, base, _, _ in self._spaces
            ):
                raise exceptions.ConfigurationError(
                    f"The default address space of {self.machdef.language_id} "
                    "must sit at flat address 0"
                )
        self._spaces_by_id = {
            space.getSpaceID(): (space, base) for space, base, _, _ in self._spaces
        }
        # The width of an offset into each space, by space ID.
        self._offset_widths = {
            space.getSpaceID(): width for space, _, _, width in self._spaces
        }
        # Spaces that are views of an earlier space's bytes, as the AVR's
        # byte-addressed `codebyte` is of its word-addressed `code`: they
        # share its flat range, and the emulator keeps their bytes there.
        self._aliases: typing.Dict[int, typing.Any] = {}
        for i, (space, base, span, _) in enumerate(self._spaces):
            for other, other_base, other_span, _ in self._spaces[:i]:
                if (base, span) == (other_base, other_span):
                    self._aliases[space.getSpaceID()] = other
                    break

    def _to_space(self, address: int, size: int) -> typing.Tuple[typing.Any, int, int]:
        """Translate a flat address to (space, offset, offset width)."""
        for space, base, span, width in self._spaces:
            if span is None:
                return space, address, width
            if base <= address < base + span:
                if address + size > base + span:
                    raise exceptions.ConfigurationError(
                        f"Access of {size} bytes at {hex(address)} runs off the "
                        f"end of address space {space.getName()}"
                    )
                return space, address - base, width
        raise exceptions.ConfigurationError(
            f"{hex(address)} is in no address space of {self.platform}"
        )

    def _offset_bytes(self, offset: int, width: int) -> typing.Any:
        return self.bytes_py_to_java(offset.to_bytes(width, self._byteorder_name()))

    def _mapped_space(
        self, space_id: int
    ) -> typing.Optional[typing.Tuple[typing.Any, int]]:
        """The (space, flat base) for a Ghidra space ID, if the flat map covers it."""
        return self._spaces_by_id.get(space_id)

    @property
    def _thread(self) -> PcodeThread:
        return self._emu.getThread("main", True)

    def read_register_content(self, name: str) -> int:
        # Determine address and size of register
        if name == "pc":
            name = self.platdef.pc_register
        reg = self.machdef.pcode_reg(name)
        if reg.isProcessorContext():
            # A context field lives in the thread's decode context,
            # not its register state.
            return self.machdef.read_context(self._thread, reg)

        # Get the thread's register state
        state = self._thread.getState()

        # Get the register value in bytes
        val = state.getVar(reg, PcodeExecutorStatePiece.Reason.INSPECT)
        val = self.machdef.fix_register_bytes(name, self.bytes_java_to_py(val))
        value = int.from_bytes(val, self._byteorder_name())
        if name == self.platdef.pc_register:
            value *= self._pc_unit

        for bit, sleigh_name in self.machdef.split_bits.get(name, {}).items():
            flag = 1 if self.read_sleigh_register(sleigh_name) else 0
            value = (value & ~(1 << bit)) | (flag << bit)
        return value

    def write_register_content(
        self, name: str, value: typing.Union[None, int, claripy.ast.bv.BV]
    ) -> None:
        # Determine address and size of register
        if name == "pc":
            name = self.platdef.pc_register
        reg = self.machdef.pcode_reg(name)

        if value is None:
            return
        if not isinstance(value, int):
            raise TypeError("Pcode emulator can't support symbolic values")
        if reg.isProcessorContext():
            self.machdef.write_context(self._thread, reg, value)
            return
        if name == self.platdef.pc_register:
            value = self.machdef.pc_to_engine(self._thread, value)
            if value % self._pc_unit:
                raise exceptions.ConfigurationError(
                    f"pc {hex(value)} is not a multiple of {self._pc_unit}, "
                    "the size of an instruction word"
                )
            value //= self._pc_unit

        state = self._thread.getState()

        size = reg.getMinimumByteSize()
        # Mask to handle negative ints via two's-complement wraparound.
        value_unsigned = value & ((1 << (size * 8)) - 1)
        val = value_unsigned.to_bytes(size, self._byteorder_name())
        val = self.machdef.fix_register_bytes(name, val)

        state.setVar(reg, self.bytes_py_to_java(val))
        self._note_register_write(reg.getAddress().getOffset(), size)

        for bit, sleigh_name in self.machdef.split_bits.get(name, {}).items():
            flag = self.machdef.language.getRegister(sleigh_name)
            if flag.isProcessorContext():
                self.machdef.write_context(self._thread, flag, (value >> bit) & 1)
            else:
                state.setVar(flag, self.bytes_py_to_java(bytes([(value >> bit) & 1])))

    def _note_register_write(self, offset: int, size: int) -> None:
        if self._recording_writes and self._writes is not None:
            self._writes.registers.add((offset, size))

    def _note_memory_write(self, address: int, size: int) -> None:
        if self._recording_writes and self._writes is not None:
            self._writes.memory.add((address, size))

    def _update_derived_state(self) -> None:
        self._recording_writes = False
        try:
            self.machdef.update_derived_state(self, self._writes)
        finally:
            self._recording_writes = True
        self._writes = GhidraWrites()

    def _update_pending_derived_state(self) -> None:
        # Bring derived state up to date if anything was written since it
        # last was.
        if self._tracks_writes and (self._writes is None or self._writes):
            self._update_derived_state()

    def read_memory_content(self, address: int, size: int) -> bytes:
        # Get the thread's memory state
        shared = self._emu.getSharedState()

        # Find the address space this flat address belongs to;
        # on most machines that's the default space.
        space, offset, width = self._to_space(address, size)
        val = shared.getVar(
            space,
            self._offset_bytes(offset, width),
            size,
            False,
            shared.Reason.INSPECT,
        )
        return self.bytes_java_to_py(val)

    def map_memory(self, address: int, size: int) -> None:
        region = (address, address + size)
        self._memory_map.add_range(region)

    def get_memory_map(self) -> typing.List[typing.Tuple[int, int]]:
        return list(self._memory_map.ranges)

    def write_memory_content(
        self, address: int, content: typing.Union[bytes, claripy.ast.bv.BV]
    ):
        if isinstance(content, claripy.ast.bv.BV):
            raise TypeError("Pcode emulator can't handle symbolic expressions")
        self._refuse_register_file_write(
            self.machdef.register_file, address, len(content)
        )

        # Get the thread's memory state
        shared = self._emu.getSharedState()

        val = self.bytes_py_to_java(content)

        # Find the address space this flat address belongs to;
        # on most machines that's the default space.
        space, offset, width = self._to_space(address, len(content))
        shared.setVar(
            space,
            self._offset_bytes(offset, width),
            len(content),
            False,
            val,
        )
        self._note_memory_write(address, len(content))

    def hook_instruction(
        self, address: int, function: typing.Callable[[Emulator], None]
    ) -> None:
        self._instruction_hooks[address] = function

    def unhook_instruction(self, address: int) -> None:
        if address in self._instruction_hooks:
            del self._instruction_hooks[address]

    def hook_instructions(self, function: typing.Callable[[Emulator], None]) -> None:
        self._instructions_hook = function

    def unhook_instructions(self) -> None:
        self._instructions_hook = None

    def _process_function_hook(self, address: int):
        if address not in self._function_hooks:
            # This really should never happen unless someone calls this manually.
            raise exceptions.ConfigurationError(f"No function hook at {hex(address)}")

        # Run the hook
        self._function_hooks[address](self)

    def hook_function(
        self, address: int, function: typing.Callable[[Emulator], None]
    ) -> None:
        self._function_hooks[address] = function

    def unhook_function(self, address: int) -> None:
        if address in self._function_hooks:
            del self._function_hooks[address]

        # Wipe out all access breakpoints
        self._emu.clearAccessBreakpoints()

        addrspace = self.machdef.language.getDefaultSpace()

        # Add back the global read breakpoint
        if self._mem_reads_hook is not None:
            addr_range = AddressRangeImpl(
                addrspace.getMinAddress(), addrspace.getMaxAddress()
            )
            self._emu.addAccessBreakpoint(addr_range, self._emu.AccessKind.R)

        # Add back the specific read breakpoints
        for start, end in self._mem_read_hooks:
            start_addr = addrspace.getAddress(start)
            end_addr = addrspace.getAddress(end)
            addr_range = AddressRangeImpl(start_addr, end_addr)
            self._emu.addAccessBreakpoint(addr_range, self._emu.AccessKind.R)

        # Add back the global write breakpoint
        if self._mem_writes_hook is not None:
            addr_range = AddressRangeImpl(
                addrspace.getMinAddress(), addrspace.getMaxAddress()
            )
            self._emu.addAccessBreakpoint(addr_range, self._emu.AccessKind.W)

        # Add back the specific write breakpoints
        for start, end in self._mem_write_hooks:
            start_addr = addrspace.getAddress(start)
            end_addr = addrspace.getAddress(end)
            addr_range = AddressRangeImpl(start_addr, end_addr)
            self._emu.addAccessBreakpoint(addr_range, self._emu.AccessKind.W)

    def _require_mapped(
        self,
        addr: int,
        size: int,
        exc: typing.Type[exceptions.EmulationMemoryFailure],
        verb: str,
        hooks: typing.Iterable[typing.Tuple[int, int]] = (),
    ) -> None:
        # contains_value() only checks the starting byte; a multi-byte access
        # can begin inside a mapped region and run off its end into unmapped
        # memory. Validate every byte of [addr, addr + size) and report the
        # first unmapped one.
        #
        # An access directed at a hooked (MMIO) region is a special case: the
        # region's model owns the access semantics and may legitimately be
        # declared narrower than the instruction that reads/writes it (e.g. a
        # 1-byte device polled with a word-sized load). The model, not the
        # backing store, supplies the value, so skip the span check when the
        # access begins inside a hooked range. This keeps ordinary RAM strict
        # -- a read/write that starts in plain memory and runs off the end into
        # unmapped space is still rejected.
        for start, end in hooks:
            if start <= addr < end:
                return

        missing = self._memory_map.get_missing_ranges((addr, addr + size))
        if missing:
            raise exc(
                f"{verb} of unmapped data",
                self.read_register("pc"),
                address=missing[0][0],
            )

    def _run_userop(self, op) -> None:
        """Run a userop SmallWorld implements, in place of Ghidra's emulator."""
        userop = self.machdef.userop(op)
        assert userop is not None
        args = []
        for var in op.getInputs()[1:]:
            if var.isConstant():
                args.append(int(var.getOffset()) & ((1 << (var.getSize() * 8)) - 1))
            else:
                args.append(self._read_varnode(var))
        mnemonic = str(self._thread.getInstruction().getMnemonicString()).lower()
        result = userop(self, mnemonic, args)
        out_var = op.getOutput()
        if out_var is not None:
            assert result is not None
            self._write_varnode(out_var, result)

    def _is_register_memory(
        self, var: Varnode, space: typing.Tuple[typing.Any, int]
    ) -> bool:
        """Whether a varnode in a mapped space is a register kept in memory."""
        if not self.machdef.register_memory:
            return False
        address = space[1] + var.getOffset()
        return any(
            start <= address and address + var.getSize() <= end
            for start, end in self.machdef.register_memory
        )

    def _store_to_alias(
        self, space: typing.Tuple[typing.Any, int], address: int, data: typing.Any
    ) -> bool:
        """Perform a store to a space that is a view of another's bytes in the
        space that holds them, and whether it did; see `_aliases`."""
        target = self._aliases.get(space[0].getSpaceID())
        if target is None:
            return False
        self._thread.getState().setVar(
            target,
            self._offset_bytes(
                address - space[1], self._offset_widths[target.getSpaceID()]
            ),
            len(data),
            False,
            data,
        )
        return True

    def _direct_write(
        self,
        write: typing.Optional[typing.Tuple[Varnode, typing.Tuple[typing.Any, int]]],
        address: int,
        data: typing.Any,
    ) -> None:
        """Run the write hooks for a write through a varnode, and perform it in
        the space that holds the bytes if its space is a view of another's."""
        self._write_hooks(address, data)
        if write is not None:
            self._store_to_alias(write[1], address, data)

    def _process_read_breakpoint(
        self,
        addr_var: Varnode,
        out_var: Varnode,
        direct=False,
        space: typing.Optional[typing.Tuple[typing.Any, int]] = None,
    ) -> None:
        state = self._thread.getState()
        addr_space, base = space if space is not None else (self._default_space, 0)
        offset = self._access_offset(addr_var, direct, addr_space)

        # Hooks and the memory map see flat addresses.
        addr = base + offset

        self._require_mapped(
            addr,
            out_var.getSize(),
            exceptions.EmulationReadUnmappedFailure,
            "Read",
            self._mem_read_hooks,
        )

        # Dereference the address to get the original data, from the space
        # that holds its bytes.  Read it by byte offset: reading a Varnode
        # would take its offset to count the space's addressable units.
        data_space = self._aliases.get(addr_space.getSpaceID(), addr_space)
        data = state.getVar(
            data_space,
            self._offset_bytes(offset, self._offset_widths[data_space.getSpaceID()]),
            out_var.getSize(),
            False,
            PcodeExecutorStatePiece.Reason.INSPECT,
        )

        if self._mem_reads_hook is not None:
            new_data = self._mem_reads_hook(self, addr, len(data), data)
            if new_data is not None:
                data = new_data

        end_addr = addr + len(data)

        for (start, end), hook in self._mem_read_hooks.items():
            if ranges_overlap(range(addr, end_addr), range(start, end)):
                new_data = hook(self, addr, len(data), data)
                if new_data is not None:
                    data = new_data

        # Write the data to the output
        #
        # CRITICAL: This must always happen, even if the op wasn't hooked!
        # The main processing loop skips any LOAD opcodes,
        # since their normal execution will clobber any value produced
        # by this handler.
        # Thus, this handler must fully replace the behavior of LOAD.
        state.setVar(out_var, self.bytes_py_to_java(data))

    def _byteorder_name(self) -> typing.Literal["big", "little"]:
        return "big" if self.platform.byteorder is platforms.Byteorder.BIG else "little"

    def _access_offset(self, addr_var: Varnode, direct: bool, space: typing.Any) -> int:
        """The byte offset into its space that a load or store reaches."""
        if direct:
            # This is referencing a fixed address.
            return addr_var.getAddress().getOffset()
        # This is referencing an address stored in a varnode, which counts
        # the space's addressable units: words, in a word-addressed space.
        return self._read_varnode(addr_var) * space.getAddressableUnitSize()

    def _read_varnode(self, var: Varnode) -> int:
        """Read a p-code varnode as an unsigned integer."""
        state = self._thread.getState()
        val = state.getVar(var, PcodeExecutorStatePiece.Reason.INSPECT)
        return int.from_bytes(val, self._byteorder_name())

    def _write_varnode(self, var: Varnode, value: int) -> None:
        """Write an integer to a p-code varnode, truncated to its size."""
        size = var.getSize()
        data = (value & ((1 << (size * 8)) - 1)).to_bytes(size, self._byteorder_name())
        self._thread.getState().setVar(var, self.bytes_py_to_java(data))

    def hook_memory_read(
        self,
        start: int,
        end: int,
        function: typing.Callable[[Emulator, int, int, bytes], typing.Optional[bytes]],
    ) -> None:
        check_hookable_range(start, end, "memory read")
        self._mem_read_hooks[(start, end)] = function

    def unhook_memory_read(self, start: int, end: int) -> None:
        if (start, end) in self._mem_read_hooks:
            del self._mem_read_hooks[(start, end)]

    def hook_memory_reads(
        self,
        function: typing.Callable[[Emulator, int, int, bytes], typing.Optional[bytes]],
    ) -> None:
        self._mem_reads_hook = function

    def unhook_memory_reads(self) -> None:
        if self._mem_reads_hook is not None:
            self._mem_reads_hook = None

    def _store_target(
        self,
        addr_var: Varnode,
        data_var: Varnode,
        direct=False,
        space: typing.Optional[typing.Tuple[typing.Any, int]] = None,
    ) -> typing.Tuple[int, typing.Any]:
        # The flat address a store writes, and what it writes, as Ghidra
        # holds it.
        state = self._thread.getState()
        data = state.getVar(data_var, PcodeExecutorStatePiece.Reason.INSPECT)
        addr_space, base = space if space is not None else (self._default_space, 0)
        offset = self._access_offset(addr_var, direct, addr_space)

        # Hooks and the memory map see flat addresses.
        return base + offset, data

    def _write_hooks(self, addr: int, data: typing.Any) -> None:
        # Check that a write's memory is mapped and run the write hooks, given
        # its flat address and data, before the write lands.
        self._note_memory_write(addr, len(data))

        self._require_mapped(
            addr,
            len(data),
            exceptions.EmulationWriteUnmappedFailure,
            "Write",
            self._mem_write_hooks,
        )

        if self._mem_writes_hook is not None:
            self._mem_writes_hook(self, addr, len(data), data)

        end_addr = addr + len(data)

        for (start, end), hook in self._mem_write_hooks.items():
            if ranges_overlap(range(addr, end_addr), range(start, end)):
                hook(self, addr, len(data), data)

    def hook_memory_write(
        self,
        start: int,
        end: int,
        function: typing.Callable[[Emulator, int, int, bytes], None],
    ) -> None:
        check_hookable_range(start, end, "memory write")
        self._mem_write_hooks[(start, end)] = function

    def unhook_memory_write(self, start: int, end: int) -> None:
        if (start, end) in self._mem_write_hooks:
            del self._mem_write_hooks[(start, end)]

    def hook_memory_writes(
        self,
        function: typing.Callable[[Emulator, int, int, bytes], None],
    ) -> None:
        self._mem_writes_hook = function

    def unhook_memory_writes(self) -> None:
        if self._mem_writes_hook is not None:
            self._mem_writes_hook = None

    def step_instruction(self) -> None:
        if not self.machdef.supports_single_step:
            raise exceptions.ConfigurationError(
                f"PcodeEmulator does not support single-instruction stepping for {self.platform}"
            )

        # Bring derived state up to date with anything written since the
        # last instruction, by the harness say; then the machine may
        # redirect execution between instructions, taking an interrupt,
        # which writes state of its own.
        self._update_pending_derived_state()
        self.machdef.before_instruction(self)
        self._update_pending_derived_state()

        # Step!
        pc = self.read_register_content(self.platdef.pc_register)
        log.debug(f"Stepping through {hex(pc)}")
        if not self._memory_map.contains_value(pc):
            raise exceptions.EmulationFetchUnmappedFailure(
                "Fetched unmapped memory", pc, address=pc
            )

        pc_addr = self.machdef.language.getDefaultSpace().getAddress(pc)
        self._thread.overrideCounter(pc_addr)

        # Check for instruction hooks.
        # TODO: Should instruction hooks override the instruction?
        if self._instructions_hook is not None:
            self._instructions_hook(self)
        if pc in self._instruction_hooks:
            self._instruction_hooks[pc](self)
        # The instruction must see what the hooks wrote.
        self._update_pending_derived_state()

        # Check for function hooks
        if pc in self._function_hooks:
            # Function hooks bypass normal instruction processing,
            # but I still want bounds/exits to work normally.
            self._process_function_hook(pc)
        else:
            skip = False
            stepped = False
            accesses = InstructionAccesses()
            replacement = None
            fixes = None
            frame = None
            fell_through = True
            # We need to step individual pcode ops to capture hooks
            # There is an exception-based hooking mechanism,
            # but it's unworkable for SmallWorld's purpose.
            while True:
                if replacement is not None:
                    # Run the machine's corrected op in place of the next one
                    self._thread.getExecutor().stepOp(
                        replacement, frame, self._thread.getUseropLibrary()
                    )
                    self._thread.skipPcodeOp()
                    replacement = None
                elif stepped:
                    # The op ran already, around the memory it accesses
                    stepped = False
                elif skip:
                    # Skip the next op; it was modeled by a hook
                    skip = False
                    self._thread.skipPcodeOp()
                else:
                    # Execute the opcode normally. The first step of an
                    # instruction decodes it, which fails if the language
                    # has no such instruction. Ghidra raises a different
                    # exception when the instruction decodes but its delay
                    # slot does not.
                    try:
                        self._thread.stepPcodeOp()
                    except (
                        DecodePcodeExecutionException,
                        InstructionDecodeException,
                    ) as e:
                        raise exceptions.EmulationExecInvalidFailure(
                            f"Invalid instruction at {hex(pc)}: {e.getMessage()}",
                            pc,
                            None,
                        ) from e
                    except PcodeExecutionException as e:
                        if not missing_userop(e):
                            raise
                        raise unsupported_userop(e, pc) from e

                frame = self._thread.getFrame()

                if frame is None:
                    # No frame; this is the end of the instruction
                    break

                if frame.isFinished():
                    # Frame is finished; this is the end of the instruction
                    fell_through = frame.isFallThrough()
                    self._thread.finishInstruction()
                    break

                code = frame.getCode()

                # Check whether the machine corrects this op.  The first
                # stepPcodeOp() of an instruction only decodes it, so every op,
                # op 0 included, is checked before it runs.
                if self.machdef.fixes_pcode:
                    if fixes is None:
                        fixes = self.machdef.pcode_fixes(code)
                    replacement = fixes.get(frame.index())
                    if replacement is not None:
                        continue

                # Inspect the op to see if it's memory-hook relevant
                op = code[frame.index()]
                opcode = op.getOpcode()

                # Record what it writes, for the machine definition.
                out = op.getOutput() if self._tracks_writes else None
                if out is not None:
                    if out.isRegister():
                        self._note_register_write(out.getOffset(), out.getSize())
                    else:
                        out_space = self._mapped_space(
                            out.getAddress().getAddressSpace().getSpaceID()
                        )
                        if out_space is not None:
                            self._note_memory_write(
                                out_space[1] + out.getOffset(), out.getSize()
                            )
                if opcode == op.STORE:
                    # This is a STORE opcode; could trigger a "write" hook
                    space_var, addr_var, data_var = op.getInputs()
                    # Only stores to the spaces SmallWorld maps are memory
                    # writes; a language may store to another space, such as
                    # SPARC's register windows.
                    space = self._mapped_space(space_var.getAddress().getOffset())
                    if space is not None:
                        address, data = self._store_target(
                            addr_var, data_var, space=space
                        )
                        # The machine may perform the store another way; see
                        # GhidraMachineDef.redirect_store.
                        if self._redirects_stores and self.machdef.redirect_store(
                            self, address, bytes(data)
                        ):
                            skip = True
                        else:
                            self._write_hooks(address, data)
                            skip = self._store_to_alias(space, address, data)
                elif opcode == op.LOAD:
                    # This is a LOAD opcode; could trigger a "read" hook
                    space_var, addr_var = op.getInputs()
                    out_var = op.getOutput()

                    # Only trigger breakpoints on the spaces SmallWorld maps.
                    # Ghidra uses a scratch address space for some operations.
                    # You very rarely see loads/stores to it, but they happen.
                    space = self._mapped_space(space_var.getAddress().getOffset())
                    if space is not None:
                        self._process_read_breakpoint(addr_var, out_var, space=space)
                        # Skip the actual LOAD opcode
                        # The read breakpoint handler will mimic its behavior;
                        # running the op normally will clobber a custom value
                        # produced by a hook.
                        skip = True
                elif self.machdef.is_nop_userop(op):
                    skip = True
                else:
                    # Any other op may read or write memory at a fixed
                    # address, through a varnode in a mapped space.
                    reads, write = direct_accesses(op, self._mapped_space)
                    # A register the language keeps in memory is a register
                    # operand, not a memory access.
                    if self.machdef.register_memory:
                        reads = [
                            (var, space)
                            for var, space in reads
                            if not self._is_register_memory(var, space)
                        ]
                        if write is not None and self._is_register_memory(*write):
                            write = None
                    if self.machdef.userop(op) is not None:
                        run = self._run_userop
                    else:
                        run = None
                    if reads or write is not None:
                        step_direct_accesses(
                            self._thread,
                            op,
                            reads,
                            write,
                            run,
                            accesses,
                            lambda var, space: self._process_read_breakpoint(
                                var, var, direct=True, space=space
                            ),
                            functools.partial(self._direct_write, write),
                        )
                        stepped = True
                    elif run is not None:
                        run(op)
                        skip = True

            # The machine may redirect where the instruction went.
            self.machdef.after_instruction(self, pc, fell_through)

        if self._tracks_writes:
            self._update_derived_state()

        # Check exit points and bounds
        pc = self.read_register_content(self.platdef.pc_register)

        if pc in self._exit_points:
            raise exceptions.EmulationExitpoint()
        if not self._bounds.is_empty() and not self._bounds.contains_value(pc):
            raise exceptions.EmulationBounds()

    def current_instruction_bytes(self) -> bytes:
        """The bytes of the instruction being executed, in memory order, for a
        userop that decodes the instruction itself."""
        return self.bytes_java_to_py(self._thread.getInstruction().getBytes())

    def read_sleigh_register(self, name: str) -> int:
        """Read a register by its SLEIGH name, for a userop that needs one the
        machine definition doesn't expose, such as ARM's Thumb mode."""
        reg = self.machdef.language.getRegister(name)
        if reg.isProcessorContext():
            # Context registers, such as ARM's TMode, aren't in the state.
            value = self._thread.getContext().getRegisterValue(reg)
            return int(str(value.getUnsignedValue()))
        state = self._thread.getState()
        val = state.getVar(reg, PcodeExecutorStatePiece.Reason.INSPECT)
        byteorder: typing.Literal["little", "big"] = (
            "big" if self.platform.byteorder is platforms.Byteorder.BIG else "little"
        )
        return int.from_bytes(self.bytes_java_to_py(val), byteorder)

    def step_block(self) -> None:
        raise NotImplementedError("Not sure how to step by block.")

    def run(self) -> None:
        try:
            while True:
                self.step_instruction()
        except exceptions.EmulationStop:
            pass

    def __repr__(self) -> str:
        return "PcodeEmulator"
