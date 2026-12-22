from __future__ import annotations

import logging
import sys
import typing
from enum import Enum

import capstone
import claripy
import unicorn
import unicorn.ppc_const  # Not properly exposed by the unicorn module

from ... import exceptions, instructions, platforms, utils
from .. import emulator, hookable
from .machdefs import UnicornMachineDef

logger = logging.getLogger(__name__)


class UnicornEmulationError(exceptions.EmulationError):
    def __init__(self, uc_err: unicorn.UcError, pc: int, msg: str, details: dict):
        self.uc_err = uc_err
        self.pc = pc
        self.msg = msg
        self.details = details

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}({self.uc_err}, {hex(self.pc)}, {self.details})"
        )


class UnicornEmulationMemoryFetchError(UnicornEmulationError):
    pass


class UnicornEmulationMemoryReadError(UnicornEmulationError):
    pass


class UnicornEmulationMemoryWriteError(UnicornEmulationError):
    pass


class UnicornEmulationExecutionError(UnicornEmulationError):
    pass


class SparseHookMiss(exceptions.EmulationError):
    """Something needed the per-instruction code hook while it was sparse.

    Raised before any state is changed; see
    :meth:`UnicornEmulator._sparse_hooks_enter`.
    """


class EmulatorState(Enum):
    START_BLOCK = 1
    START_STEP = 2
    DELAY_STEP = 3
    STEP = 4
    BLOCK = 5
    RUN = 6
    SETUP = 7
    EXIT = 8


class UnicornEmulator(
    emulator.Emulator,
    hookable.QInstructionHookable,
    hookable.QFunctionHookable,
    hookable.QMemoryReadHookable,
    hookable.QMemoryWriteHookable,
    hookable.QInterruptHookable,
):
    """An emulator for the Unicorn emulation engine."""

    description = "This is a smallworld class encapsulating the Unicorn emulator."
    name = "smallworld's-unicorn"
    version = "0.0"

    PAGE_SIZE = 0x1000

    def __init__(self, platform: platforms.Platform):
        super().__init__(platform)
        self.platform = platform
        self.platdef = platforms.PlatformDef.for_platform(self.platform)
        self.machdef = UnicornMachineDef.for_platform(self.platform)
        self.engine = unicorn.Uc(  # type: ignore[call-arg]
            self.machdef.uc_arch, self.machdef.uc_mode, cpu=self.machdef.uc_cpu
        )
        self.machdef.configure_engine(self.engine)
        # Unicorn maps whole pages of its own size, which varies by
        # architecture (1 KiB on ARM, 16 KiB on TriCore).
        self.PAGE_SIZE = self.engine.ctl_get_page_size()
        self.disassembler = capstone.Cs(
            self.platdef.capstone_arch, self.platdef.capstone_mode
        )
        self.disassembler.detail = True

        self.memory_map: utils.RangeCollection = utils.RangeCollection()
        self.state: EmulatorState = EmulatorState.SETUP
        self.curr_pc: int = 0
        # The (address, size) of the last two instructions the code hook saw,
        # the latest last; see the delay-slot check in _error.
        self._prev_insn: typing.Optional[typing.Tuple[int, int]] = None
        self._curr_insn: typing.Optional[typing.Tuple[int, int]] = None

        # Sparse code hooks (see _sparse_hooks_enter). None when the code
        # hook covers every instruction, as it normally does; otherwise the
        # handles of the hooks that replace it.
        self._sparse_hooks: typing.Optional[typing.List[int]] = None
        # Set when a hook, bound or exit point changes while the hooks are
        # sparse: the sparse hooks no longer cover what they should.
        self._sparse_stale: bool = False
        # True while curr_pc is known to be the instruction about to run.
        self._sparse_pc_valid: bool = False
        self._code_hook: typing.Optional[int] = None
        self._mem_read_hook: typing.Optional[int] = None
        self._mem_write_hook: typing.Optional[int] = None

        # Address passed as the `until` argument to unicorn's emu_start().
        # Unicorn treats this address as a natural stopping point: if execution
        # ever reaches it, emu_start() returns *cleanly* instead of faulting.
        # We normally rely on hooks (emu_stop) and errors to end emulation, so
        # this doubles as a sentinel for "the program jumped somewhere it
        # shouldn't have" -- see _diagnose_clean_stop().
        #
        # It defaults to 0 (NULL) because a jump to NULL is almost always a
        # bug we want to surface. A harness author should change it if the
        # target legitimately executes at address 0 (e.g. the NULL page is
        # mapped) or otherwise expects to jump there, so that a real jump to 0
        # is not misreported. Pick a value the program can never reach.
        self.exit_sentinel: int = 0
        # labels are per byte

        # We'll have one entry in this dictionary per full-width base
        # register (by name) and those themselves are a map from offset
        # within the register to string label.
        # In other words, for 64-bit x86, we'd have
        # self.label["rax"][0] = "input", e.g., for the 0th byte in rax.
        # But we will not have self.label["eax"] -- you have to look in "rax"
        # Note that read_register_label will navigate that for you...
        # For memory, we have one label per byte in memory with address
        # translated via `hex(address)`.
        # In other words, self.label["0xdeadbeef"] = "came_from_hades" is
        # the label on that address in memory
        self.label: typing.Dict[str, typing.Dict[int, str]] = {}

        # this will run on *every instruction
        def code_callback(uc, address, size, user_data):
            # Save the current PC.
            #
            # On some ISAs, the interrupt hook will fire after
            # control switches to the interrupt handler.
            #
            # For one, the address of the handler is usually garbage.
            # For two, it makes it annoying as hell to diagnose the faulting
            # instruction.
            #
            # Since the interrupt hook fires after the code hook,
            # save the current program counter here so we can restore it later.
            #
            # If you actually care about executing interrupt handlers,
            # please, for the love of all that's good use Panda.
            self.curr_pc = address

            # Remember the instruction before this one. The hook fires again
            # for the same instruction when a step stops before it and the
            # next run starts there; that is still the same instruction.
            if self._curr_insn is None or self._curr_insn[0] != address:
                self._prev_insn = self._curr_insn
            self._curr_insn = (address, size)

            # Check if we're out of bounds
            if not self._bounds.is_empty() and not self._bounds.contains_value(address):
                logger.debug(f"stopping emulation out of bounds at {address:x}")
                self.state = EmulatorState.EXIT
                self.engine.emu_stop()
                raise exceptions.EmulationBounds

            # check for if we've hit an exit point
            if address in self._exit_points:
                logger.debug(f"stopping emulation at exit point {address:x}")
                self.state = EmulatorState.EXIT
                self.engine.emu_stop()
                raise exceptions.EmulationExitpoint

            # Check single-step conditions.
            #
            # This callback gets invoked before the instruction is emulated.
            # When single-stepping, we want to run through this hook once,
            # and then stop emulation when it's run the second time.
            #
            # NOTE: Calling emu_stop() doesn't immediately stop emulation.
            # Returning here prevents spurious instruction and function hooks.
            # The memory read/write and interrupt hooks also check for EXIT
            # to ensure they don't get called twice on the same event.

            if self.state == EmulatorState.STEP:
                # This instruction is after the current step.
                # Stop emulation and don't execute the rest of the hook.
                self.state = EmulatorState.EXIT
                self.engine.emu_stop()
                return
            if self.state == EmulatorState.DELAY_STEP:
                # This instruction is in a delay slot.
                # The next instruction will be outside the current step.
                #
                # TODO: There are ISAs that support multiple delay slots.
                # I will fix the state machine when we support one.
                self.state = EmulatorState.STEP
            if self.state == EmulatorState.START_STEP:
                # This is the first instruction in the step.
                # What we do next isn't trivial.
                insn = self.current_instruction()
                if (
                    insn is not None
                    and insn.mnemonic in self.platdef.delay_slot_mnemonics
                ):
                    # This instruction has a branch delay slot.
                    #
                    # This means that the branch described
                    # in the current instruction won't happen
                    # until after the next instruction.
                    # Stopping after the current instruction
                    # will make Unicorn forget about the
                    # branch.
                    #
                    # Easiest solution is to include
                    # the next instruction as part of this step.
                    self.state = EmulatorState.DELAY_STEP
                else:
                    # This instruction is a normal instruction.
                    # The next instruction will be outside the current step.
                    self.state = EmulatorState.STEP

            if logger.isEnabledFor(logging.DEBUG):
                # Guard the eager f-string: current_instruction() disassembles
                # (register read + memory read + capstone) every instruction, so
                # without this guard it runs per-instruction even when the log is
                # discarded -- the dominant per-instruction cost when fuzzing.
                logger.debug(f"Stepping through {self.current_instruction()}")

            # run instruciton hooks
            if self.all_instructions_hook:
                self.all_instructions_hook(self)

            if cb := self.is_instruction_hooked(address):
                logger.debug(f"hit hooking address for instruction at 0x{address:x}")
                cb(self)

            # check function hooks *before* bounds since these might be out-of-bounds
            if cb := self.is_function_hooked(address):
                logger.debug(
                    f"hit hooking address for function at 0x{address:x} -- {self.function_hooks[address]}"
                )
                # note that hooking a function means that we stop at function
                # entry and, after running the hook, we do not let the function
                # execute. Instead, we return from the function as if it ran.
                #
                cb(self)

        self._code_callback = code_callback
        self._code_hook = self.engine.hook_add(unicorn.UC_HOOK_CODE, code_callback)

        # functions to run before memory read and write for
        # specific addresses

        def mem_read_callback(uc, type, address, size, value, user_data):
            assert type == unicorn.UC_MEM_READ

            if self.state == EmulatorState.EXIT:
                # Spurious call during the end of a single-step
                #
                # It looks like the emulator may continue processing an instruction
                # even after emu_stop() is called.
                return

            # Fast path: with no read hooks registered there is nothing to do,
            # so skip the per-read int->bytes conversion entirely.
            if not self.all_reads_hook and not self.is_memory_read_hooked(
                address, size
            ):
                return

            orig_data = value.to_bytes(size, self.platform.byteorder.value)
            if self.all_reads_hook:
                data = self.all_reads_hook(self, address, size, orig_data)
                if data:
                    if len(data) != size:
                        raise exceptions.EmulationError(
                            f"Read hook at {hex(address)} returned {len(data)} bytes; need {size} bytes"
                        )
                    uc.mem_write(address, data)
                    orig_data = data

            # An access can straddle several disjoint hooks; run every
            # overlapping one, chaining so each sees the previous hook's output.
            data = orig_data
            for cb in self.iter_memory_read_hooks(address, size):
                new = cb(self, address, size, data)
                # Overwrite memory being read; the instruction is emulated
                # after this fires, so the new value gets used for computation.
                if new:
                    if len(new) != size:
                        raise exceptions.EmulationError(
                            f"Read hook at {hex(address)} returned {len(new)} bytes; need {size} bytes"
                        )
                    data = new
            if data is not orig_data:
                uc.mem_write(address, data)

        def mem_write_callback(uc, type, address, size, value, user_data):
            assert type == unicorn.UC_MEM_WRITE

            if self.state == EmulatorState.EXIT:
                # Spurious call during the end of a single-step
                #
                # It looks like the emulator may continue processing an instruction
                # even after emu_stop() is called.
                return

            data = None
            if self.all_writes_hook:
                data = value.to_bytes(size, self.platform.byteorder.value)
                self.all_writes_hook(self, address, size, data)

            hooks = self.iter_memory_write_hooks(address, size)
            if hooks:
                if data is None:
                    data = value.to_bytes(size, self.platform.byteorder.value)
                # Notify every overlapping hook (writes don't return data).
                for cb in hooks:
                    cb(self, address, size, data)

        def mem_read_unmapped_callback(uc, type, address, size, value, user_data):
            logger.debug(f"unmapped read of address 0x{address:x}")

        def mem_write_unmapped_callback(uc, type, address, size, value, user_data):
            logger.debug(f"unmapped write of address 0x{address:x}")

        def mem_fetch_unmapped_callback(uc, type, address, size, value, user_data):
            logger.debug(f"unmapped fetch of address 0x{address:x}")

        self._mem_write_callback = mem_write_callback
        self._mem_read_callback = mem_read_callback
        self._mem_write_hook = self.engine.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, mem_write_callback
        )
        self._mem_read_hook = self.engine.hook_add(
            unicorn.UC_HOOK_MEM_READ, mem_read_callback
        )
        self.engine.hook_add(
            unicorn.UC_HOOK_MEM_READ_UNMAPPED, mem_read_unmapped_callback
        )
        self.engine.hook_add(
            unicorn.UC_HOOK_MEM_WRITE_UNMAPPED, mem_write_unmapped_callback
        )
        self.engine.hook_add(
            unicorn.UC_HOOK_MEM_FETCH_UNMAPPED, mem_fetch_unmapped_callback
        )

        def interrupt_callback(uc, index, user_data):
            if self.machdef.is_fetch_fault(index):
                # The core faulted fetching its next instruction; PC holds
                # the address it tried to fetch. If that's an exit point,
                # this is reaching it, as a core that reports the fault as
                # a fetch error would have stopped there cleanly.
                target = uc.reg_read(self.machdef.uc_reg(self.platdef.pc_register))
                if (target & ~1) in self._exit_points or target in self._exit_points:
                    self.state = EmulatorState.EXIT
                    self.engine.emu_stop()
                    return
                # Otherwise leave PC at the target, where a core that
                # reports a fetch error leaves it, so the fault is reported
                # at the address that couldn't be fetched.
            else:
                if self._sparse_hooks is not None:
                    # With sparse code hooks curr_pc is only the interrupting
                    # instruction if the caller arranged a hook on it. If not,
                    # say so before touching any state: the caller reruns
                    # with every instruction hooked.
                    if not self._sparse_pc_valid:
                        self.state = EmulatorState.EXIT
                        self.engine.emu_stop()
                        raise SparseHookMiss(
                            f"interrupt {index} at an instruction with no code hook"
                        )
                    self._sparse_pc_valid = False
                # On some ISAs, Unicorn will already have set PC
                # to the interrupt handler address,
                # which is probably garbage.  Put it back.
                self.write_register("pc", self.curr_pc)

            if self.state == EmulatorState.EXIT:
                # This is a vestigial instruction.
                # Don't report
                self.engine.emu_stop()
                return

            # Check if we have any interrupt hooks attached,
            # and check if any of them handle the interrupt.
            handled = False

            if self.all_interrupts_hook is not None:
                handled |= self.all_interrupts_hook(self, index)
            if self.is_interrupt_hooked(index):
                handled |= self.interrupt_hooks[index](self)

            if not handled:
                logger.warning(f"Unhandled interrupt {index}")
                # If the interrupt is not handled,
                # fall back on default behavior defined in the machine definition
                self.machdef.handle_interrupt(index, self.curr_pc)

        self.engine.hook_add(unicorn.UC_HOOK_INTR, interrupt_callback)

        def block_callback(uc, address, block_size, user_data):
            if self.state == EmulatorState.BLOCK:
                if address != self.read_register("pc"):
                    # If a THUMB block jumps to an ARM block,
                    # the reported PC will be the address of the jump,
                    # not the address of the current block.
                    # The rest of the registers behave as if the jump had happened.
                    # On arm32, this includes flipping execution modes on a `blx` instruction.
                    #
                    # Manually updating PC from the address supplied
                    # in this callback fixes the problem.
                    self.write_register("pc", address)
                self.state = EmulatorState.EXIT
                self.engine.emu_stop()
            if self.state == EmulatorState.START_BLOCK:
                self.state = EmulatorState.BLOCK

        self.engine.hook_add(unicorn.UC_HOOK_BLOCK, block_callback)

        # keep track of which registers have been initialized
        self.initialized_registers: typing.Dict[str, typing.Set[int]] = {}

    def _check_pc_ok(self, pc):
        """Check if this pc is ok to emulate, i.e. in bounds and not an exit
        point."""

        if not self._bounds.is_empty() and not self._bounds.contains_value(pc):
            # There are bounds, and we are not in them
            return False

        # check for if we've hit an exit point
        if pc in self._exit_points:
            logger.debug(f"stopping emulation at exit point {pc:x}")
            return False
        return True

    def _register(self, name: str) -> typing.Tuple[typing.Any, str, int, int, bool]:
        # Translate register name into the tuple
        # (u, b, o, s, is_msr)
        # u is the unicorn reg number
        # b is the name of full-width base register this is or is part of
        # o is start offset within full-width base register
        # s is size in bytes
        # is_msr will be true if this is a model-specific reg, in which case u will be the id for that
        name = name.lower()
        # support some generic register references
        if name == "pc":
            name = self.platdef.pc_register

        is_msr = (name == "fsbase") or (name == "gsbase")
        uc_const = self.machdef.uc_reg(name)
        reg = self.platdef.registers[name]

        if hasattr(reg, "parent"):
            parent = reg.parent
            offset = reg.offset
        else:
            parent = reg.name
            offset = 0

        return (uc_const, parent, reg.size, offset, is_msr)

    def read_register_content(self, name: str) -> int:
        reg, _, _, _, is_msr = self._register(name)
        if reg == 0:
            raise exceptions.UnsupportedRegisterError(
                f"Unicorn does not support register {name} for {self.platform}"
            )
        try:
            if self.machdef.is_state_register(name):
                return self.machdef.read_state_register(name, self.engine)
            elif is_msr:
                return self.engine.msr_read(reg)
            elif name == "pc":
                return self.machdef.pc_from_engine(
                    self.engine, self.engine.reg_read(reg)
                )
            else:
                return self.engine.reg_read(reg)
        except Exception as e:
            raise exceptions.AnalysisError(f"Failed reading {name} (id: {reg})") from e

    def read_register_label(self, name: str) -> typing.Optional[str]:
        _, base_reg, size, offset, _ = self._register(name)
        if base_reg in self.label:
            # we'll return a string repr of set of labels on all byte offsets
            # for this register
            labels = set([])
            for i in range(offset, offset + size):
                if i in self.label[base_reg]:
                    label = self.label[base_reg][i]
                    if label is not None:
                        labels.add(label)
            if len(labels) == 0:
                return None
            return ":".join(list(labels))
        return None

    def read_register(self, name: str) -> int:
        return self.read_register_content(name)

    def write_register_content(
        self, name: str, content: typing.Union[None, int, claripy.ast.bv.BV]
    ) -> None:
        if content is None:
            logger.debug(f"ignoring register write to {name} - no value")
            return

        if isinstance(content, claripy.ast.bv.BV):
            raise exceptions.SymbolicValueError(
                "This emulator cannot handle bitvector expressions"
            )

        if name == "pc":
            if self.platdef.isa_bit is platforms.IsaBit.SELECTS and content & 1:
                # An odd pc selects the alternate instruction set, as a jump
                # to it does; an even one leaves the mode as it is.
                try:
                    self.set_isa_mode(1)
                except exceptions.UnsupportedRegisterError:
                    # This machine runs one of them only.
                    pass
                content &= ~1
        content = self.machdef.adjust_register_write(name, content)

        reg, base_reg, size, start_offset, is_msr = self._register(name)
        if reg == 0:
            raise exceptions.UnsupportedRegisterError(
                f"Unicorn does not support register {name} for {self.platform}"
            )
        try:
            if self.machdef.is_state_register(name):
                self.machdef.write_state_register(name, content, self.engine)
            elif is_msr:
                self.engine.msr_write(reg, content)
            elif name == "pc":
                self.engine.reg_write(
                    reg, self.machdef.pc_to_engine(self.engine, content)
                )
            else:
                self.engine.reg_write(reg, content)
        except Exception as e:
            raise exceptions.AnalysisError(f"Failed writing {name} (id: {reg})") from e
        # keep track of which bytes in this register have been initialized
        if base_reg not in self.initialized_registers:
            self.initialized_registers[base_reg] = set([])
        for o in range(start_offset, start_offset + size):
            self.initialized_registers[base_reg].add(o)
        logger.debug(f"set register {name}={content}")

    def write_register_label(
        self, name: str, label: typing.Optional[str] = None
    ) -> None:
        if label is None:
            return
        _, base_reg, size, offset, _ = self._register(name)
        if base_reg not in self.label:
            self.label[base_reg] = {}
        for i in range(offset, offset + size):
            self.label[base_reg][i] = label

    def write_register(
        self, name: str, content: typing.Union[None, int, claripy.ast.bv.BV]
    ) -> None:
        self.write_register_content(name, content)

    def read_memory_content(self, address: int, size: int) -> bytes:
        if size > sys.maxsize:
            raise ValueError(f"{size} is too large (max: {sys.maxsize})")
        # Ask the guest's map BEFORE reading. unicorn's binding does
        # `ctypes.create_string_buffer(size)` and only then calls uc_mem_read,
        # so an unmapped read costs the whole buffer -- zero-filled, so it is
        # resident -- before the range is ever checked. Same unmapped error
        # either way; this one just does not allocate first.
        if not self._is_address_range_mapped((address, address + size)):
            self._error(
                unicorn.UcError(unicorn.UC_ERR_READ_UNMAPPED, address, size), "mem"
            )
        try:
            return bytes(self.engine.mem_read(address, size))
        except unicorn.UcError as e:
            logger.warn(f"Unicorn raised an exception on memory read {e}")
            self._error(e, "mem")
            assert False  # Line is unreachable

    def read_memory_label(self, address: int, size: int) -> typing.Optional[str]:
        labels = set()
        if "mem" not in self.label:
            return None
        mem = self.label["mem"]
        # Walking `size` addresses is unbounded when the size came from the
        # guest. Scanning what is actually labelled gives the same answer, so
        # take whichever side is smaller -- in ascending address order either
        # way, since set insertion order decides how the result is joined.
        if size > len(mem):
            for a in sorted(a for a in mem if address <= a < address + size):
                labels.add(mem[a])
        else:
            for a in range(address, address + size):
                if a in mem:
                    labels.add(mem[a])
        if len(labels) == 0:
            return None
        return ":".join(list(labels))

    def read_memory(self, address: int, size: int) -> bytes:
        return self.read_memory_content(address, size)

    def map_memory(self, address: int, size: int) -> None:
        # Round address down to a page boundary
        page_address = (address // self.PAGE_SIZE) * self.PAGE_SIZE

        # Expand the size to accound for moving address
        page_size = size + address - page_address

        # Round page_size up to the next page
        page_size = (
            (page_size + self.PAGE_SIZE - 1) // self.PAGE_SIZE
        ) * self.PAGE_SIZE

        # Fill in any gaps in the specified region
        region = (page_address, page_address + page_size)
        missing_ranges = self.memory_map.get_missing_ranges(region)

        for start, end in missing_ranges:
            self.memory_map.add_range((start, end))
            self.engine.mem_map(start, end - start)

    def get_memory_map(self) -> typing.List[typing.Tuple[int, int]]:
        return list(self.memory_map.ranges)

    def is_memory_mapped(self, address: int, size: int) -> bool:
        if size < 0:
            return False
        if size == 0:
            return True
        return self._is_address_range_mapped((address, address + size))

    def _is_address_mapped(self, address):
        ind, found = self.memory_map.find_closest_range(address)
        return found

    def _is_address_range_mapped(self, address_range) -> bool:
        """Whether every byte of ``address_range`` is mapped in the guest.

        Asks the RangeCollection once rather than walking the range: the callers
        below use this to bound a `size` that arrives from the guest, so a
        per-byte test would cost exactly what it is meant to prevent.
        """
        return not self.memory_map.get_missing_ranges(address_range)

    def write_memory_content(
        self, address: int, content: typing.Union[bytes, claripy.ast.bv.BV]
    ) -> None:
        if content is None:
            raise ValueError(f"{self.__class__.__name__} requires concrete state")

        if isinstance(content, claripy.ast.bv.BV):
            raise exceptions.SymbolicValueError(
                "This emulator cannot handle bitvector expressions"
            )
        logger.debug(f"Writing {len(content)} to {address:x}")

        if len(content) > sys.maxsize:
            raise ValueError(f"{len(content)} is too large (max: {sys.maxsize})")

        if not len(content):
            raise ValueError("memory write cannot be empty")

        # Unlike the read path there is no buffer to avoid -- `content` is
        # already built -- but the guest's map is still the bound that matters,
        # and mem_write reports the same unmapped error one frame later.
        if not self._is_address_range_mapped((address, address + len(content))):
            self._error(
                unicorn.UcError(unicorn.UC_ERR_WRITE_UNMAPPED, address, len(content)),
                "mem",
            )

        try:
            self.engine.mem_write(address, content)
        except unicorn.UcError as e:
            logger.warn(f"Unicorn raised an exception on memory write {e}")
            self._error(e, "mem")

        logger.debug(f"wrote {len(content)} bytes to 0x{address:x}")

    def write_memory_label(
        self, address: int, size: int, label: typing.Optional[str] = None
    ) -> None:
        if label is None:
            return
        if "mem" not in self.label:
            self.label["mem"] = dict()
        # One dict entry per byte. Callers label a range they have just written
        # content to, so this is a backstop rather than a behaviour change.
        if not self._is_address_range_mapped((address, address + size)):
            self._error(
                unicorn.UcError(unicorn.UC_ERR_WRITE_UNMAPPED, address, size), "mem"
            )
        for a in range(address, address + size):
            self.label["mem"][a] = label

    def write_memory(
        self, address: int, content: typing.Union[bytes, claripy.ast.bv.BV]
    ) -> None:
        self.write_memory_content(address, content)

    def hook_instruction(
        self, address: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        super(UnicornEmulator, self).hook_instruction(address, function)
        self.map_memory(address, self.PAGE_SIZE)
        self._sparse_stale = True

    def hook_function(
        self, address: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        super(UnicornEmulator, self).hook_function(address, function)
        self.map_memory(address, self.PAGE_SIZE)
        self._sparse_stale = True

    # Anything else the code and memory hooks look at. Each of these only
    # notes that sparse hooks, if in use, no longer cover what they should.

    def hook_instructions(
        self, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        super().hook_instructions(function)
        self._sparse_stale = True

    def hook_memory_reads(self, *args, **kwargs) -> None:
        super().hook_memory_reads(*args, **kwargs)
        self._sparse_stale = True

    def hook_memory_read(self, *args, **kwargs) -> None:
        super().hook_memory_read(*args, **kwargs)
        self._sparse_stale = True

    def hook_memory_writes(self, *args, **kwargs) -> None:
        super().hook_memory_writes(*args, **kwargs)
        self._sparse_stale = True

    def hook_memory_write(self, *args, **kwargs) -> None:
        super().hook_memory_write(*args, **kwargs)
        self._sparse_stale = True

    def add_bound(self, start: int, end: int) -> None:
        super().add_bound(start, end)
        self._sparse_stale = True

    def remove_bound(self, start: int, end: int) -> None:
        super().remove_bound(start, end)
        self._sparse_stale = True

    def add_exit_point(self, address: int) -> None:
        super().add_exit_point(address)
        self._sparse_stale = True

    def _has_memory_hooks(self) -> bool:
        return bool(
            self.all_reads_hook
            or self.all_writes_hook
            or self.memory_read_hooks
            or self.memory_write_hooks
        )

    def _sparse_hooks_enter(
        self, code_callback: typing.Optional[typing.Callable] = None
    ) -> bool:
        """Hook only the instructions the code hook has work to do at.

        Normally one code hook runs before every instruction, and it is most
        of what a long run costs. This replaces it with hooks on exactly the
        addresses it acts at: everything outside the bounds, each exit point,
        and each hooked instruction and function. The memory hooks are
        removed too if nothing is registered for them. Execution is otherwise
        the same; see :meth:`_sparse_hooks_leave` for the way back.

        What is lost is what the code hook did for every instruction:

        * ``curr_pc`` (and the instruction pair kept for delay-slot
          diagnosis) is only updated at the hooked addresses. An interrupt
          needs ``curr_pc``, so the interrupt hook raises
          :class:`SparseHookMiss` unless ``_sparse_pc_valid`` was set by
          whoever hooked the interrupting instruction.
        * Single-stepping does not work.

        A hook, bound or exit point registered while the hooks are sparse
        sets ``_sparse_stale``; it takes effect when the caller leaves and
        re-enters.

        Arguments:
            code_callback: Called as a Unicorn code hook in place of the
                emulator's own; it should call ``self._code_callback``.

        Returns:
            False, with nothing changed, if something is hooked on every
            instruction, in which case the hooks cannot be sparse.
        """
        if self._sparse_hooks is not None:
            raise exceptions.ConfigurationError("code hooks are already sparse")
        if self.all_instructions_hook is not None:
            return False
        callback = code_callback if code_callback is not None else self._code_callback

        self.engine.hook_del(self._code_hook)
        self._code_hook = None
        handles = []
        top = (1 << 64) - 1
        if not self._bounds.is_empty():
            # Unicorn's hook ranges include both ends; bounds exclude theirs.
            gap = 0
            for start, end in self._bounds.ranges:
                if start > gap:
                    handles.append((gap, start - 1))
                gap = max(gap, end)
            if gap <= top:
                handles.append((gap, top))
        points = set(self._exit_points)
        points.update(self.instruction_hooks)
        points.update(self.function_hooks)
        handles.extend((address, address) for address in sorted(points))
        self._sparse_hooks = [
            self.engine.hook_add(unicorn.UC_HOOK_CODE, callback, begin=lo, end=hi)
            for lo, hi in handles
        ]
        if not self._has_memory_hooks():
            self.engine.hook_del(self._mem_read_hook)
            self.engine.hook_del(self._mem_write_hook)
            self._mem_read_hook = None
            self._mem_write_hook = None
        self._sparse_stale = False
        self._sparse_pc_valid = False
        # Code translated so far calls hooks that no longer exist.
        self.engine.ctl_flush_tb()
        return True

    def _sparse_hooks_leave(self) -> None:
        """Hook every instruction again; undoes :meth:`_sparse_hooks_enter`.

        Call this only between instructions, with emulation stopped.
        """
        if self._sparse_hooks is None:
            return
        for handle in self._sparse_hooks:
            self.engine.hook_del(handle)
        self._sparse_hooks = None
        self._code_hook = self.engine.hook_add(
            unicorn.UC_HOOK_CODE, self._code_callback
        )
        if self._mem_read_hook is None:
            self._mem_write_hook = self.engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE, self._mem_write_callback
            )
            self._mem_read_hook = self.engine.hook_add(
                unicorn.UC_HOOK_MEM_READ, self._mem_read_callback
            )
        self._sparse_stale = False
        self._sparse_pc_valid = False
        # Translated code only calls the hooks that existed when it was
        # translated; without this the new hooks would never run for it.
        self.engine.ctl_flush_tb()

    def _resume(self) -> None:
        """Run from the current pc until something stops emulation.

        This is :meth:`run` for a caller that wants to know why it stopped:
        nothing is checked beforehand and no exception is swallowed.
        """
        self.state = EmulatorState.RUN
        pc = self.read_register("pc")
        try:
            self.engine.emu_start(
                self.machdef.pc_to_start(self.engine, pc), self.exit_sentinel
            )
            self._diagnose_clean_stop()
        except unicorn.UcError as e:
            if (
                e.errno == unicorn.UC_ERR_FETCH_UNMAPPED
                and self.read_register("pc") in self.function_hooks
            ):
                # As in step_instruction.
                pass
            else:
                self._error(e, "exec")

    def _disassemble(
        self, code: bytes, base: int, count: typing.Optional[int] = None
    ) -> typing.Tuple[typing.List[capstone.CsInsn], str]:
        self._update_disassembler_mode()
        instructions = self.disassembler.disasm(code, base)
        disassembly = []
        insns = []
        for i, instruction in enumerate(instructions):
            if count is not None and i >= count:
                break
            insns.append(instruction)
            disassembly.append(f"{instruction.mnemonic} {instruction.op_str}")
        return (insns, "\n".join(disassembly))

    def current_instruction(self) -> capstone.CsInsn:
        pc = self.read_register("pc")
        # The longest instruction on any platform is 15 bytes (x86), but code
        # may end closer than that to the end of its mapping.
        size = 15
        mapped, found = self.memory_map.find_closest_range(pc)
        if found and mapped is not None:
            size = min(size, mapped[1] - pc)
        code = self.read_memory(pc, size)
        if code is None:
            raise AssertionError("invalid state")
        self._update_disassembler_mode()
        for i in self.disassembler.disasm(code, pc):
            return i

    def _update_disassembler_mode(self) -> None:
        # Decode the instruction set the CPU runs now.
        self.disassembler.mode = self.machdef.disassembler_mode(
            self.engine, self.platdef.capstone_mode
        )

    def _check(self) -> None:
        # check if it's ok to begin emulating
        # 1. pc must be set in order to emulate
        _, base_name, size, offset, _ = self._register("pc")
        if (
            base_name in self.initialized_registers
            and len(self.initialized_registers[base_name]) == size
        ):
            # pc is fully initialized
            pass
        else:
            raise exceptions.ConfigurationError(
                "pc not initialized, emulation cannot start"
            )
        # 2. an exit point or bound is also required
        if len(self._exit_points) == 0 and self._bounds.is_empty():
            raise exceptions.ConfigurationError(
                "at least one exit point or bound must be set, emulation cannot start"
            )

    def _diagnose_clean_stop(self) -> None:
        """Diagnose an emu_start() call that returned without raising.

        Call this immediately after any emu_start() that did not raise a
        unicorn.UcError. There are two ways emu_start() can return cleanly:

        1. One of our hooks stopped it -- every such path sets
           ``self.state = EmulatorState.EXIT`` before calling emu_stop(). This
           is a legitimate single-step / block / exit-point boundary; nothing
           to do.

        2. Unicorn stopped on its own because PC reached ``self.exit_sentinel``
           (the `until` address). We do not otherwise use `until` to end
           emulation, so this means the program jumped to the sentinel. For the
           default sentinel of 0 this is a jump to NULL, which unicorn quietly
           reports as a clean stop rather than the fetch fault it really is.

        Only case 2 needs handling: re-raise it as the fault (or, if the
        sentinel happens to be a configured exit point / out of bounds, the
        corresponding stop) that it should have been.
        """
        if self.state == EmulatorState.EXIT:
            # Case 1: one of our hooks initiated this stop.
            return

        pc = self.read_register("pc")
        if pc != self.exit_sentinel:
            # Stopped cleanly for some other reason (e.g. a user hook called
            # emu_stop() directly). Not a sentinel hit; leave it alone.
            return

        # Case 2: execution reached the sentinel address.
        if pc in self._exit_points:
            raise exceptions.EmulationExitpoint
        if not self._bounds.is_empty() and not self._bounds.contains_value(pc):
            raise exceptions.EmulationBounds

        self.state = EmulatorState.EXIT
        raise exceptions.EmulationFetchUnmappedFailure(
            f"emulation reached the exit sentinel at 0x{pc:x} without hitting a "
            "configured exit point (likely a jump to unmapped memory)",
            pc,
            address=pc,
        )

    def step_instruction(self) -> None:
        self._check()
        self.state = EmulatorState.START_STEP

        pc = self.read_register("pc")
        if pc in self._exit_points:
            raise exceptions.EmulationExitpoint

        if pc not in self.function_hooks and self.memory_map.contains_value(pc):
            disas = self.current_instruction()
            if disas is None:
                logger.debug(f"single step at 0x{pc:x}: UNDECODABLE")
            else:
                logger.debug(f"single step at 0x{disas.address:x}: {disas}")

        try:
            self.engine.emu_start(
                self.machdef.pc_to_start(self.engine, pc), self.exit_sentinel
            )
            self._diagnose_clean_stop()
        except unicorn.UcError as e:
            if (
                e.errno == unicorn.UC_ERR_FETCH_UNMAPPED
                and self.read_register("pc") in self.function_hooks
            ):
                # probably we tried to execute call to code that's not mapped?
                pass
            else:
                # translate this unicorn error into something richer
                self._error(e, "exec")

    def step_block(self) -> None:
        self._check()
        pc = self.read_register("pc")
        if pc in self._exit_points:
            raise exceptions.EmulationExitpoint

        disas = self.current_instruction()
        if disas is None:
            logger.debug(f"step block at 0x{pc:x}: UNDECODABLE")
        else:
            logger.debug(f"step block at 0x{disas.address:x}: {disas}")
        try:
            self.state = EmulatorState.START_BLOCK
            self.engine.emu_start(
                self.machdef.pc_to_start(self.engine, pc), self.exit_sentinel
            )
            self._diagnose_clean_stop()

            self.state = EmulatorState.BLOCK
            pc = self.read_register("pc")
            self.engine.emu_start(
                self.machdef.pc_to_start(self.engine, pc), self.exit_sentinel
            )
            self._diagnose_clean_stop()
        except unicorn.UcError as e:
            self._error(e, "exec")

    def run(self) -> None:
        self._check()
        self.state = EmulatorState.RUN

        logger.debug(
            f"starting emulation at 0x{self.read_register('pc'):x}"
        )  # until 0x{self._exit_point:x}")

        try:
            pc = self.read_register("pc")
            self.engine.emu_start(
                self.machdef.pc_to_start(self.engine, pc), self.exit_sentinel
            )
            self._diagnose_clean_stop()
        except exceptions.EmulationStop:
            pass
        except unicorn.UcError as e:
            self._error(e, "exec")

        logger.debug("emulation complete")

    def _error(
        self, error: unicorn.UcError, typ: str
    ) -> typing.Dict[typing.Union[str, int], typing.Union[str, int, bytes]]:
        """Raises new exception from unicorn exception with extra details.

        Should only be run while single stepping.

        Arguments:
            error: Unicorn exception.

        Raises:
            UnicornEmulationError with extra details about the error.
        """

        pc = self.read_register("pc")

        try:
            # NB: can't use self.read_memory here since if it has an exception it will call _error, itself.
            res = self.engine.mem_read(pc, 16)
            code = bytes(res)
            insns, _ = self._disassemble(code, pc, 1)
            i = instructions.Instruction.from_capstone(insns[0], platform=self.platform)
        except:
            # looks like that code is not available
            i = None

        exc: exceptions.EmulationError = exceptions.EmulationError(
            "Completely unknown Unicorn error"
        )
        operands: typing.List[typing.Any] = []

        if typ == "mem":
            prefix = "Failed memory access"
        elif typ == "exec":
            prefix = "Quit emulation"
        else:
            prefix = "Unexpected Unicorn error"

        # rws is list of either reads or writes. get list of these
        # reads or writes that is not actually available, i.e. memory
        # not mapped
        def get_unavailable_rw(insn, rws):
            out = []
            for rw in rws:
                if isinstance(rw, instructions.BSIDMemoryReferenceOperand):
                    # This operation accesses memory. Indirect-branch
                    # targets ([t9] for jr $t9) arrive as memory operands
                    # too, via Instruction.fetches() -- never as
                    # RegisterOperands, whose consumers expect
                    # symbolic_address().
                    a = rw.address(self)
                    if not (self._is_address_mapped(a)):
                        out.append((rw, a))
            return out

        def details_str(details):
            for k, v in details.items():
                if k == "pc":
                    return f" pc=0x{pc:x}"
                if "_reads" in k or "_writes" in k:
                    s = ""
                    for rw, a in v:
                        rws = str(rw)
                        import re

                        foo = re.search(r"\((.*)\)$", rws)
                        rw = foo.groups()[0]
                        x = f"address=0x{a:x} i.e. [{rw}]"
                        if s == "":
                            s = x
                        else:
                            s = s + ", " + x
                    return s
            return "None"

        if error.errno == unicorn.UC_ERR_READ_UNMAPPED:
            msg = f"{prefix} due to read of unmapped memory"
            if i is not None:
                operands = get_unavailable_rw(i, i.reads)

            exc = exceptions.EmulationReadUnmappedFailure(msg, pc, operands=operands)

            if len(self.platdef.delay_slot_mnemonics) != 0:
                # If this is in a delay slot,
                # then the exception could either be
                # a read error from the current instruction,
                # or a fetch error from the previous instruction,
                # which is only getting resolved now.

                # The code hook recorded the instruction that ran before this
                # one; decoding backwards from pc would have to guess its
                # width, and microMIPS mixes 2- and 4-byte instructions. A
                # delay slot directly follows its branch, so anything else ran
                # before is not this slot's branch.
                prev = self._prev_insn
                if (
                    prev is not None
                    and self._curr_insn is not None
                    and self._curr_insn[0] == pc
                    and prev[0] + prev[1] == pc
                ):
                    prev_addr, prev_size = prev
                    prev_mnem = None
                    prev_operands = []
                    try:
                        res = self.engine.mem_read(prev_addr, prev_size)
                        code = bytes(res)
                        insns, _ = self._disassemble(code, prev_addr, 1)
                        prev_mnem = insns[0].mnemonic
                        prev_i = instructions.Instruction.from_capstone(
                            insns[0], platform=self.platform
                        )
                        # A fetch fault's responsible operand is where the
                        # branch sends the next instruction fetch -- [t9] for
                        # jr $t9 -- which is a fetch, not one of the branch's
                        # data reads.
                        prev_operands = get_unavailable_rw(prev_i, prev_i.fetches())
                    except Exception:
                        pass

                    if prev_mnem in self.platdef.delay_slot_mnemonics and prev_operands:
                        msg = f"{prefix} due to fetch of unmapped memory"
                        exc = exceptions.EmulationFetchUnmappedFailure(
                            msg, prev_addr, operands=prev_operands
                        )

        elif error.errno == unicorn.UC_ERR_READ_PROT:
            msg = f"{prefix} due to read of mapped but protected memory"
            if i is not None:
                operands = get_unavailable_rw(i, i.reads)
            exc = exceptions.EmulationReadProtectedFailure(msg, pc, operands=operands)

        elif error.errno == unicorn.UC_ERR_READ_UNALIGNED:
            msg = f"{prefix} due to unaligned read"
            if i is not None:
                operands = get_unavailable_rw(i, i.reads)
            exc = exceptions.EmulationReadUnalignedFailure(msg, pc, operands=operands)

        elif error.errno == unicorn.UC_ERR_WRITE_UNMAPPED:
            msg = f"{prefix} due to write to unmapped memory"
            if i is not None:
                operands = get_unavailable_rw(i, i.writes)
            exc = exceptions.EmulationWriteUnmappedFailure(msg, pc, operands=operands)

        elif error.errno == unicorn.UC_ERR_WRITE_PROT:
            msg = f"{prefix} due to write to mapped but protected memory"
            if i is not None:
                operands = get_unavailable_rw(i, i.writes)
            exc = exceptions.EmulationWriteProtectedFailure(msg, pc, operands=operands)

        elif error.errno == unicorn.UC_ERR_WRITE_UNALIGNED:
            msg = f"{prefix} due to unaligned write"
            if i is not None:
                operands = get_unavailable_rw(i, i.writes)
            exc = exceptions.EmulationWriteUnalignedFailure(msg, pc, operands=operands)

        elif error.errno == unicorn.UC_ERR_FETCH_UNMAPPED:
            msg = f"{prefix} due to fetch of unmapped memory at"
            if pc in self._exit_points:
                raise exceptions.EmulationExitpoint
            if not self._bounds.is_empty() and not self._bounds.contains_value(pc):
                # This is actually an out-of-bounds error
                raise exceptions.EmulationBounds
            exc = exceptions.EmulationFetchUnmappedFailure(msg, pc, address=pc)

        elif error.errno == unicorn.UC_ERR_FETCH_PROT:
            msg = f"{prefix} due to fetch of from mapped but protected memory"
            exc = exceptions.EmulationFetchProtectedFailure(msg, pc, address=pc)

        elif error.errno == unicorn.UC_ERR_FETCH_UNALIGNED:
            msg = f"{prefix} due to unaligned fetch"
            exc = exceptions.EmulationFetchUnalignedFailure(msg, pc, address=pc)

        elif error.errno == unicorn.UC_ERR_NOMEM:
            msg = f"{prefix} due Out-Of-Memory"
            exc = exceptions.EmulationError(msg)

        elif error.errno == unicorn.UC_ERR_INSN_INVALID:
            msg = f"{prefix} due invalid instruction"
            exc = exceptions.EmulationExecInvalidFailure(msg, pc, i)

        elif error.errno == unicorn.UC_ERR_RESOURCE:
            msg = f"{prefix} due insufficient resources"
            exc = exceptions.EmulationError(msg)

        elif error.errno == unicorn.UC_ERR_EXCEPTION:
            msg = f"{prefix} due cpu exception"
            exc = exceptions.EmulationError(msg)

        else:
            msg = f"{prefix} due to unknown Unicorn error {error.errno}"
            exc = exceptions.EmulationError(msg)

        logger.warn(f"emulation stopped - reason: {error}")

        if i is None:
            logger.warn(
                f"FYI Unicorn rich exception processing unable to read code at pc=0x{pc:x} bc it is unavailable"
            )
        raise exc from error

    def __repr__(self) -> str:
        return f"UnicornEmulator(platform={self.platform})"


__all__ = [
    "UnicornEmulator",
    "SparseHookMiss",
    "UnicornEmulationMemoryReadError",
    "UnicornEmulationMemoryWriteError",
    "UnicornEmulationExecutionError",
]
