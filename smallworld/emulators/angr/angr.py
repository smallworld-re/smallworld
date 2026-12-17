from __future__ import annotations

import logging
import typing

import angr
import claripy
import cle
import pypcode

from ... import exceptions, platforms, utils
from .. import emulator
from ..hookable import check_hookable_range, ranges_overlap
from .default import configure_default_plugins, configure_default_strategy
from .factory import PatchedObjectFactory
from .machdefs import AngrMachineDef
from .machdefs.machdef import GhidraMachineDef
from .replacement import MemoizingReplacementSolver
from .simos import HookableSimOS

log = logging.getLogger(__name__)


def _running_instruction(
    state: angr.SimState,
    machdef: AngrMachineDef,
    instruction: typing.Optional[int] = None,
) -> typing.Optional[int]:
    """angr's address of the instruction a state is running, partway through
    a block.

    angr's p-code engine runs a block at a time and moves the pc register
    only at its end, so partway through it still holds the block's first
    address.  The engine notes the instruction it is on in scratch.ins_addr
    - but only after the instruction breakpoint, so an instruction hook
    passes the breakpoint's address instead - and that holds while the state
    runs the block lifted at its pc, scratch.bbl_addr.  Anywhere else - a
    model, between blocks, a hook that has moved the pc, or angr's VEX
    engine, which keeps the pc register up to date - the pc register is
    right.

    A branch's delay slot is folded into the branch: one instruction mark
    names both, and angr fires the instruction breakpoint for each, but
    records the branch as the instruction running, as Ghidra treats it.  So
    a hook on the delay slot gets the branch's address too, as a memory hook
    on what the delay slot does would.

    Arguments:
        state: The state.
        machdef: The emulator's machine definition.
        instruction: The address an instruction breakpoint fired for.

    Returns:
        The address, in angr's terms, or None where the pc register is right.
    """
    pc = state._ip
    if pc.symbolic or not isinstance(machdef, GhidraMachineDef):
        return None
    if state.scratch.bbl_addr != pc.concrete_value:
        return None
    if instruction is None:
        return state.scratch.ins_addr
    irsb = state.scratch.irsb
    if irsb is not None:
        for op in irsb._ops:
            if op.opcode == pypcode.OpCode.IMARK and len(op.inputs) > 1:
                if any(vn.offset == instruction for vn in op.inputs[1:]):
                    return op.inputs[0].offset
    return instruction


def _faulting_address(state: angr.SimState, machdef: AngrMachineDef) -> int:
    """angr's address of the instruction a state is running, to report a fault."""
    address = _running_instruction(state, machdef)
    return state._ip.concrete_value if address is None else address


class HookHandler(angr.SimProcedure):
    """SimProcedure for implementing "finish" hooks.

    This requires a callback as an extra kwarg.
    """

    def run(self, *args, callback, parent):
        emu = ConcreteAngrEmulator(self.state, parent)
        callback(emu)
        # A hook that moved the program counter, as a model calling back into
        # the program does, carries on there instead of returning.
        if not self.state.regs.ip.symbolic and self.state.addr != self.addr:
            self.inhibit_autoret = True
            self.jump(self.state.regs.ip)
            return None
        ret = parent.machdef.function_return_address(emu)
        if ret is not None:
            # The machine pops its own return address; don't let angr try.
            self.inhibit_autoret = True
            self.jump(ret)
        return None


class AngrEmulator(
    emulator.Emulator,
    emulator.InstructionHookable,
    emulator.FunctionHookable,
    emulator.SyscallHookable,
    emulator.MemoryReadHookable,
    emulator.MemoryWriteHookable,
    emulator.ConstrainedEmulator,
    emulator.SymbolicEmulator,
):
    """
    Angr symbolic execution emulator

    This is primarily designed to support symbolic execution,
    although subclasses can configure angr however they like.

    One challenge with symbolic execution is that
    it doesn't work on a single machine state,
    but rather multiple machine states representing
    parallel execution paths.

    As such, this interface doesn't yet fully support
    all features of the base Emulator class;
    it's not clear what reading or writing machine state
    means when there's more than one state.
    """

    PAGE_SIZE = 4096

    name = "angr-emulator"
    description = "an emulator using angr as its backend"
    version = "0.0"

    def __init__(
        self,
        platform: platforms.Platform,
        preinit=None,
        init=None,
        use_replacement_solver: bool = False,
    ):
        # Initialized bit; tells us if angr state is initialized
        self._initialized: bool = False

        # Dirty bit; tells us if we can modify self.state
        self._dirty: bool = False

        # Linear mode bit; tells us if we're running in forced linear execution
        self._linear: bool = True

        # Use angr's replacement solver instead of the default.
        #
        # This binds labeled values via cheap substitutions rather than a giant
        # conjunction of `symbol == value` constraints (see
        # _write_memory_label_bulk), which is essential for analyses like
        # crash-triage that label large regions of initialized memory.
        #
        # It is OPT-IN, not the default, because the replacement frontend walks
        # every constraint through claripy.replace_dict on each add(), even when
        # no replacements are registered.  That walk is superlinear on the
        # deeply-shared symbolic expressions ordinary emulation produces, so
        # enabling it globally regresses workloads that never label anything.
        self._use_replacement_solver: bool = use_replacement_solver

        # Plugin preset; tells us which plugin preset to use.
        self._plugin_preset = "default"

        # Memory protection bit; tells us if we should error on unmapped accesses
        # This is public; it can be changed freely
        self.error_on_unmapped: bool = False

        # The platform definition;
        # Holds global info about the platform
        self.platdef: platforms.PlatformDef = platforms.PlatformDef.for_platform(
            platform
        )

        # The machine definition;
        # helps translate between angr and smallworld
        self.machdef: AngrMachineDef = AngrMachineDef.for_platform(platform)

        self.platform = platform
        self.preinit = preinit
        self.init = init

        # Cached state modifications,
        # to be applied during initialization
        self._code: typing.List[typing.Tuple[int, bytes]] = list()
        self._register_contents: typing.Dict[
            str, typing.Union[int, claripy.ast.bv.BV]
        ] = dict()
        self._register_labels: typing.Dict[str, str] = dict()
        # The instruction-set mode set before initialization, on a machine
        # that keeps it where angr's registers don't reach (see
        # AngrMachineDef.read_isa_mode); None if none was set.
        self._pending_isa_mode: typing.Optional[int] = None
        self._memory_maps: typing.List[typing.Tuple[int, int]] = list()
        self._memory_contents: typing.List[
            typing.Tuple[int, typing.Union[bytes, claripy.ast.bv.BV]]
        ] = list()
        self._memory_labels: typing.List[typing.Tuple[int, int, str]] = list()
        self._instr_hooks: typing.List[
            typing.Tuple[int, typing.Callable[[emulator.Emulator], None]]
        ] = list()
        self._gb_instr_hook: typing.Optional[
            typing.Callable[[emulator.Emulator], None]
        ] = None
        self._func_hooks: typing.List[
            typing.Tuple[int, typing.Callable[[emulator.Emulator], None]]
        ] = list()
        self._syscall_hooks: typing.Dict[
            int, typing.Callable[[emulator.Emulator], None]
        ] = dict()
        self._gb_syscall_hook: typing.Optional[
            typing.Callable[[emulator.Emulator, int], None]
        ] = None
        self._read_hooks: typing.List[
            typing.Tuple[
                int,
                int,
                typing.Callable[
                    [emulator.Emulator, int, int, claripy.ast.bv.BV],
                    typing.Optional[claripy.ast.bv.BV],
                ],
            ]
        ] = list()
        self._gb_read_hook: typing.Optional[
            typing.Callable[
                [emulator.Emulator, int, int, claripy.ast.bv.BV],
                typing.Optional[claripy.ast.bv.BV],
            ]
        ] = None
        self._write_hooks: typing.List[
            typing.Tuple[
                int,
                int,
                typing.Callable[[emulator.Emulator, int, int, claripy.ast.bv.BV], None],
            ]
        ] = list()
        self._gb_write_hook: typing.Optional[
            typing.Callable[[emulator.Emulator, int, int, claripy.ast.bv.BV], None]
        ] = None
        self._code_bounds: typing.List[typing.Tuple[int, int]] = list()
        self._exit_points: typing.Set[int] = set()
        self._constraints: typing.List[claripy.ast.bool.Bool] = list()
        self._extensions: typing.Dict[str, typing.Any] = dict()

        self.machdef.initialize_state(self)

    def initialize(self):
        """Initialize the emulator

        To take advantage of CLE, we need to know about all code
        before we initialize the angr state objects.
        However, applying register and memory changes requires access
        to the angr state object.

        SmallWorld doesn't support ordering how state is applied,
        so I need to collect it, then apply it once emulation starts.

        This function is invoked automatically when you cycle the emulator,
        but you're free to invoke it early if you want.
        """

        if self._initialized:
            raise exceptions.ConfigurationError("Cannot reinitialize running emulator")

        # Build a single, coherent byte stream out of our code
        self._code.sort(key=lambda x: x[0])

        code = utils.SparseIO()
        segments = list()

        if len(self._code) > 0:
            code_ranges = utils.RangeCollection()
            base_address = self._code[0][0]
            for addr, data in self._code:
                size = len(data)
                code.seek(addr - base_address)
                code.write(data)
                code_ranges.add_range((addr, addr + size))
            segments = list(
                map(lambda x: (x[0] - base_address, x[0], x[1] - x[0]), code_ranges)
            )

        # Create an angr project using a blank byte stream,
        # and registered as self-modifying so we can load more code later.
        backend = cle.Blob(
            None, code, is_main_bin=True, arch=self.machdef.angr_arch, segments=segments
        )
        loader = cle.Loader(backend)
        self.proj: angr.Project = angr.Project(
            loader,
            engine=self.machdef.angr_engine,
            selfmodifying_code=True,
            simos=HookableSimOS,
        )
        # Override the default factory
        self.proj.factory = PatchedObjectFactory(
            self.proj, type(self.proj.factory.default_engine)
        )

        # Configure default plugin preset.
        # Do this before creating the state, so the state inherits the correct preset.
        # Also do this before preinit, so that analyses can inherit from the default.
        configure_default_plugins(self)

        # If preinit is specified, run it.
        if self.preinit is not None:
            self.preinit(self)

        # Create a completely blank entry state
        add_options = {
            # angr.options.BYPASS_UNSUPPORTED_SYSCALL,
            angr.options.KEEP_IP_SYMBOLIC,
            angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
            angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
        }
        if self._use_replacement_solver:
            # Bind labeled values via solver replacements rather than a giant
            # conjunction of `symbol == value` constraints.  See
            # _write_memory_label_bulk.  Opt-in only: the replacement frontend
            # runs claripy.replace_dict over every constraint on each add(),
            # which is superlinear on deeply-shared symbolic expressions, so it
            # must not be imposed on workloads that never label memory.
            add_options.add(angr.options.REPLACEMENT_SOLVER)
        self.state = self.proj.factory.blank_state(
            plugin_preset=self._plugin_preset,
            add_options=add_options,
            remove_options={
                angr.options.SIMPLIFY_CONSTRAINTS,
                angr.options.SIMPLIFY_EXIT_GUARD,
                angr.options.SIMPLIFY_EXIT_STATE,
                angr.options.SIMPLIFY_EXIT_TARGET,
                angr.options.SIMPLIFY_EXPRS,
                angr.options.SIMPLIFY_MEMORY_READS,
                angr.options.SIMPLIFY_MEMORY_WRITES,
                angr.options.SIMPLIFY_REGISTER_READS,
                angr.options.SIMPLIFY_REGISTER_WRITES,
            },
        )
        if self._use_replacement_solver:
            # Swap angr's stock replacement solver for the memoizing one, whose
            # replacement walk is linear rather than exponential in expression
            # sharing depth.  Safe to install here: no constraints or
            # replacements exist on the fresh state yet.
            self.state.solver._stored_solver = MemoizingReplacementSolver(
                auto_replace=False
            )

        # If we're in linear mode,
        # limit the maximum number of results when solving
        # for a symbolic IP.  If the IP has constrained solutions,
        # solutions, the default maximum of 256 will take a while to resolve.
        if self._linear:
            self.state.options.symbolic_ip_max_targets = 1

        # Create a simulation manager for our entry state.
        # save_unsat=False: with it on, angr keeps a full state copy for every
        # unsatisfiable successor. A guest that loops keeps generating them (the
        # not-taken side of each concrete branch is unsat), so the stash grows
        # one heavy state per iteration and a long run climbs to an OOM. No
        # maintained code reads the stash; the only readers are in
        # analyses/unstable, and even there angr_nwbt drops it every step, so it
        # never wanted them to accumulate either.
        self.mgr = self.proj.factory.simulation_manager(self.state, save_unsat=False)

        # Configure default simulation strategy.
        configure_default_strategy(self)

        # If we have an init runner, run it.
        if self.init:
            self.init(self)

        # Configure the state with default memory access breakpoints.
        # These pick up unmapped accesses if you want to detect them.
        def sym_read_callback(state):
            addr = state.inspect.mem_read_address
            if not isinstance(addr, int):
                addr = addr.concrete_value
            size = state.inspect.mem_read_length
            if (
                self.error_on_unmapped
                and len(
                    state.scratch.memory_map.get_missing_ranges((addr, addr + size))
                )
                > 0
            ):
                raise exceptions.EmulationReadUnmappedFailure(
                    "Read of unmapped memory",
                    _faulting_address(state, self.machdef),
                    address=addr,
                )

        self.state.inspect.b("mem_read", when=angr.BP_BEFORE, action=sym_read_callback)

        def sym_write_callback(state):
            addr = state.inspect.mem_write_address
            if not isinstance(addr, int):
                addr = addr.concrete_value
            size = state.inspect.mem_write_length
            if size is None:
                # This really shouldn't be None, but what do I know?
                # Use the write expression's size as a placeholder
                size = state.inspect.mem_write_expr.size() // 8
            if (
                self.error_on_unmapped
                and len(
                    state.scratch.memory_map.get_missing_ranges((addr, addr + size))
                )
                > 0
            ):
                raise exceptions.EmulationWriteUnmappedFailure(
                    "Write of unmapped memory",
                    _faulting_address(state, self.machdef),
                    address=addr,
                )

        self.state.inspect.b(
            "mem_write", when=angr.BP_BEFORE, action=sym_write_callback
        )

        # Mark this emulator as initialized
        self._initialized = True

        # Read back any changes that happened before initialization.
        for name, content in self._register_contents.items():
            self.write_register_content(name, content)

        if self.platdef.isa_bit is platforms.IsaBit.SELECTS:
            # The pending writes left the core in this mode, or it starts in
            # the machine's reset mode.
            mode = self._pending_isa_mode
            if mode is None:
                mode = self.machdef.read_isa_mode(None)
            if mode is not None:
                self.set_isa_mode(mode)

        for name, label in self._register_labels.items():
            self.write_register_label(name, label)

        for addr, size in self._memory_maps:
            self.map_memory(addr, size)

        for addr, content in self._memory_contents:
            self.write_memory_content(addr, content)

        self._write_memory_label_bulk(self._memory_labels)

        for addr, func in self._instr_hooks:
            self.hook_instruction(addr, func)

        if self._gb_instr_hook is not None:
            self.hook_instructions(self._gb_instr_hook)

        for addr, func in self._func_hooks:
            self.hook_function(addr, func)

        for num, func in self._syscall_hooks.items():
            self.hook_syscall(num, func)

        if self._gb_syscall_hook is not None:
            self.hook_syscalls(self._gb_syscall_hook)

        for start, end, func in self._read_hooks:
            self.hook_memory_read_symbolic(start, end, func)

        if self._gb_read_hook is not None:
            self.hook_memory_reads_symbolic(self._gb_read_hook)

        for start, end, func in self._write_hooks:
            self.hook_memory_write_symbolic(start, end, func)

        if self._gb_write_hook is not None:
            self.hook_memory_writes_symbolic(self._gb_write_hook)

        for start, end in self._code_bounds:
            self.add_bound(start, end)

        for addr in self._exit_points:
            self.add_exit_point(addr)

        for expr in self._constraints:
            self.add_constraint(expr)

        self.state.scratch.extensions |= self._extensions

    def read_register_symbolic(self, name: str) -> claripy.ast.bv.BV:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Cannot read registers before initialization"
            )

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Reading registers not supported once execution begins."
            )

        is_pc = self._is_pc(name)
        if name == "pc":
            name = self.platdef.pc_register

        if name in self.machdef.synthesized_registers:
            return self.machdef.read_synthesized(self.state, name)

        off, size = self.machdef.angr_reg(name)
        value = self.state.registers.load(off, size)
        if is_pc:
            value = self.machdef.pc_from_engine(self.state, value)
        return value

    def read_register_content(self, name: str) -> int:
        out = self.read_register_symbolic(name)
        if out.symbolic:
            raise exceptions.SymbolicValueError(f"Register {name} is symbolic")
        else:
            return out.concrete_value

    def read_register_type(self, name: str) -> typing.Optional[typing.Any]:
        return None

    def read_register_label(self, name: str) -> typing.Optional[str]:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Cannot read registers before initialization"
            )

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Reading register not supported once execution begins."
            )

        if name == "pc":
            name = self.platdef.pc_register

        if name in self.machdef.synthesized_registers:
            # Built from several of angr's registers, so never a pure label
            return None

        try:
            # This considers all BVSs to be labeled values;
            # if it has a name, we're giving it to you.
            off, size = self.machdef.angr_reg(name)
            out = self.state.registers.load(off, size)
            if out.symbolic:
                if out.op == "BVS":
                    # This is a "pure" label; we can return it.
                    return out.args[0]
                else:
                    # This is a mixed expression; we can't return it
                    log.warn(f"Register {name} contains a symbolic expression")
                    raise exceptions.SymbolicValueError(
                        f"Register {name} contains a symbolic expression"
                    )
            else:
                # No propagated label
                return None
        except ValueError:
            # TODO: Handle invalid registers more gracefully
            return None

    def write_register_content(
        self, name: str, content: typing.Union[None, int, claripy.ast.bv.BV]
    ) -> None:
        if content is not None and self._is_pc(name):
            content = self._pc_to_engine(content)

        if name in self.machdef.synthesized_registers and content is not None:
            self._write_synthesized(name, content)
            return

        if not self._initialized and content is not None:
            if name == "pc":
                name = self.platdef.pc_register
            # Test that the angr register exists
            _, _ = self.machdef.angr_reg(name)
            self._register_contents[name] = content
            return
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing registers not supported once execution begins."
            )
        # This will replace any value - symbolic or otherwise - currently in the emulator.
        # Since labels are treated as symbolic values, it must be called before
        # write_register_label().

        if name == "pc":
            name = self.platdef.pc_register
        off, size = self.machdef.angr_reg(name)

        if content is None:
            v = claripy.BVS("UNINITIALIZED", size * 8)
        elif isinstance(content, int):
            v = claripy.BVV(content, size * 8)
        elif isinstance(content, claripy.ast.bv.BV):
            v = content
        else:
            raise TypeError(
                f"Content for register {name} was {type(content)}; expected (None | int | claripy.ast.bv.BV)"
            )

        if v.size() != size * 8:
            raise exceptions.ConfigurationError(
                f"Register {name} has size {size}, but content has size {v.size() // 8}"
            )

        self.state.registers.store(off, v)

    def write_register_type(
        self, name: str, type: typing.Optional[typing.Any] = None
    ) -> None:
        pass

    def _is_pc(self, name: str) -> bool:
        """Whether a register name, or an alias such as r15, names pc."""
        if name == "pc" or name == self.platdef.pc_register:
            return True
        try:
            return (
                self.machdef.angr_reg(name)[0]
                == self.machdef.angr_reg(self.platdef.pc_register)[0]
            )
        except (KeyError, exceptions.UnsupportedRegisterError):
            # Left for the register lookup itself to report
            return False

    def _pc_to_engine(
        self, content: typing.Union[int, claripy.ast.bv.BV]
    ) -> typing.Union[int, claripy.ast.bv.BV]:
        """The value angr's pc holds for a write of `content` to pc"""
        if isinstance(content, claripy.ast.bv.BV):
            if content.symbolic:
                return content
            size: typing.Optional[int] = content.size()
            value = content.concrete_value
        else:
            size = None
            value = content
        if self.platdef.isa_bit is platforms.IsaBit.SELECTS and value & 1:
            # An odd pc selects the alternate instruction set, as a jump to
            # it does; an even one leaves the mode as it is, so pc can be
            # written back as read. pc_to_engine() still sees the bit, so
            # it needn't read the mode back from the state.
            try:
                self.set_isa_mode(1)
            except exceptions.UnsupportedRegisterError:
                # This machine runs one of them only.
                pass
        state = self.state if self._initialized else None
        value = self.machdef.pc_to_engine(state, value)
        return value if size is None else claripy.BVV(value, size)

    def _write_synthesized(
        self, name: str, content: typing.Union[int, claripy.ast.bv.BV]
    ) -> None:
        if not self._initialized:
            # Replayed by initialize(), once there is a state to build it in.
            self._register_contents[name] = content
            isa_mode_register = self.platdef.isa_mode_register
            if isa_mode_register is not None and isa_mode_register[0] == name:
                # The mode it holds is pending until then, too.
                concrete: typing.Optional[int]
                if isinstance(content, int):
                    concrete = content
                else:
                    concrete = None if content.symbolic else content.concrete_value
                if concrete is not None:
                    self._pending_isa_mode = (concrete >> isa_mode_register[1]) & 1
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing registers not supported once execution begins."
            )
        else:
            size = self.platdef.registers[name].size * 8
            value = claripy.BVV(content, size) if isinstance(content, int) else content
            self.machdef.write_synthesized(self.state, name, value)

    def write_register_label(
        self, name: str, label: typing.Optional[str] = None
    ) -> None:
        if label is None:
            return
        if name in self.machdef.synthesized_registers:
            if name not in self.machdef.labeled_synthesized_registers:
                raise exceptions.UnsupportedRegisterError(
                    f"Register {name} can't hold a label on {self.platdef.architecture}"
                )
        if not self._initialized:
            if name == "pc":
                name = self.platdef.pc_register
            if name not in self.machdef.synthesized_registers:
                # Test that the angr register exists
                _, _ = self.machdef.angr_reg(name)
            self._register_labels[name] = label
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing registers not supported once execution begins."
            )
        else:
            if name == "pc":
                name = self.platdef.pc_register
            synthesized = name in self.machdef.synthesized_registers
            if synthesized:
                v = self.machdef.read_synthesized(self.state, name)
                size = v.size() // 8
            else:
                off, size = self.machdef.angr_reg(name)
                v = self.state.registers.load(off, size)

            # This will bind whatever value is currently in the register
            # to a symbol named after the label
            # The same label will ALWAYS map to the same symbol!
            # This can introduce unintended restrictions on exploration,
            # or even a contradictory state.
            s = claripy.BVS(label, size * 8, explicit_name=True)

            if not self.state.solver.satisfiable(extra_constraints=[v == s]):
                # Creating this binding will definitely cause a contradiction.
                # Have you already used this label somewhere else?
                raise exceptions.ConfigurationError(
                    f"Contradiction binding register {name} to label {label}"
                )

            # Passing the last check doesn't guarantee you're safe.
            # There may be over-constraints.  Please be careful.
            if synthesized:
                self.machdef.write_synthesized(self.state, name, s)
            else:
                self.state.registers.store(off, s)
            self.state.solver.add(v == s)

    def _load_for_harness(self, address: int, size: int) -> claripy.ast.bv.BV:
        """Load memory for the harness, not the program: the program's memory
        read hooks don't run, as on the other emulators, but unmapped memory is
        still refused."""
        if self.error_on_unmapped and self.state.scratch.memory_map.get_missing_ranges(
            (address, address + size)
        ):
            raise exceptions.EmulationReadUnmappedFailure(
                "Read of unmapped memory",
                self.state._ip.concrete_value,
                address=address,
            )
        return self.state.memory.load(
            address, size, inspect=False, disable_actions=True
        )

    def read_memory_content(self, address: int, size: int) -> bytes:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Cannot read memory before initialization"
            )

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Reading memory not supported once execution begins."
            )
        v = self._load_for_harness(address, size)
        if v.symbolic:
            log.warn(f"Memory at {hex(address)} ({size} bytes) is symbolic")
            raise exceptions.SymbolicValueError(f"Memory at {hex(address)} is symbolic")

        # angr loads memory big-endian, so the value's first byte is the
        # byte at `address`. Converting byte by byte builds an AST per byte,
        # which takes tens of seconds for a large image.
        return v.concrete_value.to_bytes(size, "big")

    def read_memory_symbolic(self, address: int, size: int) -> claripy.ast.bv.BV:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Cannot read memory before initialization"
            )

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Reading memory not supported once execution begins."
            )
        return self._load_for_harness(address, size)

    def read_memory_type(self, address: int, size: int) -> typing.Optional[typing.Any]:
        return None

    def read_memory_label(self, address: int, size: int) -> typing.Optional[str]:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Cannot read memory before initialization"
            )

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing memory not supported once execution begins."
            )
        v = self._load_for_harness(address, size)
        if v.symbolic:
            if v.op == "Extract":
                # You got a piece of a possibly-labeled expression
                # Try parsing the inner expression to see if it's a single symbol.
                v = v.args[2]

            if v.op == "BVS":
                # You got a single symbol; I'll treat it as a label
                return v.args[0]
            else:
                # You got a symbolic expression; I can't decode it further
                log.warn(f"Memory at {hex(address)} ({size} bytes) is symbolic: {v}")
                raise exceptions.SymbolicValueError(
                    f"Memory at {hex(address)} is symbolic"
                )
        else:
            # Definitely no labels here
            return None

    def map_memory(self, address: int, size: int) -> None:
        if not self._initialized:
            self._memory_maps.append((address, size))
        else:
            if self._dirty and not self._linear:
                raise NotImplementedError(
                    "Mapping memory not supported once execution begins."
                )
            # Unlike Unicorn, angr doesn't care about pages.
            region = (address, address + size)
            self.state.scratch.memory_map.add_range(region)

    def get_memory_map(self) -> typing.List[typing.Tuple[int, int]]:
        if not self._initialized:
            return list(map(lambda x: (x[0], x[0] + x[1]), self._memory_maps))
        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Mapping memory not supported once execution begins."
            )
        return list(self.state.scratch.memory_map.ranges)

    def write_memory_content(
        self, address: int, content: typing.Union[bytes, claripy.ast.bv.BV]
    ) -> None:
        size = len(content) if isinstance(content, bytes) else content.size() // 8
        self._refuse_register_file_write(self.machdef.register_file, address, size)
        if not self._initialized:
            self._memory_contents.append((address, content))
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing memory not supported once execution begins."
            )
        else:
            log.debug(f"Storing {len(content)} bytes at {hex(address)}")
            if isinstance(content, bytes):
                content = claripy.BVV(content)
            self.state.memory.store(address, content, inspect=False)

    def write_memory_type(
        self, address: int, size: int, type: typing.Optional[typing.Any] = None
    ) -> None:
        pass

    def write_memory_label(
        self, address: int, size: int, label: typing.Optional[str] = None
    ) -> None:
        if label is None:
            return
        elif not self._initialized:
            self._memory_labels.append((address, size, label))
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing memory not supported once execution begins."
            )
        else:
            # This will bind whatever value is currently at this address
            # to a symbol named after the label
            #
            # The same label will ALWAYS map to the same symbol!
            # This can introduce unintended restrictions on exploration,
            # or even a contradictory state.
            #
            # This will trigger angr's default value computation,
            # which may cause spurious results in some analyses.
            s = claripy.BVS(label, size * 8, explicit_name=True)
            v = self._load_for_harness(address, size)
            if not self.state.solver.satisfiable(extra_constraints=[v == s]):
                # Creating this binding will definitely cause a contradiction.
                # Have you already used this label somewhere else?
                raise exceptions.ConfigurationError(
                    f"Contradiction binding memory at {hex(address)} to label {label}"
                )

            # Passing the last check doesn't mean you're safe.
            # There may be over-constraints.  Please be careful.
            self.state.memory.store(address, s, inspect=False)
            self.state.solver.add(v == s)
            self.state.solver.simplify()

    def _write_memory_label_bulk(
        self, labels: typing.List[typing.Tuple[int, int, typing.Optional[str]]]
    ) -> None:
        # Variant of write_memory_label that applies multiple labels in one go.
        # This addresses a performance bottleneck during initialization;
        # it's not really intended for public use,
        # as it lacks some of the safety checks.
        #
        # When the replacement solver is enabled, we bind each label to its
        # concrete value as a solver replacement (a substitution) rather than a
        # `symbol == value` constraint.  The label symbol still lives in the
        # stored AST, so provenance is preserved for data-flow analyses, but the
        # binding never reaches z3.  Otherwise the first solve has to ingest one
        # giant conjunction covering every initialized byte, which exhausts time
        # and memory.  If someone has disabled REPLACEMENT_SOLVER, fall back to
        # the constraint-based binding.
        use_replacement = angr.options.REPLACEMENT_SOLVER in self.state.options
        cs = list()
        for addr, size, label in labels:
            if label is None:
                continue
            s = claripy.BVS(label, size * 8, explicit_name=True)
            v = self.state.memory.load(addr, size)
            self.state.memory.store(addr, s)
            if use_replacement:
                self.state.solver._solver.add_replacement(s, v)
            else:
                cs.append(s == v)
        if cs:
            self.state.solver.add(claripy.And(*cs))

    def write_code(self, address: int, content: bytes):
        if self._initialized:
            log.warning(
                f"Writing {len(content)} bytes of code to {hex(address)} after initialization!"
            )
            self.write_memory_content(address, content)
        else:
            self._code.append((address, content))

    def hook_instruction(
        self, address: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        if not self._initialized:
            self._instr_hooks.append((address, function))

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Instruction hooking not supported once execution begins"
            )

        elif address in self.state.scratch.insn_bps:
            raise exceptions.ConfigurationError(
                "Instruction at address {hex(address)} is already hooked"
            )

        else:

            def hook_handler(state):
                emu = ConcreteAngrEmulator(
                    state, self, instruction=state.inspect.instruction
                )
                function(emu)

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            self.state.scratch.insn_bps[address] = [
                self.state.inspect.b(
                    "instruction",
                    when=angr.BP_BEFORE,
                    action=hook_handler,
                    instruction=addr,
                )
                for addr in self.machdef.code_addresses(address)
            ]

    def unhook_instruction(self, address: int) -> None:
        if not self._initialized:
            self._instr_hooks = list(
                filter(lambda x: x[0] != address, self._instr_hooks)
            )

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Instruction hooking not supported once execution begins"
            )

        elif address not in self.state.scratch.insn_bps:
            raise exceptions.ConfigurationError(
                "Instruction at address {hex(address)} is not hooked"
            )

        else:
            bps = self.state.scratch.insn_bps[address]
            del self.state.scratch.insn_bps[address]

            for bp in bps:
                self.state.inspect.remove_breakpoint("instruction", bp)

    def hook_instructions(
        self, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        if not self._initialized:
            self._gb_instr_hook = function

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Global instruction hooking not supported once execution begins"
            )

        elif self.state.scratch.global_insn_bp is not None:
            raise exceptions.ConfigurationError(
                "Global instruction hook already registered"
            )

        else:

            def hook_handler(state):
                emu = ConcreteAngrEmulator(
                    state, self, instruction=state.inspect.instruction
                )
                function(emu)

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            self.state.scratch.global_insn_bp = self.state.inspect.b(
                "instruction", when=angr.BP_BEFORE, action=hook_handler
            )

    def unhook_instructions(self) -> None:
        if not self._initialized:
            self._gb_instr_hook = None

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Global instruction unhooking not supported once execution begins"
            )

        elif self.state.scratch.global_insn_bp is None:
            raise exceptions.ConfigurationError("No global instruction hook present")

        else:
            bp = self.state.scratch.global_insn_bp
            self.state.scratch.global_insn_bp = None
            self.state.inspect.remove_breakpoint("instruction", bp)

    def hook_function(
        self, address: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        if not self._initialized:
            self._func_hooks.append((address, function))

        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot hook functions once emulation starts")

        else:
            hook = HookHandler(callback=function, parent=self)
            for addr in self.machdef.code_addresses(address):
                self.proj.hook(addr, hook, 0)
                self.state.scratch.func_bps[addr] = None

            self.map_memory(address, 1)

    def unhook_function(self, address: int) -> None:
        if not self._initialized:
            self._func_hooks = list(filter(lambda x: x[0] != address, self._func_hooks))

        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot unhook functions once emulation starts")

        else:
            for addr in self.machdef.code_addresses(address):
                self.proj.unhook(addr)

    def get_isa_mode(self) -> int:
        platdef = self._check_isa_bit()
        if platdef.isa_bit is platforms.IsaBit.REQUIRED:
            return super().get_isa_mode()
        state = self.state if self._initialized else None
        if state is None and self._pending_isa_mode is not None:
            return self._pending_isa_mode
        mode = self.machdef.read_isa_mode(state)
        return super().get_isa_mode() if mode is None else mode

    def set_isa_mode(self, mode: int) -> None:
        platdef = self._check_isa_bit()
        if platdef.isa_bit is platforms.IsaBit.REQUIRED:
            super().set_isa_mode(mode)
            return
        if not self._initialized:
            if self.machdef.read_isa_mode(None) is None:
                # The generic path queues it as a register write.
                super().set_isa_mode(mode)
            else:
                # initialize() sets it once every pending write is in.
                self._pending_isa_mode = int(mode) & 1
            return
        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Writing registers not supported once execution begins."
            )
        if not self.machdef.write_isa_mode(self.state, mode):
            super().set_isa_mode(mode)

    def hook_syscall(
        self, number: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        if not self._initialized:
            self._syscall_hooks[number] = function
        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot hook syscalls once emulation starts")
        elif number in self.state.scratch.syscall_funcs:
            raise exceptions.ConfigurationError(
                f"Already have a syscall hook for {number}"
            )
        else:

            def syscall_handler(state):
                function(ConcreteAngrEmulator(state, self))

            self.state.scratch.syscall_funcs[number] = syscall_handler

    def unhook_syscall(self, number: int) -> None:
        if not self._initialized:
            del self._syscall_hooks[number]

        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot unhook syscalls once emulation starts")

        elif number not in self.state.scratch.syscall_funcs:
            raise exceptions.ConfigurationError(f"No syscall hook for {number}")

        else:
            del self.state.scratch.syscall_funcs[number]

    def hook_syscalls(
        self, function: typing.Callable[[emulator.Emulator, int], None]
    ) -> None:
        if not self._initialized:
            self._gb_syscall_hook = function

        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot hook syscalls once emulation starts")

        elif self.state.scratch.global_syscall_func is not None:
            raise exceptions.ConfigurationError("Already have a global syscall hook")

        else:

            def syscall_handler(state, number: int):
                function(ConcreteAngrEmulator(state, self), number)

            self.state.scratch.global_syscall_func = syscall_handler

    def unhook_syscalls(self) -> None:
        if not self._initialized:
            # Before initialization the global hook lives in _gb_syscall_hook
            # (set by hook_syscalls); self.state does not exist yet. Mirror the
            # other unhook_* methods and clear the pending hook instead of
            # dereferencing self.state.scratch.
            self._gb_syscall_hook = None
            return

        if self._dirty and not self._linear:
            raise NotImplementedError("Cannot unhook syscalls once emulation starts")

        if self.state.scratch.global_syscall_func is None:
            raise exceptions.ConfigurationError("No global syscall hook registered")
        self.state.scratch.global_syscall_func = None

    def hook_memory_read_symbolic(
        self,
        start: int,
        end: int,
        function: typing.Callable[
            [emulator.Emulator, int, int, claripy.ast.bv.BV],
            typing.Optional[claripy.ast.bv.BV],
        ],
    ) -> None:
        check_hookable_range(start, end, "memory read")
        if not self._initialized:
            self._read_hooks.append((start, end, function))

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif (start, end) in self.state.scratch.mem_read_bps:
            raise exceptions.ConfigurationError(
                f"{hex(start)}-{hex(end)} already hooked for reads"
            )

        else:
            # This uses angr's conditional breakpoint facility
            def read_condition(state):
                # The breakpoint condition.
                # This needs to be a bit clever to detect reads at bound symbolic addresses.
                # The actual address won't get concretized until later
                read_start = state.inspect.mem_read_address
                if not isinstance(read_start, int):
                    if read_start.symbolic:
                        try:
                            values = state.solver.eval_atmost(read_start, 1)
                            # Truly unbound address.
                            # Assume it won't collapse to our hook address
                            if len(values) < 1:
                                return False
                            read_start = values[0]
                        except angr.errors.SimUnsatError:
                            return False
                        except angr.errors.SimValueError:
                            return False
                    else:
                        read_start = read_start.concrete_value
                    state.inspect.mem_read_address = read_start
                read_size = state.inspect.mem_read_length

                if read_size is None:
                    return False
                read_end = read_start + read_size

                # Use this point to implement memory map checking
                if (
                    self.error_on_unmapped
                    and len(
                        state.scratch.memory_map.get_missing_ranges(
                            (read_start, read_end)
                        )
                    )
                    > 0
                ):
                    raise exceptions.EmulationError(
                        f"Read of unmapped memory at {hex(read_start)}"
                    )

                return ranges_overlap(range(read_start, read_end), range(start, end))

            def read_callback(state):
                # The breakpoint action.
                addr = state.inspect.mem_read_address
                size = state.inspect.mem_read_length
                expr = state.inspect.mem_read_expr
                res = function(ConcreteAngrEmulator(state, self), addr, size, expr)

                if res is None:
                    res = expr
                state.inspect.mem_read_expr = res

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            bp = self.state.inspect.b(
                "mem_read",
                when=angr.BP_AFTER,
                condition=read_condition,
                action=read_callback,
            )
            self.state.scratch.mem_read_bps[(start, end)] = bp

    def hook_memory_read(
        self,
        start: int,
        end: int,
        function: typing.Callable[
            [emulator.Emulator, int, int, bytes], typing.Optional[bytes]
        ],
    ):
        # Most of the machinery is handled in hook_memory_read_symbolic
        # We just need to concretize the inputs and claripy the outputs
        def sym_callback(
            emu: emulator.Emulator, addr: int, size: int, expr: claripy.ast.bv.BV
        ) -> typing.Optional[claripy.ast.bv.BV]:
            if not isinstance(emu, ConcreteAngrEmulator):
                raise TypeError("Where'd you get your emu?")
            if expr.symbolic:
                # Have the solver handle binding resolution for us.
                try:
                    values = emu.state.solver.eval_atmost(expr, 1)
                    if len(values) < 1:
                        raise exceptions.AnalysisError(f"No possible values fpr {expr}")
                    value = values[0].to_bytes(size, byteorder=self.byteorder)
                    log.debug("Collapsed symbolic {expr} to {values[0]:x} for MMIO")
                except angr.errors.SimUnsatError:
                    raise exceptions.AnalysisError(f"No possible values for {expr}")
                except angr.errors.SimValueError:
                    # Reading an MMIO region before anything wrote it yields an
                    # unconstrained symbolic value with no single solution. Unlike
                    # the write wrappers (where the guest supplies the value, so an
                    # unbound value is a hard error), a read must hand the device
                    # callback *some* concrete bytes; zeros is the default the
                    # callback is free to override. Do not raise here -- reading
                    # uninitialized MMIO is a normal, supported case (see the
                    # memhook integration scenario).
                    value = b"\x00" * size
            else:
                value = expr.concrete_value.to_bytes(size, byteorder=self.byteorder)
            res = function(emu, addr, size, value)
            if res is not None:
                res_expr = claripy.BVV(res)
                if self.platform.byteorder == platforms.Byteorder.LITTLE:
                    # Fix byte order if needed.
                    # I don't know _why_ this is needed,
                    # but encoding the result as little-endian on a little-endian
                    # system produces the incorrect value in the machine state.
                    res_expr = claripy.Reverse(res_expr)
                return res_expr
            return res

        self.hook_memory_read_symbolic(start, end, sym_callback)

    def unhook_memory_read(self, start: int, end: int):
        if not self._initialized:
            self._read_hooks = list(
                filter(lambda x: x[0] != start or x[1] != end, self._read_hooks)
            )

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif (start, end) not in self.state.scratch.mem_read_bps:
            raise exceptions.ConfigurationError(
                f"{hex(start)} - {hex(end)} is not hooked for reads"
            )
        else:
            bp = self.state.scratch.mem_read_bps[(start, end)]
            del self.state.scratch.mem_read_bps[(start, end)]
            self.state.inspect.remove_breakpoint("mem_read", bp=bp)

    def hook_memory_reads_symbolic(
        self,
        function: typing.Callable[
            [emulator.Emulator, int, int, claripy.ast.bv.BV],
            typing.Optional[claripy.ast.bv.BV],
        ],
    ) -> None:
        if not self._initialized:
            self._gb_read_hook = function

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif self.state.scratch.global_read_bp is not None:
            raise exceptions.ConfigurationError(
                "Global memory read hook already present"
            )

        else:

            def read_callback(state):
                # the breakpoint action.
                addr = state.inspect.mem_read_address
                if not isinstance(addr, int):
                    addr = addr.concrete_value
                size = state.inspect.mem_read_length
                expr = state.inspect.mem_read_expr

                res = function(ConcreteAngrEmulator(state, self), addr, size, expr)

                if res is None:
                    res = expr
                # A symbolic callback returns a BV already in platform (numeric)
                # order, so it is stored as-is -- matching the range API
                # (hook_memory_read_symbolic). The byte reversal belongs only in
                # the concrete bytes->BV wrappers, not here; keeping it here made
                # the two symbolic read APIs disagree on byte order.
                state.inspect.mem_read_expr = res

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            bp = self.state.inspect.b(
                "mem_read",
                when=angr.BP_AFTER,
                action=read_callback,
            )
            self.state.scratch.global_read_bp = bp

    def hook_memory_reads(
        self,
        function: typing.Callable[
            [emulator.Emulator, int, int, bytes], typing.Optional[bytes]
        ],
    ):
        # Symbolic version does most of the lifting;
        # we just need to translate the values
        def sym_callback(
            emu: emulator.Emulator, addr: int, size: int, expr: claripy.ast.bv.BV
        ) -> typing.Optional[claripy.ast.bv.BV]:
            if not isinstance(emu, ConcreteAngrEmulator):
                raise TypeError("Where'd you get your emu?")
            if expr.symbolic:
                # Have the solver handle binding resolution for us.
                try:
                    values = emu.state.solver.eval_atmost(expr, 1)
                    if len(values) < 1:
                        raise exceptions.AnalysisError(f"No possible values fpr {expr}")
                    value = values[0].to_bytes(size, byteorder=self.byteorder)
                    log.debug("Collapsed symbolic {expr} to {values[0]:x} for MMIO")
                except angr.errors.SimUnsatError:
                    raise exceptions.AnalysisError(f"No possible values for {expr}")
                except angr.errors.SimValueError:
                    raise exceptions.AnalysisError(
                        f"Unbound value for MMIO write to {hex(addr)}: {expr}"
                    )
            else:
                value = expr.concrete_value.to_bytes(size, byteorder=self.byteorder)
            res = function(emu, addr, size, value)
            if res is not None:
                res_expr = claripy.BVV(res)
                if self.platform.byteorder == platforms.Byteorder.LITTLE:
                    # Fix byte order if needed. The reversal that used to live in
                    # hook_memory_reads_symbolic's callback belongs here, in the
                    # concrete bytes->BV wrapper (mirroring hook_memory_read), so
                    # the concrete all-reads path is unchanged.
                    res_expr = claripy.Reverse(res_expr)
                return res_expr
            return res

        self.hook_memory_reads_symbolic(sym_callback)

    def unhook_memory_reads(self) -> None:
        if not self._initialized:
            self._gb_read_hook = None

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory unhooking not supported once execution begins"
            )

        elif self.state.scratch.global_read_bp is None:
            raise exceptions.ConfigurationError("Global memory read hook not present")

        else:
            bp = self.state.scratch.global_read_bp
            self.state.scratch.global_read_bp = None
            self.state.inspect.remove_breakpoint("mem_read", bp)

    def hook_memory_write_symbolic(
        self,
        start: int,
        end: int,
        function: typing.Callable[
            [emulator.Emulator, int, int, claripy.ast.bv.BV], None
        ],
    ) -> None:
        check_hookable_range(start, end, "memory write")
        if not self._initialized:
            self._write_hooks.append((start, end, function))

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif (start, end) in self.state.scratch.mem_write_bps:
            raise exceptions.ConfigurationError(
                f"{hex(start)} - {hex(end)} already hooked for writes"
            )

        else:

            def write_condition(state):
                write_start = state.inspect.mem_write_address
                if not isinstance(write_start, int):
                    if write_start.symbolic:
                        # Need to use the solver to resolve this.
                        try:
                            values = state.solver.eval_atmost(write_start, 1)
                            if len(values) < 1:
                                return False
                            write_start = values[0]
                        except angr.errors.SimUnsatError:
                            return False
                        except angr.errors.SimValueError:
                            return False
                    else:
                        write_start = write_start.concrete_value
                    # Populate concrete value back to the inspect struct
                    state.inspect.mem_write_address = write_start
                write_size = state.inspect.mem_write_length

                if write_size is None:
                    # Some ISAs don't populate mem_write_length.
                    # Infer length from value
                    write_size = len(state.inspect.mem_write_expr) // 8
                    # Populate concrete value back to the inspect struct
                    state.inspect.mem_write_length = write_size
                write_end = write_start + write_size

                # Use this point to implement memory map checking
                if (
                    self.error_on_unmapped
                    and len(
                        state.scratch.memory_map.get_missing_ranges(
                            (write_start, write_end)
                        )
                    )
                    > 0
                ):
                    raise exceptions.EmulationError(
                        f"Read of unmapped memory at {hex(write_start)}"
                    )

                return ranges_overlap(range(write_start, write_end), range(start, end))

            def write_callback(state):
                addr = state.inspect.mem_write_address
                size = state.inspect.mem_write_length
                expr = state.inspect.mem_write_expr

                if size is None:
                    size = len(expr)

                function(ConcreteAngrEmulator(state, self), addr, size, expr)

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            bp = self.state.inspect.b(
                "mem_write",
                when=angr.BP_BEFORE,
                condition=write_condition,
                action=write_callback,
            )
            self.state.scratch.mem_write_bps[(start, end)] = bp

    def hook_memory_write(
        self,
        start: int,
        end: int,
        function: typing.Callable[[emulator.Emulator, int, int, bytes], None],
    ) -> None:
        def sym_callback(
            emu: emulator.Emulator, addr: int, size: int, expr: claripy.ast.bv.BV
        ) -> None:
            if not isinstance(emu, ConcreteAngrEmulator):
                raise TypeError("Where'd you get your emu?")
            if expr.symbolic:
                # Have the solver handle binding resolution for us.
                try:
                    values = emu.state.solver.eval_atmost(expr, 1)
                    if len(values) < 1:
                        raise exceptions.AnalysisError(f"No possible values fpr {expr}")
                    value = values[0].to_bytes(size, byteorder=self.byteorder)
                    log.debug("Collapsed symbolic {expr} to {values[0]:x} for MMIO")
                except angr.errors.SimUnsatError:
                    raise exceptions.AnalysisError(f"No possible values for {expr}")
                except angr.errors.SimValueError:
                    raise exceptions.AnalysisError(
                        f"Unbound value for MMIO write to {hex(addr)}: {expr}"
                    )
            else:
                value = expr.concrete_value.to_bytes(size, byteorder=self.byteorder)
            function(emu, addr, size, value)

        self.hook_memory_write_symbolic(start, end, sym_callback)

    def unhook_memory_write(self, start: int, end: int) -> None:
        if not self._initialized:
            self._write_hooks = list(
                filter(lambda x: x[0] != start or x[1] != end, self._write_hooks)
            )

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif (start, end) not in self.state.scratch.mem_write_bps:
            raise exceptions.ConfigurationError(
                f"{hex(start)} - {hex(end)} is not hooked for writes"
            )

        else:
            bp = self.state.scratch.mem_write_bps[(start, end)]
            del self.state.scratch.mem_write_bps[(start, end)]
            self.state.inspect.remove_breakpoint("mem_write", bp=bp)

    def hook_memory_writes_symbolic(
        self,
        function: typing.Callable[
            [emulator.Emulator, int, int, claripy.ast.bv.BV], None
        ],
    ) -> None:
        if not self._initialized:
            self._gb_write_hook = function

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory hooking not supported once execution begins"
            )

        elif self.state.scratch.global_write_bp is not None:
            raise exceptions.ConfigurationError(
                "Global memory write hook already present"
            )

        else:

            def write_callback(state):
                addr = state.inspect.mem_write_address
                if not isinstance(addr, int):
                    addr = addr.concrete_value
                size = state.inspect.mem_write_length
                expr = state.inspect.mem_write_expr
                function(ConcreteAngrEmulator(state, self), addr, size, expr)

                # An update to angr means some operations on `state`
                # will clobber this variable, which causes bad problems.
                # Unclobber it, just in case
                state.inspect.action_attrs_set = True

            bp = self.state.inspect.b(
                "mem_write",
                when=angr.BP_BEFORE,
                action=write_callback,
            )

            self.state.scratch.global_write_bp = bp

    def hook_memory_writes(
        self, function: typing.Callable[[emulator.Emulator, int, int, bytes], None]
    ) -> None:
        def sym_callback(
            emu: emulator.Emulator, addr: int, size: int, expr: claripy.ast.bv.BV
        ) -> None:
            if not isinstance(emu, ConcreteAngrEmulator):
                raise TypeError("Where'd you get your emu?")
            if expr.symbolic:
                # Have the solver handle binding resolution for us.
                try:
                    values = emu.state.solver.eval_atmost(expr, 1)
                    if len(values) < 1:
                        raise exceptions.AnalysisError(f"No possible values fpr {expr}")
                    value = values[0].to_bytes(size, byteorder=self.byteorder)
                    log.debug("Collapsed symbolic {expr} to {values[0]:x} for MMIO")
                except angr.errors.SimUnsatError:
                    raise exceptions.AnalysisError(f"No possible values for {expr}")
                except angr.errors.SimValueError:
                    raise exceptions.AnalysisError(
                        f"Unbound value for MMIO write to {hex(addr)}: {expr}"
                    )
            else:
                value = expr.concrete_value.to_bytes(size, byteorder=self.byteorder)
            function(emu, addr, size, value)

        self.hook_memory_writes_symbolic(sym_callback)

    def unhook_memory_writes(self) -> None:
        if not self._initialized:
            self._gb_write_hook = None

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Memory unhooking not supported once execution begins"
            )

        elif self.state.scratch.global_write_bp is None:
            raise exceptions.ConfigurationError("Global memory write hook not present")

        else:
            bp = self.state.scratch.global_write_bp
            self.state.scratch.global_write_bp = None
            self.state.inspect.remove_breakpoint("mem_write", bp)

    def _step(self, single_insn: bool):
        """Common routine for all step functions.

        This is rather verbose, so let's only write it once.

        Arguments:
            single_insn: True to step one instruction.  False to step to the end of the block
        """
        # If we have not been initialized, initialize ourself
        if not self._initialized:
            self.initialize()

        # As soon as we start executing, disable value access
        self._dirty = True
        # Disassembling the block lifts it once more, so do it only when the
        # message will be shown.
        if self._linear and log.isEnabledFor(logging.DEBUG):
            if self.state._ip.concrete_value not in self.state.scratch.func_bps:
                try:
                    disas = self.state.block(opt_level=0).disassembly
                except angr.errors.SimEngineError:
                    # Only happens if the Pcode disassembler fails
                    disas = None

                if disas is not None and len(disas.insns) > 0:
                    log.debug(f"Stepping through {disas.insns[0]}")
                else:
                    # Capstone only supports a subset of the instructions supported by LibVEX.
                    # I can only disassemble what I can disassemble.
                    log.debug(f"Stepping through {self.state._ip} (untranslatable!)")
            else:
                log.debug(f"Stepping through {self.state._ip} (hook)")

        # Step execution once, however the user asked for it.
        if single_insn:
            num_inst = 1
        else:
            num_inst = None

        if self.error_on_unmapped:
            # Test for unmapped instruction fetches if desired.
            for state in self.mgr.active:
                ip = state._ip.concrete_value
                if not state.scratch.memory_map.contains_value(ip):
                    raise exceptions.EmulationFetchUnmappedFailure(
                        "Fetched unmapped memory", ip, address=ip
                    )

        self.mgr.step(
            num_inst=num_inst,
            successor_func=self._successors,
            thumb=self.machdef.is_thumb,
        )

        # Test for exceptional states
        if len(self.mgr.errored) > 0:
            log.error(self.mgr.errored[0].state)
            if isinstance(self.mgr.errored[0].error, angr.errors.SimIRSBNoDecodeError):
                raise exceptions.EmulationExecInvalidFailure(
                    "Undecodable instruction",
                    self.mgr.errored[0].state._ip.concrete_value,
                    None,
                )
            raise exceptions.EmulationError(
                self.mgr.errored[0].error
            ) from self.mgr.errored[0].error

        # Handle linear execution mode
        if self._linear:
            if len(self.mgr.active) > 1:
                log.warn("Path diverged!  Detailes stored in simulation manager.")
                raise exceptions.EmulationStop("Path diverged in linear mode")
            elif len(self.mgr.active) > 0:
                self.state = self.mgr.active[0]
            elif len(self.mgr.deadended) > 0:
                self.state = self.mgr.deadended[0]
            elif len(self.mgr.unconstrained) > 0:
                self.state = self.mgr.unconstrained[0]
            else:
                raise exceptions.AnalysisError(
                    "No states in expected stashes for linear execution"
                )

        # Filter out unconstrained states
        def filter_unconstrained(state):
            if not state._ip.symbolic:
                return False

            try:
                state.solver.eval_atmost(state._ip, 1)[0]
                return False
            except angr.errors.SimValueError:
                return True

        self.mgr.move(
            from_stash="active",
            to_stash="unconstrained",
            filter_func=filter_unconstrained,
        )

        def filter_func(state):
            ip = self.machdef.pc_from_engine(
                state, state.solver.eval_exact(state._ip, 1)[0]
            )
            if (
                not self.state.scratch.bounds.is_empty()
                and not self.state.scratch.bounds.contains_value(ip)
            ):
                return True
            if (
                not self.error_on_unmapped
                and not self.state.scratch.memory_map.contains_value(ip)
            ):
                return True
            if ip in self.state.scratch.exit_points:
                return True
            return False

        self.mgr.move(
            from_stash="active", to_stash="deadended", filter_func=filter_func
        )

        # Stop if we're out of active states
        if len(self.mgr.active) == 0:
            raise exceptions.EmulationStop()

    def _successors(self, state: angr.SimState, **kwargs) -> typing.Any:
        """The machine definition's successors, failing on a signal.

        A block that ends in a signal, such as a trap or an illegal
        instruction, has a successor that angr only fails to run on the next
        step, with a generic error, and never runs if it's at an exit point
        or out of bounds. Fail as the instruction signals instead, as the
        other emulators do.
        """
        successors = self.machdef.successors(state, **kwargs)
        for successor in successors.successors:
            jumpkind = successor.history.jumpkind
            if not jumpkind.startswith("Ijk_Sig"):
                continue
            # The instruction that ended the block.
            source = successor.solver.eval_one(successor.history.jump_source)
            pc = typing.cast(int, self.machdef.pc_from_engine(successor, source))
            message = f"Instruction at {pc:#x} raised {jumpkind}"
            if jumpkind == "Ijk_SigILL":
                raise exceptions.EmulationExecInvalidFailure(message, pc, None)
            raise exceptions.EmulationExecExceptionFailure(message, pc)
        return successors

    def step_instruction(self) -> None:
        self._step(True)

    def step_block(self) -> None:
        self._step(False)

    def step(self) -> None:
        self._step(True)

    def run(self):
        log.debug("Starting angr run")
        try:
            # Continue stepping as long as we have steps.
            while True:
                self._step(False)
        except exceptions.EmulationStop:
            return

    def visit_states(
        self,
        function: typing.Callable[[emulator.Emulator], None],
        stash: str = "active",
    ) -> None:
        """Visit every state in the selected frontier

        This lets you work around the fact that most operations
        only work at emulation start, or in linear mode.
        """
        if not self._initialized:
            raise NotImplementedError("Cannot visit states before initialization")
        for s in self.mgr.stashes[stash]:
            function(ConcreteAngrEmulator(s, self))

    def get_active_states(self) -> typing.Generator[emulator.Emulator, None, None]:
        if not self._initialized:
            raise NotImplementedError("Cannot visit states before initialization")
        for s in self.mgr.stashes["active"]:
            yield ConcreteAngrEmulator(s, self)

    def get_deadended_states(self) -> typing.Generator[emulator.Emulator, None, None]:
        if not self._initialized:
            raise NotImplementedError("Cannot visit states before initialization")
        for s in self.mgr.stashes["deadended"]:
            yield ConcreteAngrEmulator(s, self)

    def enable_branching(self):
        if self._dirty:
            raise NotImplementedError(
                "Enabling branching not supported once execution begins"
            )
        self._linear = False
        log.warn("Branching enabled")

    def get_bounds(self) -> typing.List[typing.Tuple[int, int]]:
        if not self._initialized:
            return list(self._code_bounds)

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing bounds not supported once execution begins"
            )
        return list(self.state.scratch.bounds.ranges)

    def add_bound(self, start: int, end: int) -> None:
        if not self._initialized:
            self._code_bounds.append((start, end))

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing bounds not supported once execution begins"
            )

        else:
            self.state.scratch.bounds.add_range((start, end))

    def remove_bound(self, start: int, end: int) -> None:
        if not self._initialized:
            self._code_bounds = list(
                filter(lambda x: x[0] != start or x[1] != end, self._code_bounds)
            )

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing bounds not supported once execution begins"
            )

        else:
            self.state.scratch.bounds.remove_range((start, end))

    def get_exit_points(self) -> typing.Set[int]:
        if not self._initialized:
            return set(self._exit_points)

        if self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing exit points not supported once execution begins"
            )
        return set(self.state.scratch.exit_points)

    def add_exit_point(self, address: int) -> None:
        if not self._initialized:
            self._exit_points.add(address)
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing exit points not supported once execution begins"
            )
        else:
            self.state.scratch.exit_points.add(address)

    def remove_exit_point(self, address: int) -> None:
        if not self._initialized:
            self._exit_points.remove(address)

        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing exit points not supported once execution begins"
            )

        else:
            self.state.scratch.exit_points.remove(address)

    def add_constraint(self, expr: claripy.ast.bool.Bool) -> None:
        if not self._initialized:
            self._constraints.append(expr)
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing constraints not supported once execution begins"
            )
        else:
            self.state.solver.add(expr)

    def get_constraints(self) -> typing.List[claripy.ast.bool.Bool]:
        if not self._initialized:
            return list(self._constraints)
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing constraints not supported once execution begins"
            )
        else:
            return list(self.state.solver.constraints)

    def satisfiable(
        self,
        extra_constraints: typing.Optional[typing.List[claripy.ast.bool.Bool]] = None,
    ) -> bool:
        if extra_constraints is None:
            extra_constraints = []
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Solver not available before initialization"
            )
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing solver not supported once execution begins"
            )
        return self.state.solver.satisfiable(extra_constraints=extra_constraints)

    def eval_atmost(self, expr: claripy.ast.bv.BV, most: int) -> typing.List[int]:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Solver not available before initialization"
            )
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing solver not supported once execution begins"
            )
        try:
            return self.state.solver.eval_atmost(expr, most)
        except angr.errors.SimUnsatError:
            raise exceptions.UnsatError("No solutions")
        except angr.errors.SimValueError:
            raise exceptions.SymbolicValueError("Too many solutions")

    def eval_atleast(self, expr: claripy.ast.bv.BV, least: int) -> typing.List[int]:
        if not self._initialized:
            raise exceptions.ConfigurationError(
                "Solver not available before initialization"
            )
        elif self._dirty and not self._linear:
            raise NotImplementedError(
                "Accessing solver not supported once execution begins"
            )
        try:
            return self.state.solver.eval_atleast(expr, least)
        except angr.errors.SimUnsatError:
            raise exceptions.UnsatError("No solutions")
        except angr.errors.SimValueError:
            raise exceptions.SymbolicValueError("Not enough solutions")

    def add_extension(self, name: str, ext: typing.Any) -> None:
        """Add extra data to the machine state.

        This allows users to tie data structures
        to the emulator's execution states,
        allowing path-specific data tracking.

        Only one extension with a given name can be tied
        to a given state.  Usually, extensions are assigned
        before emulation starts, but it's perfectly
        possible to assign them later, either in linear mode,
        or through the emulator stub provided to a hook.

        All extensions must be compatible with `copy.deepcopy()`.

        Arguments:
            name: ID string used to retrieve the extension
            ext: The extension

        Raises:
            KeyError: `name` is already taken
        """

        if not self._initialized:
            if name in self._extensions:
                raise KeyError(f"Extension with name {name} exists")
            self._extensions[name] = ext
        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot extend state once execution has begun")
        else:
            if name in self.state.scratch.extensions:
                raise KeyError(f"Extension with name {name} exists")
            self.state.scratch.extensions[name] = ext

    def get_extension(self, name: str) -> typing.Any:
        """Fetch extra data from the machine state

        Arguments:
            name: ID string used to retrieve the extension

        Returns:
            Whatever was assigned to `name` using `add_extension`

        Raises:
            KeyError: If no extension exists tied to `name`
        """
        if not self._initialized:
            return self._extensions[name]
        elif self._dirty and not self._linear:
            raise NotImplementedError("Cannot extend state once execution has begun")
        else:
            return self.state.scratch.extensions[name]

    @property
    def byteorder(self) -> typing.Literal["big", "little"]:
        """Get the byteorder string for this platform

        Returns:
            'big' or 'little', appropriately-typed as literals.
        """
        if self.platform.byteorder == platforms.Byteorder.BIG:
            return "big"
        elif self.platform.byteorder == platforms.Byteorder.LITTLE:
            return "little"
        else:
            raise ValueError("Unsupported byteorder!")

    def __repr__(self):
        if self._initialized:
            return f"Angr ({self.mgr})"
        else:
            return "Angr (Uninitialized)"


class ConcreteAngrEmulator(AngrEmulator):
    """
    "Emulator" for angr state access

    The primary AngrEmulator class is designed for symbolic execution;
    it represents many states being explored in parallel.
    As such, the notion of accessing state doesn't work; which state do you want?

    For hook evaluation, we do need an emulator-like object
    that can access a single state.  Hence, this wrapper class.

    NOTE: This is NOT a full emulator!
    Think of it more as a view onto an AngrEmulator instance.
    """

    @property
    def PAGE_SIZE(self):
        # Page Size should be inherited from the parent.
        return self.pagesize

    def __init__(
        self,
        state: angr.SimState,
        parent: AngrEmulator,
        instruction: typing.Optional[int] = None,
    ):
        """
        Arguments:
            state: The state to access.
            parent: The emulator running it.
            instruction: The address an instruction breakpoint fired for,
                for an instruction hook.
        """
        # Do NOT call the superclass constructor.
        # It initializes the angr project, and we've already done that.
        self._initialized: bool = True
        self._dirty: bool = False
        self._linear: bool = False

        # Force-initialize relevant state from the parent
        self.platform: platforms.Platform = parent.platform
        self.proj: angr.Project = parent.proj
        self.state: angr.SimState = state
        self.platdef: platforms.PlatformDef = parent.platdef
        self.machdef: AngrMachineDef = parent.machdef
        self.pagesize: int = parent.PAGE_SIZE
        self.error_on_unmapped: bool = parent.error_on_unmapped
        self._instruction: typing.Optional[int] = instruction

    def read_register_symbolic(self, name: str) -> claripy.ast.bv.BV:
        value = super().read_register_symbolic(name)
        if self._is_pc(name):
            # Partway through a block, angr's pc register still holds the
            # block's first address.
            address = _running_instruction(self.state, self.machdef, self._instruction)
            if address is not None:
                pc = self.machdef.pc_from_engine(self.state, address)
                return claripy.BVV(pc, value.size())
        return value

    # Function hooking is not supported;
    # it relies on state global to the angr project, not individual states.
    def hook_function(
        self, address: int, function: typing.Callable[[emulator.Emulator], None]
    ) -> None:
        raise NotImplementedError("Function hooking not supported inside a hook.")

    def unhook_function(self, address: int) -> None:
        raise NotImplementedError("Function hooking not supported inside a hook.")

    # Execution is not supported; this is not a complete emulator.
    def run(self) -> None:
        raise NotImplementedError("Running not supported inside a hook.")

    def _step(self, single_insn: bool) -> None:
        raise NotImplementedError("Stepping not supported inside a hook.")

    def __repr__(self):
        return f"Angr Hook ({self.state})"


__all__ = ["AngrEmulator"]
