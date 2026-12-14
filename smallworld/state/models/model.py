import abc
import code
import inspect
import logging
import pdb
import typing

from ... import emulators, exceptions, platforms, utils
from ...platforms.defs.avr8 import avr8_return_address
from ...platforms.defs.mcs51 import mcs51_return_address
from .. import state

logger = logging.getLogger(__name__)
_TRICORE_CALL_MNEMONICS = frozenset({"call", "calla", "fcall", "fcalla"})

# For each class lookup() has searched, the concrete model it selects for
# each (name, platform, abi), built in one traversal of the class's
# subclasses.  A library looks up hundreds of names at once, and searching
# the subclasses for each one dominated building one.  Model's
# __init_subclass__ clears it.
_LookupKey = typing.Tuple[str, platforms.Platform, platforms.ABI]
_LookupIndex = typing.Dict[_LookupKey, typing.Type["Model"]]
_LOOKUP_INDEXES: typing.Dict[typing.Type["Model"], _LookupIndex] = {}


class Hook(state.Stateful):
    """Hook a particular instruction with a function.

    Runs the function provided when the emulator reaches (but has not
    yet executed) the instruction at a particular address.

    Arguments:
        address: The address of the instruction.
        function: The function to run.
    """

    def __init__(
        self, address: int, function: typing.Callable[[emulators.Emulator], None]
    ):
        self._address = address
        self._function = function

    def extract(self, emulator: emulators.Emulator) -> None:
        # Hooks have no state to extract;
        # Just as we assume the memory layout is the same,
        # we have to assume the hook layout is the same.
        pass

    def apply(self, emulator: emulators.Emulator) -> None:
        if not isinstance(emulator, emulators.InstructionHookable):
            raise exceptions.ConfigurationError("Emulator cannot hook instructions")
        emulator.hook_instruction(self._address, self._function)


class Breakpoint(Hook):
    """An interactive breakpoint.

    Stops execution at the specified address and opens an interactive
    shell, as specified in the self.interact method.

    Arguments:
        address: The address of the breakpoint.

    """

    def __init__(self, address: int):
        super().__init__(address=address, function=self.interact)

    @staticmethod
    @abc.abstractmethod
    def interact(emulator: emulators.Emulator) -> None:
        pass


class PDBBreakpoint(Breakpoint):
    """A PDB interactive breakpoint."""

    @staticmethod
    def interact(emulator: emulators.Emulator) -> None:
        pdb.set_trace()


class PythonShellBreakpoint(Breakpoint):
    """A Python shell interactive breakpoint."""

    @staticmethod
    def interact(emulator: emulators.Emulator) -> None:
        code.interact(local={"emulator": emulator})


class Model(Hook):
    """A runtime function model implemented in Python.

    If execution reaches the given address, call the function assigned
    to self.model, instead of any code at that address in the
    emulator, and return. This is most often used to model an external
    function, e.g., libc `fread`. It is the responsibility of the
    model to read arguments and generate reasonable return values.

    Some models require static scratch space to operate.
    The quantity is stored in the 'static_space_required' attribute.
    If true, the harness must set the 'static_buffer_address' property
    of this model object.  The model will take care of mapping
    a buffer of the appropriate size at that address.

    A harness doesn't need to include a `Memory` object
    for a static buffer.  A harness can include such an object
    if it wants to initialize that memory with a specific value, or if it
    wants to inspect the contents of that buffer via `Machine.extract()`

    Arguments:
        address: The address to model.
    """

    def __init__(self, address: int):
        super().__init__(address=address, function=self.run)
        self.static_buffer_address: typing.Optional[int] = None

        # Set this to True to bypass the "imprecise" flag.
        self.allow_imprecise = False

        self.platdef = platforms.PlatformDef.for_platform(self.platform)

        if self.platdef.isa_bit is not platforms.IsaBit.NONE:
            # A function's symbol value, and any pointer relocated to it,
            # carries the ISA bit, but the CPU runs the code at the even
            # address, so a hook at the odd one would never fire.
            self._address &= ~1

    # Flag indicating this model is unsupported.
    #
    # This function includes a behavior SmallWorld
    # can't handle.  It will always fail.
    #
    # Setting this flag won't do anything,
    # other than causing some operations to print warnings.
    # The model itself should raise an exception
    unsupported = False

    # Flag indicating this model is imprecise.
    #
    # Most models are assumed to be approximations,
    # but this model definitely doesn't capture
    # a critical behavior.
    #
    # By default, these models should raise an exception if called.
    # The user can accept the risk and run a placeholde version
    # by setting the attribute "allow_imprecise" to True.
    #
    # Authors probably shouldn't rely on this flag
    # to mark truly-unimplemented models;
    # just raise an exception yourself.
    imprecise = False

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """A name for this model, e.g., fread or ioctl."""
        return ""

    @property
    @abc.abstractmethod
    def platform(self) -> platforms.Platform:
        """The platform for which this model is defined."""
        pass

    @property
    @abc.abstractmethod
    def abi(self) -> platforms.ABI:
        """The ABI according to which this model works."""
        pass

    static_space_required: int = 0

    def __init_subclass__(cls, **kwargs):
        # lookup() memoizes misses; a model defined after a miss (e.g. one a
        # harness script declares after linking a library) must be findable.
        super().__init_subclass__(**kwargs)
        utils.forget_subclass_misses()
        _LOOKUP_INDEXES.clear()

    @classmethod
    def _lookup_index(cls) -> _LookupIndex:
        cached = _LOOKUP_INDEXES.get(cls)
        if cached is not None:
            return cached
        index: _LookupIndex = {}
        # In the order utils.find_subclass visits them, so that a key two
        # models share selects the model find_subclass would.
        stack: typing.List[typing.Type["Model"]] = [cls]
        while stack:
            impl = stack.pop()
            if not inspect.isabstract(impl):
                # A concrete model sets these as class attributes, which
                # override Model's abstract properties.
                key = typing.cast(_LookupKey, (impl.name, impl.platform, impl.abi))
                index.setdefault(key, impl)
            stack.extend(impl.__subclasses__())
        _LOOKUP_INDEXES[cls] = index
        return index

    @classmethod
    def lookup(
        cls, name: str, platform: platforms.Platform, abi: platforms.ABI, address: int
    ):
        """Instantiate a model by name, platform, and ABI.

        Arguments:
            name: The name of the model.
            platform: The platform for which this model is defined.
            abi: The ABI according to which this model works.
            address: The instruction address which the model will hook.

        Returns:
            The fully instantiated model.
        """
        impl = cls._lookup_index().get((name, platform, abi))
        if impl is None:
            raise ValueError(f"no model for '{name}' on {platform} with ABI '{abi}'")
        return impl(address)

    def apply(self, emulator: emulators.Emulator) -> None:
        logger.debug(f"Hooking Model {self} {self._address:x}")

        if self.static_space_required != 0:
            # We need a static buffer.
            if self.static_buffer_address is None:
                # Harness author forgot to reserve us one
                raise exceptions.ConfigurationError(
                    f"No static buffer address provided for {self.name}"
                )
            emulator.map_memory(self.static_buffer_address, self.static_space_required)

        # Map just enough memory to jump to the model address without faulting.
        emulator.map_memory(self._address, 16)

        # Add the function hook to the emulator
        if not isinstance(emulator, emulators.FunctionHookable):
            raise exceptions.ConfigurationError("Emulator cannot hook functions")
        emulator.hook_function(self._address, self._function)

    @abc.abstractmethod
    def model(self, emulator: emulators.Emulator) -> None:
        """This is the implementation of the model for the named function.

        Note that implementation will have to make use of knowledge of
        the ABI to obtain arguments and return results, as well as
        modeling the semantics of the modeled functions appropriately.

        """
        if self.imprecise and not self.allow_imprecise:
            raise exceptions.ConfigurationError(
                f"Invoked model for {self.name}, which is imprecise"
            )
        logger.debug(f"Executing model for {self.name}")

    def _get_tricore_panda_return_address(self, emulator: emulators.Emulator) -> int:
        ret = emulator.read_register("ra")
        typed_emulator = typing.cast(typing.Any, emulator)

        # PANDA's temporary TriCore support exposes the architectural return
        # register but not the hardware-managed call-frame state behind it. If
        # A11 still points at the call instruction, step over that call so the
        # model returns where real hardware would have resumed.
        try:
            insns, _ = typed_emulator.disassemble(
                typed_emulator.read_memory_content(ret, 4), ret, count=1
            )
        except Exception:
            insns = []

        if insns and insns[0].mnemonic in _TRICORE_CALL_MNEMONICS:
            return ret + insns[0].size
        return ret

    def get_return_address(self, emulator: emulators.Emulator, pop=False) -> int:
        """Read this model's return address, or pop the return address from the stack."""

        if (
            self.platform.architecture == platforms.Architecture.TRICORE
            and hasattr(emulators, "PandaEmulator")
            and isinstance(emulator, emulators.PandaEmulator)
        ):
            return self._get_tricore_panda_return_address(emulator)

        if (
            self.platform.architecture == platforms.Architecture.X86_32
            or self.platform.architecture == platforms.Architecture.X86_64
            or self.platform.architecture == platforms.Architecture.M68K
        ):
            # amd64, i386, m68k: Read register from stack
            sp = emulator.read_register(self.platdef.sp_register)
            if self.platform.byteorder == platforms.Byteorder.LITTLE:
                ret = int.from_bytes(
                    emulator.read_memory(sp, self.platdef.address_size), "little"
                )
            elif self.platform.byteorder == platforms.Byteorder.BIG:
                ret = int.from_bytes(
                    emulator.read_memory(sp, self.platdef.address_size), "big"
                )
            if pop:
                emulator.write_register(
                    self.platdef.sp_register, sp + self.platdef.address_size
                )
            return ret
        elif self.platform.architecture == platforms.Architecture.X86_16:
            # x86 real mode: a near call pushes ip at ss:sp, and the return
            # lands at that offset in the code segment.
            sp = emulator.read_register("sp")
            stack = (emulator.read_register("ss") << 4) + sp
            ip = int.from_bytes(emulator.read_memory(stack, 2), "little")
            if pop:
                emulator.write_register("sp", (sp + 2) & 0xFFFF)
            return (emulator.read_register("cs") << 4) + ip
        elif (
            self.platform.architecture == platforms.Architecture.AARCH64
            or self.platform.architecture == platforms.Architecture.AARCH64_V8_5A
            or self.platform.architecture == platforms.Architecture.ARM_V4
            or self.platform.architecture == platforms.Architecture.ARM_V4T
            or self.platform.architecture == platforms.Architecture.ARM_V5T
            or self.platform.architecture == platforms.Architecture.ARM_V6K
            or self.platform.architecture == platforms.Architecture.ARM_V6M
            or self.platform.architecture == platforms.Architecture.ARM_V7A
            or self.platform.architecture == platforms.Architecture.ARM_V7M
            or self.platform.architecture == platforms.Architecture.ARM_V7EM
            or self.platform.architecture == platforms.Architecture.ARM_V7R
            or self.platform.architecture == platforms.Architecture.ARM_V8A
            or self.platform.architecture == platforms.Architecture.ARM_V8R
            or self.platform.architecture == platforms.Architecture.ARM_V8M
            or self.platform.architecture == platforms.Architecture.POWERPC32
            or self.platform.architecture == platforms.Architecture.POWERPC32_VLE
            or self.platform.architecture == platforms.Architecture.POWERPC64
        ):
            # aarch64, arm32, powerpc and powerpc64: branch to register 'lr'
            return emulator.read_register("lr")
        elif self.platform.architecture == platforms.Architecture.V850:
            # v850: jarl leaves the return address in 'lp'
            return emulator.read_register("lp")
        elif (
            self.platform.architecture == platforms.Architecture.LOONGARCH32
            or self.platform.architecture == platforms.Architecture.LOONGARCH64
            or self.platform.architecture == platforms.Architecture.MIPS32
            or self.platform.architecture == platforms.Architecture.MIPS32_MICROMIPS
            or self.platform.architecture == platforms.Architecture.MIPS64
            or self.platform.architecture == platforms.Architecture.RISCV32
            or self.platform.architecture == platforms.Architecture.RISCV64
            or self.platform.architecture == platforms.Architecture.SUPERH_SH2A_FPU
            or self.platform.architecture == platforms.Architecture.SUPERH_SH1
            or self.platform.architecture == platforms.Architecture.SUPERH_SH2
            or self.platform.architecture == platforms.Architecture.SUPERH_SH4
            or self.platform.architecture == platforms.Architecture.TRICORE
        ):
            # mips32, mips64, riscv32, riscv64, superh and tricore: branch to register
            # 'ra'.  On SuperH that is an alias of the architectural PR register,
            # where bsr/jsr deposit the return address and rts branches back to.
            return emulator.read_register("ra")
        elif self.platform.architecture in (
            platforms.Architecture.XTENSA,
            platforms.Architecture.XTENSA_ESP8266,
            platforms.Architecture.XTENSA_ESP32,
        ):
            # xtensa: branch to register 'a0'.  This is the call0 ABI; models
            # don't support the ESP32's windowed ABI.
            return emulator.read_register("a0")
        elif self.platform.architecture == platforms.Architecture.MCS51:
            # 8051: pop the return address from the stack in internal RAM.
            return mcs51_return_address(emulator, pop=pop)
        elif self.platform.architecture == platforms.Architecture.AVR8:
            # AVR8: pop the return address, a word address, from the stack in
            # data memory.
            return avr8_return_address(emulator, pop=pop)

        raise exceptions.ConfigurationError(
            f"Don't know how to return for {self.platform.architecture}"
        )

    skip_return = False

    def run(self, emulator: emulators.Emulator) -> None:
        """Run a model and mimic return"""

        self.model(emulator)

        if self.skip_return or (
            hasattr(emulators, "AngrEmulator")
            and isinstance(emulator, emulators.AngrEmulator)
        ):
            return

        ret = self.get_return_address(emulator, pop=True)
        if self.platdef.isa_bit is platforms.IsaBit.SELECTS:
            # Return as bx lr and jr ra do: bit 0 of the return address says
            # which instruction set the caller runs. Backends that run only
            # one of them have no mode to switch.
            try:
                emulator.set_isa_mode(ret & 1)
            except exceptions.UnsupportedRegisterError:
                pass
        emulator.write_register("pc", ret)


__all__ = [
    "Hook",
    "Breakpoint",
    "PDBBreakpoint",
    "PythonShellBreakpoint",
    "Model",
]
