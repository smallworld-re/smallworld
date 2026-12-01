import abc
import enum
import logging
import struct
import typing
from ctypes import c_int32, c_int64, c_uint32, c_uint64

import capstone

from smallworld import platforms, utils
from smallworld.exceptions.exceptions import ConfigurationError

from ... import emulators, exceptions
from ...platforms import Byteorder, PlatformDef

if typing.TYPE_CHECKING:
    from .funcptr import FunctionPointer
from .model import Model

log = logging.getLogger(__name__)


class ArgumentType(enum.Enum):
    """C primitive data types for specifying function arguments.

    The exact size of these types depends strongly on the ABI.
    These specify the source-level signature;
    the ABI-specific subclasses of CStdModel figure out how to decode them.
    """

    CHAR = "char"
    UCHAR = "unsigned char"

    SHORT = "short"
    USHORT = "unsigned short"

    INT = "int"
    UINT = "unsigned int"

    LONG = "long"
    ULONG = "unsigned long"

    POINTER = "pointer"

    SIZE_T = "size_t"
    SSIZE_T = "ssize_t"

    LONGLONG = "long long"
    ULONGLONG = "unsigned long long"

    FLOAT = "float"
    DOUBLE = "double"

    VOID = "void"


# Argument layouts that differ from what an argument's type implies; see
# CStdCallingContext._arg_layout.
_FP_IN_INT_REGS = "fp-in-int-regs"
_SPLIT = "split"

signed_int_types = {
    ArgumentType.INT,
    ArgumentType.LONG,
    ArgumentType.LONGLONG,
    ArgumentType.SSIZE_T,
}


class CStdCallingContext(metaclass=abc.ABCMeta):
    argument_types: typing.List[ArgumentType] = []
    return_type: ArgumentType = ArgumentType.VOID

    # On most SysV ABIs the general-purpose and floating-point argument
    # registers are allocated from independent sequences (e.g. AMD64 fills
    # rdi.. and xmm0.. separately). On MIPS n64 the two share a single slot
    # sequence: argument slot i is either a_i or f(12+i), so an integer
    # argument consumes the paired FP register and shifts every following FP
    # argument. When True, FP arguments draw from -- and advance -- the shared
    # integer offset instead of a private FP counter.
    _fp_shares_int_regs: bool = False

    # When an eight-byte value takes a pair of argument registers
    # (`_eight_byte_reg_size == 2`), most ABIs start the pair on an
    # even-numbered register.  RiscV ilp32 only does this for variadic
    # arguments; fixed arguments take the next two registers, whatever they are.
    _align_eight_byte_regs: bool = True
    _variadic_align_eight_byte_regs: typing.Optional[bool] = None

    # On most hard-float ABIs a floating-point argument that finds no free FP
    # argument register goes on the stack.  The RiscV psABI passes it under
    # the integer convention instead: in the next integer argument register(s)
    # while any are free, and only then on the stack.
    _fp_falls_back_to_int_regs: bool = False

    # An eight-byte value in a pair of argument registers that finds only the
    # last register free goes wholly on the stack on most ABIs.  RiscV ilp32
    # splits it: its first word in memory order in that register, the second
    # in the next four-byte stack slot.  On little-endian RiscV the register
    # holds the low word; on a big-endian ABI it would hold the high word.
    _eight_byte_args_split: bool = False

    def __init__(self):
        self.platdef: PlatformDef = PlatformDef.for_platform(self.platform)

        self._int_reg_offset = 0
        self._fp_reg_offset = 0
        self._stack_offset = 0

        self._on_stack: typing.List[bool] = list()
        self._arg_offset: typing.List[int] = list()
        # Where an argument's location differs from what its type implies:
        # _FP_IN_INT_REGS for a floating-point argument in integer registers,
        # _SPLIT for an eight-byte value split between the last argument
        # register (its offset) and the stack (in _split_stack_offset).
        self._arg_layout: typing.List[str] = list()
        self._split_stack_offset: typing.Dict[int, int] = dict()

        self.set_argument_types(self.argument_types)

    @property
    @abc.abstractmethod
    def platform(self) -> platforms.Platform:
        """The platform for which this model is defined."""
        pass

    @property
    @abc.abstractmethod
    def abi(self) -> platforms.ABI:
        """The ABI for which this model is defined."""
        pass

    @classmethod
    def for_platform(cls, platform: platforms.Platform):
        """Find the appropriate CStdCallingContext for your architecture

        Arguments:
            platform: The platform you want

        Returns:
            An instance of the appropriate CStdCallingContext

        Raises:
            ValueError: If no CStdCallingContext subclass matches your request
        """
        try:
            return utils.find_subclass(cls, lambda x: x.platform == platform)
        except:
            raise ValueError(
                f"No CStdCallingContext for {platform.architecture}:{platform.byteorder}"
            )

    @classmethod
    def for_platform_and_abi(cls, platform: platforms.Platform, abi: platforms.ABI):
        """Find the calling context for a specific platform and ABI.

        Unlike for_platform, this disambiguates by ABI, and skips function
        models (which need a hook address to construct), so it resolves the
        pure calling-context base (e.g. AMD64SysVCallingContext).

        Arguments:
            platform: The platform you want
            abi: The ABI you want

        Returns:
            An instance of the appropriate CStdCallingContext

        Raises:
            ValueError: If no CStdCallingContext subclass matches your request
        """
        try:
            return utils.find_subclass(
                cls,
                lambda x: x.platform == platform
                and x.abi == abi
                and not issubclass(x, Model),
            )
        except ValueError:
            raise ValueError(f"No CStdCallingContext for {platform} with ABI '{abi}'")

    # *** Integer arithmetic constants ***
    #
    # Generalized bitmasks for specific types,
    # determined by their size on this ABI.

    _char_sign_mask: int = 0x80
    _char_inv_mask: int = 0xFF

    _short_sign_mask: int = 0x8000
    _short_inv_mask: int = 0xFFFF

    @property
    @abc.abstractmethod
    def _int_sign_mask(self) -> int:
        # Bitmask covering the sign bit of an int
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _int_inv_mask(self) -> int:
        # Bitmask covering all bits of an int
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _long_sign_mask(self) -> int:
        # Bitmask covering the sign bit of a long
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _long_long_inv_mask(self) -> int:
        # Bitmask covering all bits of a lon
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _long_long_sign_mask(self) -> int:
        # Bitmask covering the sign bit of a long long
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _long_inv_mask(self) -> int:
        # Bitmask covering all bits of a long long
        raise NotImplementedError()

    # Mask for sign-extending 32-bit numbers to 64-bit.
    _int_signext_mask = 0xFFFFFFFF00000000

    # *** Configuration Constants ***
    #
    # It turns out most ABIs follow a generalizable pattern
    # when it comes to passing arguments.
    #
    # The following static fields are the configurations for this pattern.
    # The actual implementation for adding an argument to the signature,
    # and fetching an argument from the emulator
    # are in the functions `add_argument` and `get_argument`.
    #
    # These are separate because they're used by fixed and variadic calls,
    # which are handled separately.

    @property
    @abc.abstractmethod
    def _four_byte_types(self) -> typing.Set[ArgumentType]:
        """Types that are four bytes in this ABI."""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _eight_byte_types(self) -> typing.Set[ArgumentType]:
        """Types that are eight bytes in this ABI."""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _four_byte_arg_regs(self) -> typing.List[str]:
        """Registers for four-byte arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _eight_byte_arg_regs(self) -> typing.List[str]:
        """Registers for eight-byte arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _soft_float(self) -> bool:
        """Use int regs for fp arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _variadic_soft_float(self) -> bool:
        """Use int regs for fp arguments for variadic args"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _floats_are_doubles(self) -> bool:
        """Floats are actually stored as doubles"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _float_arg_regs(self) -> typing.List[str]:
        """Registers for float arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _double_arg_regs(self) -> typing.List[str]:
        """Registers for double arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _init_stack_offset(self) -> int:
        """Initial offset for stack arguments"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _align_stack(self) -> bool:
        """Align stack for eight-byte values"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _eight_byte_reg_size(self) -> int:
        """Number of registers required for an eight-byte value"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _double_reg_size(self) -> int:
        """Number of registers required for a double value"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _four_byte_stack_size(self) -> int:
        """Size of a four-byte argument on the stack.  Not always four bytes"""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _eight_byte_stack_size(self) -> int:
        """Size of an eight-byte argument on the stack."""
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def _float_stack_size(self) -> int:
        """Size of a float on the stack"""
        raise NotImplementedError()

    @property
    def _double_stack_size(self) -> int:
        """Size of a double on the stack"""
        raise NotImplementedError()

    # Where a float sits in a stack slot wider than it. Most ABIs put it at the
    # start of the slot; big-endian AArch64 puts it at the end.
    _float_stack_offset = 0

    def _return_pointer(self, emulator: emulators.Emulator, val: int) -> None:
        """Return a pointer type

        On m68k, the return register changes
        depending on if you're returning a value or address.
        """
        if ArgumentType.POINTER in self._four_byte_types:
            self._return_4_byte(emulator, val)
        elif ArgumentType.POINTER in self._eight_byte_types:
            self._return_8_byte(emulator, val)
        else:
            raise ConfigurationError(
                f"Pointer is neither a 4 nor 8 byte integer on {self.platform}"
            )

    def _read_return_pointer(self, emulator: emulators.Emulator) -> int:
        """Read a pointer return value.

        Mirrors ``_return_pointer``: by default a pointer is read from wherever
        the matching integer width is returned. Arches whose pointer return
        register differs from the integer one (m68k returns pointers in a0)
        override this alongside ``_return_pointer`` so the two stay symmetric.
        """
        if ArgumentType.POINTER in self._four_byte_types:
            return self._read_return_4_byte(emulator)
        elif ArgumentType.POINTER in self._eight_byte_types:
            return self._read_return_8_byte(emulator)
        else:
            raise ConfigurationError(
                f"Pointer is neither a 4 nor 8 byte integer on {self.platform}"
            )

    @abc.abstractmethod
    def _return_4_byte(self, emulator: emulators.Emulator, val: int) -> None:
        """Return a four-byte type"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _read_return_4_byte(self, emulator: emulators.Emulator) -> int:
        """Read a four-byte returned value"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _return_8_byte(self, emulator: emulators.Emulator, val: int) -> None:
        """Return an eight-byte type"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _read_return_8_byte(self, emulator: emulators.Emulator) -> int:
        """Read an eight-byte returned value"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _return_float(self, emulator: emulators.Emulator, val: float) -> None:
        """Return a float"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _return_double(self, emulator: emulators.Emulator, val: float) -> None:
        """Return a double"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _read_return_float(self, emulator: emulators.Emulator) -> float:
        """Return a float"""
        raise NotImplementedError()

    @abc.abstractmethod
    def _read_return_double(self, emulator: emulators.Emulator) -> float:
        """Return a double"""
        raise NotImplementedError()

    def _next_fp_register(
        self: typing.Union["CStdCallingContext", "VariadicContext"],
        kind: ArgumentType,
    ) -> typing.Optional[int]:
        """Allocate the next hardware FP argument register for ``kind``.

        Returns the index into ``_float_arg_regs`` (FLOAT) or ``_double_arg_regs``
        (DOUBLE), or ``None`` when the FP argument registers are exhausted and
        the argument must be passed on the stack.

        On ABIs that share GP/FP argument slots (MIPS n64) the FP register is
        chosen by overall argument position, drawing from -- and advancing --
        the shared integer offset; otherwise a dedicated FP offset is used.
        This models the common case where single- and double-precision
        arguments consume one register-file entry apiece. Architectures whose
        single- and double-precision registers physically overlap (ARM
        AAPCS-VFP) override this to model back-filling; see
        ArmV7ASysVCallingContext.
        """
        if kind == ArgumentType.FLOAT:
            if self._fp_shares_int_regs:
                if self._int_reg_offset == len(self._float_arg_regs):
                    return None
                fp_offset = self._int_reg_offset
                self._int_reg_offset += 1
                return fp_offset
            if self._fp_reg_offset == len(self._float_arg_regs):
                return None
            fp_offset = self._fp_reg_offset
            self._fp_reg_offset += 1
            return fp_offset
        else:  # ArgumentType.DOUBLE
            if self._fp_shares_int_regs:
                if self._int_reg_offset % self._double_reg_size != 0:
                    self._int_reg_offset += 1
                if self._int_reg_offset == len(self._double_arg_regs):
                    return None
                fp_offset = self._int_reg_offset
                self._int_reg_offset += self._double_reg_size
                return fp_offset
            if self._fp_reg_offset % self._double_reg_size != 0:
                self._fp_reg_offset += 1
            if self._fp_reg_offset == len(self._double_arg_regs):
                return None
            fp_offset = self._fp_reg_offset
            self._fp_reg_offset += self._double_reg_size
            return fp_offset

    def _add_eight_byte_int(
        self: typing.Union["CStdCallingContext", "VariadicContext"], i: int
    ) -> None:
        # Place an eight-byte integer, or a double under the integer
        # convention.
        if (
            self._align_eight_byte_regs
            and self._int_reg_offset % self._eight_byte_reg_size != 0
        ):
            # Align argument register for eight-byte value
            self._int_reg_offset += 1

        if (
            self._eight_byte_args_split
            and self._eight_byte_reg_size == 2
            and self._int_reg_offset == len(self._eight_byte_arg_regs) - 1
        ):
            # Only the last register is free: the first word goes in it, and
            # the second in the next four-byte stack slot.
            self._on_stack.append(False)
            self._arg_offset.append(self._int_reg_offset)
            self._arg_layout.append(_SPLIT)
            self._split_stack_offset[i] = self._stack_offset + self._init_stack_offset
            self._int_reg_offset = len(self._eight_byte_arg_regs)
            self._stack_offset += self._four_byte_stack_size
        elif self._int_reg_offset + self._eight_byte_reg_size > len(
            self._eight_byte_arg_regs
        ):
            self._int_reg_offset = len(self._eight_byte_arg_regs)
            # No room left in registers; use stack
            if (
                self._align_stack
                and self._stack_offset % self._eight_byte_stack_size != 0
            ):
                # Stack out of alignment.  Align it.
                self._stack_offset += 4
            self._on_stack.append(True)
            self._arg_offset.append(self._stack_offset + self._init_stack_offset)
            self._stack_offset += self._eight_byte_stack_size
        else:
            # Registers left; use them
            self._on_stack.append(False)
            self._arg_offset.append(self._int_reg_offset)
            self._int_reg_offset += self._eight_byte_reg_size

    def add_argument(
        self: typing.Union["CStdCallingContext", "VariadicContext"],
        i: int,
        kind: ArgumentType,
    ):
        located = len(self._arg_layout)
        if kind in self._four_byte_types or (
            kind == ArgumentType.FLOAT and self._soft_float
        ):
            # Four byte int type, or float on a system without separate FP arg regs
            if self._int_reg_offset == len(self._four_byte_arg_regs):
                # No room left in registers; use stack
                self._on_stack.append(True)
                self._arg_offset.append(self._stack_offset + self._init_stack_offset)
                self._stack_offset += self._four_byte_stack_size
            else:
                # Registers left; use them
                self._on_stack.append(False)
                self._arg_offset.append(self._int_reg_offset)
                self._int_reg_offset += 1
        elif kind in self._eight_byte_types or (
            kind == ArgumentType.DOUBLE and self._soft_float
        ):
            # Eight byte int type, or double on a system without separate FP arg regs
            CStdCallingContext._add_eight_byte_int(self, i)
        elif kind == ArgumentType.FLOAT:
            fp_offset = self._next_fp_register(ArgumentType.FLOAT)
            if (
                fp_offset is None
                and self._fp_falls_back_to_int_regs
                and self._int_reg_offset < len(self._four_byte_arg_regs)
            ):
                # Out of FP registers; the next integer register
                self._on_stack.append(False)
                self._arg_offset.append(self._int_reg_offset)
                self._arg_layout.append(_FP_IN_INT_REGS)
                self._int_reg_offset += 1
            elif fp_offset is None:
                # No room left in registers; use stack
                self._on_stack.append(True)
                self._arg_offset.append(self._stack_offset + self._init_stack_offset)
                # On ABIs that promote a float to a double (PowerPC),
                # set_argument writes 8 bytes here, so the slot must be that
                # wide or it overruns the following argument. On LP64/n64 the
                # 4-byte float value still occupies a full register-width slot;
                # _float_stack_slot_size (>= _float_stack_size) captures that,
                # defaulting to the float width on ABIs that pack floats tightly.
                if self._floats_are_doubles:
                    self._stack_offset += self._double_stack_size
                else:
                    self._stack_offset += getattr(
                        self, "_float_stack_slot_size", self._float_stack_size
                    )
            else:
                # Registers left; use them
                self._on_stack.append(False)
                self._arg_offset.append(fp_offset)
        elif kind == ArgumentType.DOUBLE:
            fp_offset = self._next_fp_register(ArgumentType.DOUBLE)
            if (
                fp_offset is None
                and self._fp_falls_back_to_int_regs
                and self._int_reg_offset < len(self._eight_byte_arg_regs)
            ):
                # Out of FP registers; under the integer convention, as an
                # eight-byte integer would go
                CStdCallingContext._add_eight_byte_int(self, i)
                if len(self._arg_layout) == located and not self._on_stack[-1]:
                    self._arg_layout.append(_FP_IN_INT_REGS)
            elif fp_offset is None:
                # No room left in registers; use stack
                if (
                    self._align_stack
                    and self._stack_offset % self._double_stack_size != 0
                ):
                    self._stack_offset += 4
                self._on_stack.append(True)
                self._arg_offset.append(self._stack_offset + self._init_stack_offset)
                self._stack_offset += self._double_stack_size
            else:
                # Registers left; use them
                self._on_stack.append(False)
                self._arg_offset.append(fp_offset)
        else:
            raise exceptions.ConfigurationError(f"Argument {i} has unknown type {kind}")
        if len(self._arg_layout) == located:
            self._arg_layout.append("")

    def set_argument_types(self, argument_types: list[ArgumentType]) -> None:
        self.argument_types = argument_types
        for i, t in enumerate(argument_types):
            self.add_argument(i, t)

    def set_argument(
        self,
        index: int,
        emulator: emulators.Emulator,
        value: typing.Union[int, float],
    ):
        # There are some cases where passing floats is not supported
        if self.argument_types[index] in [ArgumentType.FLOAT, ArgumentType.DOUBLE]:
            if (
                self.platform.architecture
                in [
                    platforms.Architecture.MIPS32,
                    platforms.Architecture.MIPS32_MICROMIPS,
                    platforms.Architecture.MIPS64,
                ]
                and index == 0
            ):
                raise ConfigurationError(
                    f"Passing float as arg1 not currently supported for {self.platform}"
                )
            if self.platform.architecture == platforms.Architecture.X86_32:
                raise ConfigurationError(
                    f"Passing float not currently supported for {self.platform}"
                )

        # Get an argument out of a CStdModel or VariadicContext
        sp = self.platdef.sp_register
        on_stack = self._on_stack[index]
        arg_offset = self._arg_offset[index]
        layout = self._arg_layout[index]
        kind = self.argument_types[index]

        if value < 0 and isinstance(value, int):
            # Negative value; need to find 2s-compliment if it's an int
            value *= -1
            if kind in self._four_byte_types:
                value = ((value ^ self._int_inv_mask) + 1) & self._int_inv_mask
            elif kind in self._eight_byte_types:
                value = (
                    (value ^ self._long_long_inv_mask) + 1
                ) & self._long_long_inv_mask
            else:
                # Unsigned type; why are you passing a negative?
                raise exceptions.ConfigurationError("Tried to pass a signed value")

        if kind in self._four_byte_types:
            if not isinstance(value, int):
                raise ConfigurationError(
                    f"Expected 4-byte integer value for argument {index}."
                )
            # Four byte integer
            if on_stack:
                # Stored on the stack; write to memory. The integer occupies a
                # full _four_byte_stack_size slot (8 bytes under LP64/n64). On
                # big-endian it is the low word of that slot, so it sits at the
                # high-addressed end -- where get_argument (whole-slot read then
                # mask) and the guest (doubleword load, low word) look for it.
                addr = emulator.read_register(sp) + arg_offset
                if self.platform.byteorder == Byteorder.BIG:
                    as_bytes = int.to_bytes(value, 4, "big")
                    addr += self._four_byte_stack_size - 4
                else:
                    as_bytes = int.to_bytes(value, 4, "little")
                emulator.write_memory(addr, as_bytes)
            else:
                # Stored in a register
                emulator.write_register(self._four_byte_arg_regs[arg_offset], value)

        elif kind in self._eight_byte_types:
            if not isinstance(value, int):
                raise ConfigurationError(
                    f"Expected 8-byte integer value for argument {index}."
                )
            # Eight byte integer
            if on_stack:
                # Stored on the stack; write to memory
                addr = emulator.read_register(sp) + arg_offset
                if self.platform.byteorder == Byteorder.BIG:
                    as_bytes = int.to_bytes(value, 8, "big")
                else:
                    as_bytes = int.to_bytes(value, 8, "little")
                emulator.write_memory(addr, as_bytes)
            elif layout == _SPLIT:
                CStdCallingContext._write_split(self, index, value, emulator)
            elif self._eight_byte_reg_size == 2:
                # Stored in a register pair
                lo = value & self._int_inv_mask
                hi = (value >> 32) & self._int_inv_mask
                if self.platform.byteorder == Byteorder.BIG:
                    tmp = lo
                    lo = hi
                    hi = tmp
                emulator.write_register(self._eight_byte_arg_regs[arg_offset], lo)
                emulator.write_register(self._eight_byte_arg_regs[arg_offset + 1], hi)
            else:
                # Stored in a single register
                emulator.write_register(self._eight_byte_arg_regs[arg_offset], value)

        elif kind == ArgumentType.FLOAT:
            # Pack the bits
            if not isinstance(value, float):
                raise ConfigurationError(
                    f"Expected 4-byte float value for argument {index}."
                )
            if self._floats_are_doubles:
                # A float passed in double format still holds a
                # single-precision value; compiled callers round it first.
                # PowerPC's stfs, for one, truncates anything more precise.
                (value,) = struct.unpack("<f", struct.pack("<f", value))
            if self.platform.byteorder == Byteorder.BIG:
                if self._floats_are_doubles:
                    as_bytes = struct.pack(">d", value)
                else:
                    as_bytes = struct.pack(">f", value)
                as_int = int.from_bytes(as_bytes, "big")
            else:
                if self._floats_are_doubles:
                    as_bytes = struct.pack("<d", value)
                else:
                    as_bytes = struct.pack("<f", value)
                as_int = int.from_bytes(as_bytes, "little")

            # Four-byte float
            if on_stack:
                # Stored on the stack
                addr = emulator.read_register(sp) + arg_offset
                if not self._floats_are_doubles:
                    addr += self._float_stack_offset
                emulator.write_memory(addr, as_bytes)
            elif self._soft_float or layout == _FP_IN_INT_REGS:
                # Soft-float ABI, or out of FP registers; treat as a four-byte int
                emulator.write_register(self._four_byte_arg_regs[arg_offset], as_int)
            else:
                # Hard-float ABI; fetch from FPU registers
                emulator.write_register(self._float_arg_regs[arg_offset], as_int)

        elif kind == ArgumentType.DOUBLE:
            if not isinstance(value, float):
                raise ConfigurationError(
                    f"Expected 8-byte float value for argument {index}."
                )
            if self.platform.byteorder == Byteorder.BIG:
                as_bytes = struct.pack(">d", value)
                as_int = int.from_bytes(as_bytes, "big")
            else:
                as_bytes = struct.pack("<d", value)
                as_int = int.from_bytes(as_bytes, "little")

            # Eight-byte double float
            if on_stack:
                # Stored on the stack
                addr = emulator.read_register(sp) + arg_offset
                emulator.write_memory(addr, as_bytes)
            elif layout == _SPLIT:
                CStdCallingContext._write_split(self, index, as_int, emulator)
            else:
                if self._soft_float or layout == _FP_IN_INT_REGS:
                    # Soft-float ABI, or out of FP registers; an eight-byte int
                    reg_array = self._eight_byte_arg_regs
                    n_regs = self._eight_byte_reg_size
                else:
                    # Hard-float ABI; stored in FPU registers
                    reg_array = self._double_arg_regs
                    n_regs = self._double_reg_size

                if n_regs == 2:
                    # Register pair.  Possible for both soft and hard floats.
                    lo = as_int & self._int_inv_mask
                    hi = (as_int >> 32) & self._int_inv_mask
                    if self.platform.byteorder == Byteorder.BIG:
                        tmp = lo
                        lo = hi
                        hi = tmp
                    emulator.write_register(reg_array[arg_offset], lo)
                    emulator.write_register(reg_array[arg_offset + 1], hi)
                else:
                    # Single register
                    emulator.write_register(reg_array[arg_offset], as_int)
        else:
            raise exceptions.ConfigurationError(
                f"Argument {index} has unknown type {kind}"
            )

    def get_argument(
        self: typing.Union["CStdCallingContext", "VariadicContext"],
        index: int,
        kind: ArgumentType,
        emulator: emulators.Emulator,
    ) -> typing.Union[int, float]:
        # Get an argument out of a CStdModel or VariadicContext
        sp = self.platdef.sp_register
        on_stack = self._on_stack[index]
        arg_offset = self._arg_offset[index]
        layout = self._arg_layout[index]

        if kind in self._four_byte_types:
            # Four byte integer
            if on_stack:
                # Stored on the stack; read from memory
                addr = emulator.read_register(sp) + arg_offset
                data = emulator.read_memory(addr, self._four_byte_stack_size)
                if self.platform.byteorder == Byteorder.BIG:
                    intval = int.from_bytes(data, "big")
                else:
                    intval = int.from_bytes(data, "little")
            else:
                # Stored in a register
                intval = emulator.read_register(self._four_byte_arg_regs[arg_offset])

            # Handle integer signing and signedness
            # SmallWorld registers are unsigned, so we'll need to convert.
            # Some architectures zero-extend their integers, so we need to mask.
            intval = intval & self._int_inv_mask
            if kind in signed_int_types and (intval & self._int_sign_mask) != 0:
                intval = (intval ^ self._int_inv_mask) + 1
                intval *= -1
            return intval

        elif kind in self._eight_byte_types:
            # Eight byte integer
            if on_stack:
                # Stored on the stack
                addr = emulator.read_register(sp) + arg_offset
                data = emulator.read_memory(addr, self._eight_byte_stack_size)
                if self.platform.byteorder == Byteorder.BIG:
                    intval = int.from_bytes(data, "big")
                else:
                    intval = int.from_bytes(data, "little")
            elif layout == _SPLIT:
                intval = CStdCallingContext._read_split(self, index, emulator)
            elif self._eight_byte_reg_size == 2:
                # Stored in a register pair
                lo = emulator.read_register(self._eight_byte_arg_regs[arg_offset])
                hi = emulator.read_register(self._eight_byte_arg_regs[arg_offset + 1])
                if self.platform.byteorder == Byteorder.BIG:
                    tmp = lo
                    lo = hi
                    hi = tmp
                intval = (hi << 32) | lo
            else:
                # Stored in a single register
                intval = emulator.read_register(self._eight_byte_arg_regs[arg_offset])

            # Handle signedness
            # SmallWorld registers are unsigned, so we'll need to convert.
            if kind in signed_int_types and (intval & self._long_long_sign_mask) != 0:
                intval = (intval ^ self._long_long_inv_mask) + 1
                intval *= -1
            return intval
        elif kind == ArgumentType.FLOAT:
            # Four-byte float
            if on_stack:
                # Stored on the stack. When floats are promoted to doubles the
                # slot holds 8 bytes (see add_argument / set_argument).
                addr = emulator.read_register(sp) + arg_offset
                if self._floats_are_doubles:
                    data = emulator.read_memory(addr, self._double_stack_size)
                else:
                    data = emulator.read_memory(
                        addr + self._float_stack_offset, self._float_stack_size
                    )
                if self.platform.byteorder == Byteorder.BIG:
                    intval = int.from_bytes(data, "big")
                else:
                    intval = int.from_bytes(data, "little")
            elif self._soft_float or layout == _FP_IN_INT_REGS:
                # Soft-float ABI, or out of FP registers; treat as a four-byte int
                intval = emulator.read_register(self._four_byte_arg_regs[arg_offset])
            else:
                # Hard-float ABI; fetch from FPU registers
                intval = emulator.read_register(self._float_arg_regs[arg_offset])

            # Unpack the bits into a Python float
            # SmallWorld already did the work of converting endianness.
            if self._floats_are_doubles:
                # Some ABIs promote floats to doubles.
                # And by "some ABIs", I mean PowerPC.
                byteval = intval.to_bytes(8, "little")
                (floatval,) = struct.unpack("<d", byteval)
            else:
                byteval = (intval & self._int_inv_mask).to_bytes(4, "little")
                (floatval,) = struct.unpack("<f", byteval)
            return floatval
        elif kind == ArgumentType.DOUBLE:
            # Eight-byte double float
            if on_stack:
                # Stored on the stack
                addr = emulator.read_register(sp) + arg_offset
                data = emulator.read_memory(addr, self._double_stack_size)
                if self.platform.byteorder == Byteorder.BIG:
                    intval = int.from_bytes(data, "big")
                else:
                    intval = int.from_bytes(data, "little")
            elif layout == _SPLIT:
                intval = CStdCallingContext._read_split(self, index, emulator)
            else:
                if self._soft_float or layout == _FP_IN_INT_REGS:
                    # Soft-float ABI, or out of FP registers; an eight-byte int
                    reg_array = self._eight_byte_arg_regs
                    n_regs = self._eight_byte_reg_size
                else:
                    # Hard-float ABI; stored in FPU registers
                    reg_array = self._double_arg_regs
                    n_regs = self._double_reg_size

                if n_regs == 2:
                    # Register pair.  Possible for both soft and hard floats.
                    lo = emulator.read_register(reg_array[arg_offset])
                    hi = emulator.read_register(reg_array[arg_offset + 1])
                    if self.platform.byteorder == Byteorder.BIG:
                        tmp = lo
                        lo = hi
                        hi = tmp
                    intval = (hi << 32) | lo
                else:
                    # Single register
                    intval = emulator.read_register(reg_array[arg_offset])

            # Convert bits into Python float
            # SmallWorld already did the work of converting endianness.
            byteval = intval.to_bytes(8, "little")
            (floatval,) = struct.unpack("<d", byteval)
            return floatval
        else:
            raise exceptions.ConfigurationError(
                f"Argument {index} has unknown type {kind}"
            )

    def _read_split(
        self: typing.Union["CStdCallingContext", "VariadicContext"],
        index: int,
        emulator: emulators.Emulator,
    ) -> int:
        # An eight-byte value split between the last argument register and
        # the stack; see _eight_byte_args_split. The register holds the first
        # word in memory order, so which is the high word follows the byte
        # order.
        reg_word = (
            emulator.read_register(self._eight_byte_arg_regs[self._arg_offset[index]])
            & self._int_inv_mask
        )
        addr = emulator.read_register(self.platdef.sp_register)
        data = emulator.read_memory(addr + self._split_stack_offset[index], 4)
        stack_word = int.from_bytes(
            data, "big" if self.platform.byteorder == Byteorder.BIG else "little"
        )
        if self.platform.byteorder == Byteorder.BIG:
            return (reg_word << 32) | stack_word
        return (stack_word << 32) | reg_word

    def _write_split(
        self: typing.Union["CStdCallingContext", "VariadicContext"],
        index: int,
        value: int,
        emulator: emulators.Emulator,
    ) -> None:
        hi = (value >> 32) & self._int_inv_mask
        lo = value & self._int_inv_mask
        if self.platform.byteorder == Byteorder.BIG:
            reg_word, stack_word = hi, lo
        else:
            reg_word, stack_word = lo, hi
        emulator.write_register(
            self._eight_byte_arg_regs[self._arg_offset[index]], reg_word
        )
        addr = emulator.read_register(self.platdef.sp_register)
        emulator.write_memory(
            addr + self._split_stack_offset[index],
            stack_word.to_bytes(
                4, "big" if self.platform.byteorder == Byteorder.BIG else "little"
            ),
        )

    def get_arg1(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the first argument from the emulator"""
        return self.get_argument(0, self.argument_types[0], emulator)

    def get_arg2(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the second argument from the emulator"""
        return self.get_argument(1, self.argument_types[1], emulator)

    def get_arg3(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the first argument from the emulator"""
        return self.get_argument(2, self.argument_types[2], emulator)

    def get_arg4(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the first argument from the emulator"""
        return self.get_argument(3, self.argument_types[3], emulator)

    def get_arg5(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the first argument from the emulator"""
        return self.get_argument(4, self.argument_types[4], emulator)

    def get_arg6(self, emulator: emulators.Emulator) -> typing.Union[int, float]:
        """Fetch the first argument from the emulator"""
        return self.get_argument(5, self.argument_types[5], emulator)

    def get_varargs(self) -> "VariadicContext":
        """Get a variadic argument context to fetch varargs

        Also necessary to handle more than six arguments.
        """
        return VariadicContext(self)

    def set_return_value(
        self, emulator: emulators.Emulator, val: typing.Union[int, float]
    ) -> None:
        """Return according to the appropriate return type"""
        if self.return_type == ArgumentType.VOID:
            # We're void.  You can't return from void.
            raise exceptions.ConfigurationError("Returning from void function")

        if self.return_type == ArgumentType.FLOAT:
            # We're a float.
            if not isinstance(val, float):
                raise exceptions.ConfigurationError(
                    f"Trying to return {type(val)} as a float"
                )
            self._return_float(emulator, val)
            return

        if self.return_type == ArgumentType.DOUBLE:
            # We're a double
            if not isinstance(val, float):
                raise exceptions.ConfigurationError(
                    f"Trying to return {type(val)} as a double"
                )
            self._return_double(emulator, val)
            return

        if self.return_type == ArgumentType.POINTER:
            # We're a pointer
            if not isinstance(val, int):
                raise exceptions.ConfigurationError(
                    f"Trying to return {type(val)} as a pointer"
                )
            self._return_pointer(emulator, val)
            return

        # All other types are integral
        if not isinstance(val, int):
            raise exceptions.ConfigurationError(
                f"Trying to return {type(val)} as an integral type"
            )

        if val < 0:
            # Negative value; need to find 2s-compliment if it's an int
            if self.return_type in self._four_byte_types:
                val = c_int32(val).value
            elif self.return_type in self._eight_byte_types:
                val = c_int64(val).value
            elif (
                self.return_type == ArgumentType.FLOAT
                or self.return_type == ArgumentType.DOUBLE
            ):
                # Floating-point type; encoding will take care of this.
                pass
            else:
                # Unsigned type; why are you returning a negative?
                raise exceptions.ConfigurationError("Tried to return a signed value")

        # Delegate return to handler
        if self.return_type in self._four_byte_types:
            self._return_4_byte(emulator, c_uint32(val).value)
        elif self.return_type in self._eight_byte_types:
            self._return_8_byte(emulator, c_uint64(val).value)

        else:
            raise exceptions.ConfigurationError(
                f"Returning unhandled type {self.return_type}"
            )

    def get_return_value(
        self, emulator: emulators.Emulator
    ) -> typing.Union[int, float, None]:
        """Get return value, according to the appropriate return type"""
        if self.return_type == ArgumentType.VOID:
            # We're void.
            return None

        if self.return_type == ArgumentType.FLOAT:
            # We're a float.
            ret = self._read_return_float(emulator)
            return ret

        if self.return_type == ArgumentType.DOUBLE:
            # We're a double.
            ret = self._read_return_double(emulator)
            return ret

        if self.return_type == ArgumentType.POINTER:
            # Read pointers via _read_return_pointer, mirroring set_return_value's
            # use of _return_pointer. Without this, POINTER would fall through to
            # the _four_byte_types branch below and read the integer-return
            # register, which is wrong on arches (m68k) that return pointers in a
            # different register than integers.
            return self._read_return_pointer(emulator)

        if self.return_type in self._four_byte_types:
            ret = self._read_return_4_byte(emulator)
            if (
                self.return_type in signed_int_types
                and (ret & self._int_sign_mask) != 0
            ):
                ret = (ret ^ self._int_inv_mask) + 1
                ret *= -1
            return ret

        if self.return_type in self._eight_byte_types:
            ret = self._read_return_8_byte(emulator)
            if (
                self.return_type in signed_int_types
                and (ret & self._long_long_sign_mask) != 0
            ):
                ret = (ret ^ self._long_long_inv_mask) + 1
                ret *= -1
            return ret

        raise exceptions.ConfigurationError(
            f"Cannot read unhandled return type {self.return_type}"
        )

    def set_return_address(
        self, emulator: emulators.Emulator, address: int, push=False
    ) -> None:
        """Overwrite the return address of this model, or push a return address to the stack."""

        if self.platform.architecture in (
            platforms.Architecture.X86_32,
            platforms.Architecture.M68K,
        ):
            assert hasattr(emulator, "platdef")
            platdef = emulator.platdef
            # i386, m68k: overwrite a 4-byte value on the stack
            sp = emulator.read_register(platdef.sp_register)
            if push:
                sp -= 4
                emulator.write_register(platdef.sp_register, sp)
            if self.platform.byteorder == platforms.Byteorder.LITTLE:
                as_bytes = int.to_bytes(address, 4, "little")
            elif self.platform.byteorder == platforms.Byteorder.BIG:
                as_bytes = int.to_bytes(address, 4, "big")
            emulator.write_memory(sp, as_bytes)
        elif self.platform.architecture == platforms.Architecture.X86_64:
            # amd64: overwrite an 8-byte value on the stack
            sp = emulator.read_register("rsp")
            if push:
                sp -= 8
                emulator.write_register("rsp", sp)
            if self.platform.byteorder == platforms.Byteorder.LITTLE:
                as_bytes = int.to_bytes(address, 8, "little")
            elif self.platform.byteorder == platforms.Byteorder.BIG:
                as_bytes = int.to_bytes(address, 8, "big")
            emulator.write_memory(sp, as_bytes)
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
            or self.platform.architecture == platforms.Architecture.POWERPC64
        ):
            # aarch64, arm32, powerpc and powerpc64: branch to register 'lr'
            platdef = platforms.PlatformDef.for_platform(self.platform)
            if platdef.capstone_mode & capstone.CS_MODE_THUMB:
                # On a Thumb-only CPU (M-profile), a return address must carry
                # the Thumb bit; an even one means ARM state, which faults.
                address |= 1
            emulator.write_register("lr", address)
        elif self.platform.architecture == platforms.Architecture.V850:
            # v850: jarl leaves the return address in 'lp'
            emulator.write_register("lp", address)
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
        ):
            # mips32, mips64, riscv32, riscv64 and superh: branch to register 'ra'.  On
            # SuperH that is an alias of the architectural PR register, matching
            # the 'ra' branch of state.models.model.Model.get_return_address.
            emulator.write_register("ra", address)
        elif self.platform.architecture in (
            platforms.Architecture.XTENSA,
            platforms.Architecture.XTENSA_ESP8266,
            platforms.Architecture.XTENSA_ESP32,
        ):
            # xtensa: branch to register 'a0'.  This is the call0 ABI; models
            # don't support the ESP32's windowed ABI.
            emulator.write_register("a0", address)
        else:
            raise exceptions.ConfigurationError(
                f"Don't know how to return for {self.platform.architecture}"
            )

    def function_pointer(
        self,
        address: int,
        argument_types: typing.List[ArgumentType],
        return_type: ArgumentType,
    ) -> "FunctionPointer":
        """Get a callable function pointer, such as a callback a model was given

        The function is called with this platform's convention for function
        pointers, which a convention can override.

        Arguments:
            address: The function's address
            argument_types: The function's argument types
            return_type: The function's return type

        Returns:
            A function pointer a model can call
        """
        from .funcptr import FunctionPointer

        return FunctionPointer(address, argument_types, return_type, self.platform)

    def begin_call(
        self,
        emulator: emulators.Emulator,
        address: int,
        args: typing.Sequence[typing.Union[int, float]],
        return_address: int,
    ) -> None:
        """Set up a call to a function with this convention

        Passes the arguments, sets the return address, and points the program
        counter at the function.  Call :meth:`end_call` once it returns.  A
        convention that needs more when a call starts - a register holding
        the callee's address, room for stack arguments - overrides this.

        Arguments:
            emulator: The emulator to set the call up in
            address: The function's address
            args: The arguments, of this context's argument types
            return_address: Where the function returns to
        """
        self.set_return_address(emulator, return_address, push=True)
        for i, arg in enumerate(args):
            self.set_argument(i, emulator, arg)
        emulator.write_register("pc", address)

    def end_call(self, emulator: emulators.Emulator) -> None:
        """Clean up after a call set up by :meth:`begin_call` returns

        Nothing to do by default; a convention whose caller pops the
        arguments does that here.

        Arguments:
            emulator: The emulator the call ran in
        """
        pass


class CStdModel(Model, CStdCallingContext):
    """Base class for C standard function models


    Regardless of which version of a library you use,
    all "true" C functions will use the same interface
    defined by the ABI.
    (There are exceptions, such as thunks and internal functions
    never intended for human eyes)

    This abstracts away the ABI-specific operations
    performed by a function, namely getting args and returning vals.

    This also includes a parameterizable calling convention model.
    Every calling convention I've seen fits into a kind
    of Grand Unifying Theory.  They all pass a certain
    number of arguments via registers before switching to stack,
    and handle different-sized integers or floats
    in a few standard ways.

    It was way easier to figure out this theory and write one model
    than to maintain eleven-plus separate models.
    This may break for particularly unusual architectures,
    or very strange ABIs.  For living architectures
    with Debian support (sorry, hppa), it works.
    """

    def __init__(self, address: int):
        super().__init__(address)
        CStdCallingContext.__init__(self)
        self.platdef = PlatformDef.for_platform(self.platform)

    def read_integer(
        self, address: int, kind: ArgumentType, emulator: emulators.Emulator
    ) -> int:
        """Read an integer out of memory based on type

        Arguments:
            address: The address to read from
            kind: The ArgumentType to read
            emulator: The emulator to read from
        """
        if kind in (ArgumentType.CHAR, ArgumentType.UCHAR):
            width = 1
        elif kind in (ArgumentType.SHORT, ArgumentType.USHORT):
            width = 2
        elif kind in (ArgumentType.INT, ArgumentType.UINT):
            width = 4
        elif kind in (ArgumentType.LONG, ArgumentType.ULONG, ArgumentType.POINTER):
            width = 4 if ArgumentType.LONG in self._four_byte_types else 8
        elif kind in (ArgumentType.LONGLONG, ArgumentType.ULONGLONG):
            width = 8

        byteval = emulator.read_memory(address, width)

        if self.platform.byteorder == Byteorder.LITTLE:
            return int.from_bytes(byteval, "little")
        else:
            return int.from_bytes(byteval, "big")

    def write_integer(
        self,
        address: int,
        intval: int,
        kind: ArgumentType,
        emulator: emulators.Emulator,
    ) -> None:
        """Write an integer based on type

        Note that this will handle converting signed to bytes.

        Arguments:
            address: The address to write to
            intval: The integer value to write
            kind: The ArgumentType to write
            emulator: The emulator to write to
        """
        if intval < 0:
            intval *= -1
            intval = (intval ^ self._long_long_inv_mask) + 1

        if kind in (ArgumentType.CHAR, ArgumentType.UCHAR):
            intval &= self._char_inv_mask
            width = 1
        elif kind in (ArgumentType.SHORT, ArgumentType.USHORT):
            intval &= self._short_inv_mask
            width = 2
        elif kind in (ArgumentType.INT, ArgumentType.UINT):
            intval &= self._int_inv_mask
            width = 4
        elif kind in (ArgumentType.LONG, ArgumentType.ULONG, ArgumentType.POINTER):
            intval &= self._long_inv_mask
            width = 4 if ArgumentType.LONG in self._four_byte_types else 8
        elif kind in (ArgumentType.LONGLONG, ArgumentType.ULONGLONG):
            intval &= self._long_long_inv_mask
            width = 8

        if self.platform.byteorder == Byteorder.LITTLE:
            byteval = intval.to_bytes(width, "little")
        else:
            byteval = intval.to_bytes(width, "big")

        emulator.write_memory(address, byteval)


class VariadicContext:
    """Context for extracting variadic arguments

    Variadic functions extend the argument list at runtime.
    Handling this requires dynamically updating the
    list of arguments.  I'd rather do this on a throw-away object
    than on a Model object that will have to reset itself
    for multiple invocations.

    """

    def __init__(self, parent: CStdCallingContext) -> None:
        self.parent = parent
        self.platform = parent.platform
        self.platdef = parent.platdef

        # Copy the calling convention specification from the parent
        # It's this, or slow the interpreter down by using properties.
        self._int_sign_mask = parent._int_sign_mask
        self._int_inv_mask = parent._int_inv_mask
        self._long_sign_mask = parent._long_sign_mask
        self._long_inv_mask = parent._long_inv_mask
        self._long_long_sign_mask = parent._long_long_sign_mask
        self._long_long_inv_mask = parent._long_long_inv_mask

        self._four_byte_types = parent._four_byte_types
        self._eight_byte_types = parent._eight_byte_types
        self._four_byte_arg_regs = parent._four_byte_arg_regs
        self._eight_byte_arg_regs = parent._eight_byte_arg_regs
        self._soft_float = parent._soft_float or parent._variadic_soft_float
        self._fp_shares_int_regs = parent._fp_shares_int_regs
        self._fp_falls_back_to_int_regs = parent._fp_falls_back_to_int_regs
        # Where variadic eight-byte values are aligned to an even register,
        # as on RiscV ilp32, one never finds only the last register free, so
        # the split applies only where they aren't.
        self._eight_byte_args_split = parent._eight_byte_args_split
        self._align_eight_byte_regs = (
            parent._align_eight_byte_regs
            if parent._variadic_align_eight_byte_regs is None
            else parent._variadic_align_eight_byte_regs
        )
        self._floats_are_doubles = parent._floats_are_doubles
        self._float_arg_regs = parent._float_arg_regs
        self._double_arg_regs = parent._double_arg_regs
        self._init_stack_offset = parent._init_stack_offset
        self._align_stack = parent._align_stack
        self._eight_byte_reg_size = parent._eight_byte_reg_size
        self._double_reg_size = parent._double_reg_size
        self._four_byte_stack_size = parent._four_byte_stack_size
        self._eight_byte_stack_size = parent._eight_byte_stack_size
        self._float_stack_size = parent._float_stack_size
        self._float_stack_offset = parent._float_stack_offset
        self._double_stack_size = parent._double_stack_size

        # Copy the parent's current argument state
        self._int_reg_offset = parent._int_reg_offset
        self._fp_reg_offset = parent._fp_reg_offset
        self._stack_offset = parent._stack_offset

        self._on_stack = parent._on_stack.copy()
        self._arg_offset = parent._arg_offset.copy()
        self._arg_layout = parent._arg_layout.copy()
        self._split_stack_offset = parent._split_stack_offset.copy()

    def _next_fp_register(self, kind: ArgumentType) -> typing.Optional[int]:
        # Variadic FP arguments never use AAPCS-VFP back-filling (they either go
        # soft-float or use the generic register file), so delegate to the base
        # allocator regardless of the underlying architecture.
        return CStdCallingContext._next_fp_register(self, kind)

    def get_next_argument(
        self, kind: ArgumentType, emulator: emulators.Emulator
    ) -> typing.Union[int, float]:
        """Get the next argument of an assumed type"""
        index = len(self._on_stack)

        CStdCallingContext.add_argument(self, index, kind)
        return CStdCallingContext.get_argument(self, index, kind, emulator)

    #: Whether printf pads %p to the field width, as it does other
    #: conversions.
    pads_pointers = True

    #: Whether printf's %n writes the count of characters so far through its
    #: pointer argument, as C says.  SDCC's library has no %n, and prints
    #: ``N`` in its place, taking no argument.
    writes_counts = True

    def format_next_pointer(self, emulator: emulators.Emulator) -> str:
        """Get the next argument as a pointer, as printf's %p shows it

        This is the text before any padding to a field width; see
        :attr:`pads_pointers`.
        """
        val = self.get_next_argument(ArgumentType.POINTER, emulator)
        assert isinstance(val, int)
        return f"{val:#x}"
