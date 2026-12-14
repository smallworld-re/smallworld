import typing

from .... import exceptions, platforms
from ....platforms.defs.avr8 import AVR8_DATA_BASE, AVR8_REGISTER_FILE
from ... import state
from . import stack

# The size of the AVR8's data space.
_DATA_SIZE = 0x10000


class AVR8Stack(stack.Stack):
    """A stack for the classic AVR8.

    The AVR8's stack grows down through data memory, and SP points at the
    first free byte below it: PUSH writes and then decrements SP.  Mapped at
    a flat address in SmallWorld's AVR8 memory map (data memory starts at
    ``AVR8_DATA_BASE``), so :meth:`get_pointer` returns a flat address, and
    the value for the SP register is ``get_pointer() - AVR8_DATA_BASE``.

    Raises:
        ConfigurationError: If the stack is not within data memory, which SP
            indexes, or overlaps the general registers at its start.
    """

    platform = platforms.Platform(
        platforms.Architecture.AVR8, platforms.Byteorder.LITTLE
    )

    def __init__(self, address: int, size: int) -> None:
        if (
            not AVR8_DATA_BASE
            <= address
            <= address + size
            <= AVR8_DATA_BASE + _DATA_SIZE
        ):
            raise exceptions.ConfigurationError(
                f"An AVR8 stack must be in data memory, {hex(AVR8_DATA_BASE)} to "
                f"{hex(AVR8_DATA_BASE + _DATA_SIZE)}, not {hex(address)} to "
                f"{hex(address + size)}"
            )
        if address < AVR8_REGISTER_FILE[1]:
            raise exceptions.ConfigurationError(
                f"An AVR8 stack must not overlap the general registers, "
                f"{hex(AVR8_REGISTER_FILE[0])} to {hex(AVR8_REGISTER_FILE[1])}, "
                f"but starts at {hex(address)}"
            )
        super().__init__(address, size)
        # Nothing pushed yet, so SP points at the region's last byte.
        self.stack_pointer = address + size - 1

    def get_alignment(self) -> int:
        return 1

    def push(self, value: state.Value) -> int:
        self._is_safe(value)
        self.stack_pointer -= value.get_size()
        self[self.stack_pointer + 1 - self.address] = value
        return self.stack_pointer

    def push_return_address(
        self, address: int, label: typing.Optional[str] = None
    ) -> int:
        """Push a return address, as CALL does.

        Arguments:
            address: The byte address to return to.
            label: The label for the return address.

        Returns:
            The stack pointer after the push.
        """
        # CALL pushes the word address low byte first, so it lies in memory
        # high byte first, although the AVR is otherwise little-endian.
        value = state.IntegerValue(address // 2, 2, label, platforms.Byteorder.BIG)
        return self.push(value)

    @classmethod
    def initialize_stack(cls, argv: typing.List[bytes], *args, **kwargs):
        raise NotImplementedError("Stack initialization not implemented for AVR8")
