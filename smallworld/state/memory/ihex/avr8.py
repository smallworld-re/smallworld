from ....exceptions import ConfigurationError
from ....platforms import Architecture
from ....platforms.defs.avr8 import AVR8_ADDRESS_SPACES
from .layout import IHexLayout

# The end of program memory in SmallWorld's flat map.
_CODE_END = next(
    base + size for name, base, size in AVR8_ADDRESS_SPACES if name == "code"
)


class AVR8IHexLayout(IHexLayout):
    """The AVR8's layout of an Intel HEX image

    An AVR Intel HEX image, as ``avr-objcopy -O ihex`` writes, is a flash
    image: its addresses are byte addresses in program memory, and it holds
    the initial values of the program's data where the startup code copies
    them from, after the code.  The image must fit the 64 KiB of program
    memory the supported AVR8 cores have; an image of EEPROM, which GNU's
    tools put at 0x810000, has nowhere to go.
    """

    arch = Architecture.AVR8

    def check_extent(self, end: int) -> None:
        if end > _CODE_END:
            raise ConfigurationError(
                f"Intel HEX data up to {hex(end)} is past the AVR8's program "
                f"memory, which ends at {hex(_CODE_END)}"
            )


__all__ = ["AVR8IHexLayout"]
