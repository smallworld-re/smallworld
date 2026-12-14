import typing

from .... import platforms
from . import stack


class XTensaStack(stack.DescendingStack):
    """A stack for an XTensa CPU"""

    def get_alignment(self) -> int:
        return 4

    @classmethod
    def initialize_stack(cls, argv: typing.List[bytes], *args, **kwargs):
        raise NotImplementedError("Stack initialization not implemented for XTensa")


class XTensaBEStack(XTensaStack):
    """A stack for a big-endian XTensa CPU"""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA, platforms.Byteorder.BIG
    )


class XTensaELStack(XTensaStack):
    """A stack for a little-endian XTensa CPU"""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA, platforms.Byteorder.LITTLE
    )


class XTensaESP8266Stack(XTensaStack):
    """A stack for an ESP8266"""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA_ESP8266, platforms.Byteorder.LITTLE
    )


class XTensaESP32Stack(XTensaStack):
    """A stack for an ESP32"""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
    )
