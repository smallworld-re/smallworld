import unicorn
from unicorn import tricore_const

from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import TRICORE_CONTEXT_REGISTERS
from .machdef import UnicornMachineDef

# QEMU keeps PSW's status flags C, V, SV, AV and SAV (bits 31 to 27) out of
# PSW, each in its own field, and builds PSW from them only in psw_read and
# psw_write. Unicorn's PSW register is the raw field. These are the flags'
# fields, from bit 31 down. C's field is nonzero when C is set; the others
# hold their flag in bit 31.
_PSW_FLAG_REGISTERS = (
    tricore_const.UC_TRICORE_REG_PSW_USB_C,
    tricore_const.UC_TRICORE_REG_PSW_USB_V,
    tricore_const.UC_TRICORE_REG_PSW_USB_SV,
    tricore_const.UC_TRICORE_REG_PSW_USB_AV,
    tricore_const.UC_TRICORE_REG_PSW_USB_SAV,
)
_PSW_FLAG_BITS = 0xF8000000


class TriCoreMachineDef(UnicornMachineDef):
    arch = Architecture.TRICORE
    byteorder = Byteorder.LITTLE

    uc_arch = unicorn.UC_ARCH_TRICORE
    uc_mode = unicorn.UC_MODE_LITTLE_ENDIAN

    _registers = {
        **{f"a{i}": getattr(tricore_const, f"UC_TRICORE_REG_A{i}") for i in range(16)},
        **{f"d{i}": getattr(tricore_const, f"UC_TRICORE_REG_D{i}") for i in range(16)},
        "pc": tricore_const.UC_TRICORE_REG_PC,
        "psw": tricore_const.UC_TRICORE_REG_PSW,
        "sp": tricore_const.UC_TRICORE_REG_SP,
        "ra": tricore_const.UC_TRICORE_REG_LR,
        "lr": tricore_const.UC_TRICORE_REG_LR,
        **{
            name: getattr(tricore_const, f"UC_TRICORE_REG_{name.upper()}")
            for name in TRICORE_CONTEXT_REGISTERS
        },
    }

    _state_registers = frozenset({"psw"})

    def read_state_register(self, name: str, engine: unicorn.Uc) -> int:
        psw = engine.reg_read(tricore_const.UC_TRICORE_REG_PSW) & ~_PSW_FLAG_BITS
        for i, reg in enumerate(_PSW_FLAG_REGISTERS):
            value = engine.reg_read(reg)
            flag = value != 0 if i == 0 else value >> 31 & 1
            psw |= flag << (31 - i)
        return psw

    def write_state_register(self, name: str, value: int, engine: unicorn.Uc) -> None:
        for i, reg in enumerate(_PSW_FLAG_REGISTERS):
            engine.reg_write(reg, ((value >> (31 - i)) & 1) << 31)
        engine.reg_write(tricore_const.UC_TRICORE_REG_PSW, value)
