from ....platforms import Architecture, Byteorder
from ....platforms.defs.tricore import (
    TRICORE_CONTEXT_REGISTERS,
    TRICORE_PROGRAM_COUNTER_REGISTER,
    TRICORE_REGISTER_ALIASES,
    TRICORE_STATUS_REGISTER,
)
from .machdef import PandaMachineDef


class TriCoreMachineDef(PandaMachineDef):
    arch = Architecture.TRICORE
    byteorder = Byteorder.LITTLE

    panda_arch = "tricore"
    machine = "KIT_AURIX_TC277_TRB"
    cpu = "tc27x"
    _registers = {
        **{f"d{i}": f"d{i}" for i in range(16)},
        **{f"a{i}": f"a{i}" for i in range(16)},
        **TRICORE_REGISTER_ALIASES,
        TRICORE_PROGRAM_COUNTER_REGISTER: TRICORE_PROGRAM_COUNTER_REGISTER,
        TRICORE_STATUS_REGISTER: TRICORE_STATUS_REGISTER,
        **{name: None for name in TRICORE_CONTEXT_REGISTERS},
    }

    # QEMU's TriCore takes no bus errors: it reads memory nothing backs as
    # zeros, which run as nops, rather than faulting on the fetch.
    checks_fetches = True

    # pandare2's TriCore registers stop at the GPRs, pc and psw, so the
    # context and trap registers come from their fields in CPUTriCoreState.
    _state_registers = frozenset(TRICORE_CONTEXT_REGISTERS)

    def read_state_register(self, name: str, panda_obj, panda_cpu) -> int:
        return int(getattr(panda_obj.cpu_env(panda_cpu), name.upper()))

    def write_state_register(self, name: str, value: int, panda_obj, panda_cpu) -> None:
        setattr(panda_obj.cpu_env(panda_cpu), name.upper(), value & 0xFFFFFFFF)
