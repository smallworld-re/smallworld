from __future__ import annotations

import typing

from .common import read_c_string, resolve_string_pointer

_TRICORE_ARCH = "tricore"
_PANDA_ENGINE = "panda"


def _uses_tricore_panda_compatibility(arch: str, engine: str) -> bool:
    return arch == _TRICORE_ARCH and engine == _PANDA_ENGINE


def install_tricore_panda_hooking_compatibility(
    arch: str,
    engine: str,
    smallworld,
    machine,
    code,
    *,
    pc_register: str,
    string_source,
    callsite_offsets: typing.Mapping[str, int],
) -> bool:
    if not _uses_tricore_panda_compatibility(arch, engine):
        return False

    missing = {"gets", "puts"} - set(callsite_offsets)
    if missing:
        missing_names = ", ".join(sorted(missing))
        raise ValueError(
            f"TriCore PANDA hooking compatibility needs callsite offsets for {missing_names}"
        )

    # PANDA currently mishandles TriCore function-hook returns for this raw
    # fixture, so hook the call instructions themselves and step past them.
    def skip_current_call(emulator: smallworld.emulators.Emulator) -> None:
        pc = emulator.read_register(pc_register)
        emulator.write_register(pc_register, pc + emulator.current_instruction().size)

    def gets_hook(emulator: smallworld.emulators.Emulator) -> None:
        pointer = resolve_string_pointer(emulator, string_source)
        emulator.write_memory_content(pointer, input().encode("utf-8") + b"\0")
        skip_current_call(emulator)

    def puts_hook(emulator: smallworld.emulators.Emulator) -> None:
        pointer = resolve_string_pointer(emulator, string_source)
        print(read_c_string(emulator, pointer))
        skip_current_call(emulator)

    machine.add(
        smallworld.state.models.Hook(code.address + callsite_offsets["gets"], gets_hook)
    )
    machine.add(
        smallworld.state.models.Hook(code.address + callsite_offsets["puts"], puts_hook)
    )
    return True
