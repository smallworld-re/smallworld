import typing

from ..platforms import Architecture, Byteorder
from .platformdef import PlatformDef, RegisterAliasDef, RegisterDef

AVR8_PROGRAM_COUNTER_REGISTER = "pc"
AVR8_STACK_POINTER_REGISTER = "sp"
AVR8_STATUS_REGISTER = "sreg"

#: r0 to r31.  The hardware maps them into data memory at 0x00-0x1F.
AVR8_GENERAL_REGISTERS = tuple(f"r{i}" for i in range(32))

#: The pointer registers, each a pair of general registers, low byte first.
AVR8_POINTER_REGISTERS = {"x": 26, "y": 28, "z": 30}

#: The general registers in pairs, as {pair: first register}, low byte
#: first: r1r0 is r1:r0, and so on up to r25r24, and then x, y and z.  MOVW,
#: ADIW and avr-gcc's 16-bit values use them; Ghidra's language names them
#: the same way.  SmallWorld keeps the pairs, and the general registers are
#: aliases of their halves.
AVR8_REGISTER_PAIRS = {
    **{f"r{i + 1}r{i}": i for i in range(0, 26, 2)},
    **AVR8_POINTER_REGISTERS,
}


def avr8_register_halves() -> typing.Dict[str, typing.Tuple[str, int]]:
    """Each general register, and x, y and z's halves (xl, xh...), as
    {name: (pair, offset)}."""
    halves: typing.Dict[str, typing.Tuple[str, int]] = {}
    for pair, first in AVR8_REGISTER_PAIRS.items():
        for offset in (0, 1):
            halves[AVR8_GENERAL_REGISTERS[first + offset]] = (pair, offset)
    for pair in AVR8_POINTER_REGISTERS:
        for offset, half in ((0, "l"), (1, "h")):
            halves[f"{pair}{half}"] = (pair, offset)
    return halves


#: SREG's flags, by bit.
AVR8_SREG_FLAGS = ("c", "z", "n", "v", "s", "h", "t", "i")


class AVR8(PlatformDef):
    """Platform definition for the classic Atmel (Microchip) AVR8.

    Ghidra's ``avr8:LE:16:default`` language: cores with up to 64 KiB of
    flash, such as the ATmega328P - GNU's avr1 to avr5, avr25 and avr35.  The
    128 KiB parts (avr31 and avr51), which reach their upper 64 KiB with ELPM
    and RAMPZ, the larger ATmega256x and the XMEGA family are not covered.

    The AVR is a Harvard machine: program memory is addressed in 16-bit
    words, and data memory - which holds the general registers at 0x00-0x1F
    and the I/O registers above them - in bytes.  SmallWorld lays the two out
    side by side in one flat address map (see :data:`AVR8_ADDRESS_SPACES`),
    with program memory addressed in bytes, as ELF files and avr-objdump
    address it; so pc is a byte address, twice the word address the hardware
    holds.  ``address_size`` is the CPU's data pointer width, not the width of
    that map.
    """

    architecture = Architecture.AVR8
    byteorder = Byteorder.LITTLE
    ghidra_language_id = "avr8:LE:16:default"
    address_size = 2

    # Capstone 5 has no AVR.
    capstone_arch = -1
    capstone_mode = -1

    conditional_branch_mnemonics = {
        # The names Ghidra's language uses...
        "brbc",
        "brbs",
        # ...and GNU's aliases for them.
        "brcc",
        "brcs",
        "breq",
        "brge",
        "brhc",
        "brhs",
        "brid",
        "brie",
        "brlo",
        "brlt",
        "brmi",
        "brne",
        "brpl",
        "brsh",
        "brtc",
        "brts",
        "brvc",
        "brvs",
        # The skip instructions skip the next instruction conditionally.
        "cpse",
        "sbic",
        "sbis",
        "sbrc",
        "sbrs",
    }
    compare_mnemonics = {"cp", "cpc", "cpi", "tst"}
    compare_branch_mnemonics = {"cpse"}

    # ijmp and icall jump to Z, a register, not memory.
    implicit_dereference_mnemonics: typing.Set[str] = set()

    pc_register = AVR8_PROGRAM_COUNTER_REGISTER
    sp_register = AVR8_STACK_POINTER_REGISTER
    status_register = AVR8_STATUS_REGISTER

    general_purpose_registers = list(AVR8_GENERAL_REGISTERS)

    registers = {
        **{name: RegisterDef(name=name, size=2) for name in AVR8_REGISTER_PAIRS},
        **{
            name: RegisterAliasDef(name=name, parent=pair, size=1, offset=offset)
            for name, (pair, offset) in avr8_register_halves().items()
        },
        AVR8_PROGRAM_COUNTER_REGISTER: RegisterDef(
            name=AVR8_PROGRAM_COUNTER_REGISTER, size=2
        ),
        AVR8_STACK_POINTER_REGISTER: RegisterDef(
            name=AVR8_STACK_POINTER_REGISTER, size=2
        ),
        "spl": RegisterAliasDef(
            name="spl", parent=AVR8_STACK_POINTER_REGISTER, size=1, offset=0
        ),
        "sph": RegisterAliasDef(
            name="sph", parent=AVR8_STACK_POINTER_REGISTER, size=1, offset=1
        ),
        AVR8_STATUS_REGISTER: RegisterDef(name=AVR8_STATUS_REGISTER, size=1),
    }


#: SmallWorld's flat layout of the AVR8's address spaces, as (Ghidra space
#: name, flat base address, size).  Program memory sits at 0, addressed in
#: bytes, so that code addresses, exit points and pc all agree with ELF files
#: and avr-objdump; it is 64 KiB, the most the supported cores have.  Data
#: memory sits at 0x800000, where GNU's AVR tools put it, so an ELF file's
#: data sections load where they say.
#:
#: ``codebyte`` is Ghidra's byte-addressed view of program memory, which LPM
#: and SPM use; it shares program memory's flat range, and so its bytes.
AVR8_ADDRESS_SPACES: typing.Tuple[typing.Tuple[str, int, int], ...] = (
    ("code", 0x000000, 0x10000),
    ("codebyte", 0x000000, 0x10000),
    ("mem", 0x800000, 0x10000),
)

#: Flat base addresses, by space, for scripts and tests.
AVR8_CODE_BASE = 0x000000
AVR8_DATA_BASE = 0x800000

#: Where SmallWorld puts a relocatable object's data sections: in data memory,
#: past the register file and the I/O registers of every classic part, where
#: SRAM starts on the ATmega328P and most others.  A linker would put them at
#: the device's own RAM start.
AVR8_OBJECT_DATA_ADDRESS = AVR8_DATA_BASE + 0x100

#: Where GNU's AVR tools start putting what is in neither memory: EEPROM at
#: 0x810000, then fuses at 0x820000, lock bits at 0x830000 and the signature
#: at 0x840000.  The CPU reaches these through peripherals, not addresses.
AVR8_NON_MEMORY_BASE = 0x810000

#: Where the general registers sit in data memory, as a flat range.
AVR8_REGISTER_FILE = (AVR8_DATA_BASE, AVR8_DATA_BASE + len(AVR8_GENERAL_REGISTERS))

#: Data addresses of the I/O registers the core itself defines.
AVR8_SPL = 0x5D
AVR8_SPH = 0x5E
AVR8_SREG = 0x5F

#: Flat ranges, as (start, end), of data memory that Ghidra's language uses
#: as registers: r0-r31, and SREG, which it writes for `in` and `out` but
#: otherwise keeps in its flag registers.  The emulators map them, as part
#: of the CPU, and an instruction's register operands there are not memory
#: accesses; see `GhidraMachineDef.register_memory`.  SP is not among them:
#: the language keeps it in a register of its own, so a load or store at
#: 0x5D or 0x5E does not reach it.
AVR8_REGISTER_MEMORY = (
    AVR8_REGISTER_FILE,
    (AVR8_DATA_BASE + AVR8_SREG, AVR8_DATA_BASE + AVR8_SREG + 1),
)


def avr8_initialize_state(emulator: typing.Any) -> None:
    """Map the memory the CPU's registers live in; see
    :data:`AVR8_REGISTER_MEMORY`.

    Arguments:
        emulator: The emulator.
    """
    for start, end in AVR8_REGISTER_MEMORY:
        emulator.map_memory(start, end - start)


def avr8_return_address(emulator: typing.Any, pop: bool = False) -> int:
    """Read the return address an AVR8 call left on the stack.

    CALL, RCALL and ICALL push the word address of the next instruction low
    byte first onto a stack that grows down through data memory, so it lies
    high byte first just above SP.  SP is a data address, not a flat one.

    Arguments:
        emulator: The emulator to read from.
        pop: Whether to also pop the return address, as RET does.

    Returns:
        The return address, as a byte address.
    """
    sp = emulator.read_register("sp")
    word = int.from_bytes(emulator.read_memory(AVR8_DATA_BASE + sp + 1, 2), "big")
    if pop:
        emulator.write_register("sp", (sp + 2) & 0xFFFF)
    return word * 2
