import enum
import typing

from ..platforms import Architecture, Byteorder
from .platformdef import PlatformDef, RegisterAliasDef, RegisterDef

# NOTE: Xtensa is designed to be an extensible language
# There are options for Xtensa chips to implement almost any
# ISA feature you can bally well think of,
# some of which are closed-source and closed-spec.
#
# The generic Xtensa platforms below claim only the core ISA. The
# processor-model platforms (ESP8266, ESP32) list the options their cores
# are configured with, and SmallWorld's tests measure each option on each
# emulator; see docs/concepts/platforms/support.rst.


class XtensaOption(enum.Enum):
    """A configurable Xtensa ISA option.

    The names are LLVM's, from ``llvm/TargetParser/XtensaTargetParser.def``,
    which is also where the ESP8266 and ESP32 option sets below come from.
    """

    #: The core ISA, which every Xtensa has.
    CORE = "core"
    DENSITY = "density"
    LOOP = "loop"
    EXTENDEDL32R = "extendedl32r"
    MUL16 = "mul16"
    MUL32 = "mul32"
    MUL32HIGH = "mul32high"
    DIV32 = "div32"
    NSA = "nsa"
    SEXT = "sext"
    CLAMPS = "clamps"
    MINMAX = "minmax"
    BOOLEAN = "bool"
    MAC16 = "mac16"
    #: The Floating-Point Coprocessor, single precision, with the division
    #: and square root steps (DIV0.S, MKDADJ.S, MADDN.S and the rest).
    FP = "fp"
    #: The ESP32's double-precision floating-point acceleration: the user
    #: registers F64R_LO, F64R_HI and F64S, and instructions (F64ADDC,
    #: F64ITER and others) that only Cadence documents and no decoder knows.
    DFPACCEL = "dfpaccel"
    S32C1I = "s32c1i"
    THREADPTR = "threadptr"
    WINDOWED = "windowed"
    MISCSR = "miscsr"
    # System options. SmallWorld models their special registers, not what the
    # hardware does with them: it takes no exceptions or interrupts, and has
    # no caches, timers or debug hardware.
    EXCEPTION = "exception"
    INTERRUPT = "interrupt"
    HIGHPRIINTERRUPTS = "highpriinterrupts"
    TIMERS = "timers"
    DEBUG = "debug"
    PRID = "prid"
    RVECTOR = "rvector"
    REGPROTECT = "regprotect"
    #: LLVM's name. On the ESP32, whose core has no caches, it is only the
    #: MEMCTL special register.
    DCACHE = "dcache"
    COPROCESSOR = "coprocessor"


#: Options whose instructions compute something; SmallWorld emulates them.
XTENSA_USER_OPTIONS = frozenset(
    {
        XtensaOption.CORE,
        XtensaOption.DENSITY,
        XtensaOption.LOOP,
        XtensaOption.EXTENDEDL32R,
        XtensaOption.MUL16,
        XtensaOption.MUL32,
        XtensaOption.MUL32HIGH,
        XtensaOption.DIV32,
        XtensaOption.NSA,
        XtensaOption.SEXT,
        XtensaOption.CLAMPS,
        XtensaOption.MINMAX,
        XtensaOption.BOOLEAN,
        XtensaOption.MAC16,
        XtensaOption.FP,
        XtensaOption.DFPACCEL,
        XtensaOption.S32C1I,
        XtensaOption.THREADPTR,
        XtensaOption.WINDOWED,
        XtensaOption.MISCSR,
    }
)

#: Options SmallWorld supports only as far as reading and writing their
#: special registers.
XTENSA_SYSTEM_OPTIONS = frozenset(XtensaOption) - XTENSA_USER_OPTIONS

#: The ESP8266's Xtensa LX106 core.
ESP8266_OPTIONS = frozenset(
    {
        XtensaOption.CORE,
        XtensaOption.DENSITY,
        XtensaOption.NSA,
        XtensaOption.MUL16,
        XtensaOption.MUL32,
        XtensaOption.EXTENDEDL32R,
        XtensaOption.DEBUG,
        XtensaOption.EXCEPTION,
        XtensaOption.HIGHPRIINTERRUPTS,
        XtensaOption.INTERRUPT,
        XtensaOption.RVECTOR,
        XtensaOption.TIMERS,
        XtensaOption.REGPROTECT,
        XtensaOption.PRID,
    }
)

#: The ESP32's Xtensa LX6 cores.
ESP32_OPTIONS = frozenset(
    {
        XtensaOption.CORE,
        XtensaOption.DENSITY,
        XtensaOption.FP,
        XtensaOption.LOOP,
        XtensaOption.MAC16,
        XtensaOption.WINDOWED,
        XtensaOption.BOOLEAN,
        XtensaOption.SEXT,
        XtensaOption.NSA,
        XtensaOption.CLAMPS,
        XtensaOption.MINMAX,
        XtensaOption.MUL32,
        XtensaOption.MUL32HIGH,
        XtensaOption.MUL16,
        XtensaOption.DFPACCEL,
        XtensaOption.S32C1I,
        XtensaOption.THREADPTR,
        XtensaOption.DIV32,
        XtensaOption.DCACHE,
        XtensaOption.DEBUG,
        XtensaOption.EXCEPTION,
        XtensaOption.HIGHPRIINTERRUPTS,
        XtensaOption.COPROCESSOR,
        XtensaOption.INTERRUPT,
        XtensaOption.RVECTOR,
        XtensaOption.TIMERS,
        XtensaOption.PRID,
        XtensaOption.REGPROTECT,
        XtensaOption.MISCSR,
    }
)


#: Physical address registers in a windowed core: 16 windows of 4.
XTENSA_NUM_AR = 64
_NUM_WINDOWS = XTENSA_NUM_AR // 4


def _levels(prefix: str, first: int, last: int) -> typing.Tuple[str, ...]:
    return tuple(f"{prefix}{i}" for i in range(first, last + 1))


def xtensa_option_registers(
    option: XtensaOption, interrupt_levels: int, timers: int, debug_pairs: int
) -> typing.Tuple[str, ...]:
    """The registers SmallWorld exposes for ``option``, by SmallWorld name.

    Every one is the special or user register of the same name in Ghidra's
    language, or (b0-b15, f0-f15) a register file it defines.

    Arguments:
        option: The option.
        interrupt_levels: The core's highest interrupt level.
        timers: How many CCOMPARE registers the core has.
        debug_pairs: How many instruction and data breakpoints it has.
    """
    if option is XtensaOption.CORE:
        # Hardwired configuration IDs, which LLVM gates on nothing.
        return ("configid0", "configid1")
    if option is XtensaOption.LOOP:
        return ("lbeg", "lend", "lcount")
    if option is XtensaOption.EXTENDEDL32R:
        return ("litbase",)
    if option is XtensaOption.BOOLEAN:
        return _levels("b", 0, 15)
    if option is XtensaOption.MAC16:
        return ("acclo", "acchi", "m0", "m1", "m2", "m3")
    if option is XtensaOption.FP:
        return _levels("f", 0, 15) + ("fcr", "fsr")
    if option is XtensaOption.DFPACCEL:
        return ("f64r_lo", "f64r_hi", "f64s")
    if option is XtensaOption.S32C1I:
        return ("scompare1", "atomctl")
    if option is XtensaOption.THREADPTR:
        return ("threadptr",)
    if option is XtensaOption.WINDOWED:
        return ("windowbase", "windowstart") + _levels("ar", 0, XTENSA_NUM_AR - 1)
    if option is XtensaOption.MISCSR:
        return _levels("misc", 0, 3)
    if option is XtensaOption.EXCEPTION:
        return ("ps", "epc1", "excsave1", "exccause", "excvaddr", "depc")
    if option is XtensaOption.INTERRUPT:
        return ("interrupt", "intclear", "intenable")
    if option is XtensaOption.HIGHPRIINTERRUPTS:
        return (
            _levels("epc", 2, interrupt_levels)
            + _levels("eps", 2, interrupt_levels)
            + _levels("excsave", 2, interrupt_levels)
        )
    if option is XtensaOption.TIMERS:
        return ("ccount",) + _levels("ccompare", 0, timers - 1)
    if option is XtensaOption.DEBUG:
        return (
            ("ibreakenable", "icount", "icountlevel", "debugcause", "ddr")
            + _levels("ibreaka", 0, debug_pairs - 1)
            + _levels("dbreaka", 0, debug_pairs - 1)
            + _levels("dbreakc", 0, debug_pairs - 1)
        )
    if option is XtensaOption.PRID:
        return ("prid",)
    if option is XtensaOption.RVECTOR:
        return ("vecbase",)
    if option is XtensaOption.COPROCESSOR:
        return ("cpenable",)
    if option is XtensaOption.DCACHE:
        # LLVM's dcache option gates MEMCTL; see XtensaESP32.write_masks.
        return ("memctl",)
    return ()


#: Registers whose size isn't 4 bytes.
_REGISTER_SIZES = {f"b{i}": 1 for i in range(16)}


#: Special register numbers, from the Xtensa ISA Reference Manual, and the
#: SmallWorld registers that hold them. 226 is INTERRUPT when read and INTSET
#: when written; 227, INTCLEAR, is write-only.
XTENSA_SPECIAL_REGISTERS = {
    0: "lbeg",
    1: "lend",
    2: "lcount",
    3: "sar",
    4: "br",
    5: "litbase",
    12: "scompare1",
    16: "acclo",
    17: "acchi",
    32: "m0",
    33: "m1",
    34: "m2",
    35: "m3",
    72: "windowbase",
    73: "windowstart",
    89: "mmid",
    96: "ibreakenable",
    97: "memctl",
    176: "configid0",
    208: "configid1",
    99: "atomctl",
    104: "ddr",
    128: "ibreaka0",
    129: "ibreaka1",
    144: "dbreaka0",
    145: "dbreaka1",
    160: "dbreakc0",
    161: "dbreakc1",
    **{176 + level: f"epc{level}" for level in range(1, 8)},
    192: "depc",
    **{192 + level: f"eps{level}" for level in range(2, 8)},
    **{208 + level: f"excsave{level}" for level in range(1, 8)},
    224: "cpenable",
    226: "interrupt",
    227: "intclear",
    228: "intenable",
    230: "ps",
    231: "vecbase",
    232: "exccause",
    233: "debugcause",
    234: "ccount",
    235: "prid",
    236: "icount",
    237: "icountlevel",
    238: "excvaddr",
    240: "ccompare0",
    241: "ccompare1",
    242: "ccompare2",
    244: "misc0",
    245: "misc1",
    246: "misc2",
    247: "misc3",
}

#: User register numbers, and the SmallWorld registers that hold them.
XTENSA_USER_REGISTERS = {
    231: "threadptr",
    232: "fcr",
    233: "fsr",
    230: "expstate",
    234: "f64r_lo",
    235: "f64r_hi",
    236: "f64s",
}

_M32 = 0xFFFFFFFF


class XtensaAccess(typing.Protocol):
    """How the Xtensa helpers below reach an emulator's state.

    Registers go by SmallWorld name. Values are ints, or 32-bit claripy
    bitvectors on a symbolic engine: the helpers only add, mask and shift
    them, except where they say they need a concrete value.
    """

    #: The platform's definition.
    platform_def: typing.Any

    def has(self, name: str) -> bool:
        """Whether this platform has the register."""
        ...

    def read(self, name: str) -> typing.Any:
        """Read a register, zero-extended to 32 bits."""
        ...

    def write(self, name: str, value: typing.Any) -> None:
        """Write a register, truncating the value to its size."""
        ...

    def load(self, address: typing.Any) -> typing.Any:
        """Load a 32-bit word."""
        ...

    def store(self, address: typing.Any, value: typing.Any) -> None:
        """Store a 32-bit word."""
        ...

    def concrete(self, value: typing.Any, what: str) -> int:
        """``value`` as an int; raises if it is symbolic."""
        ...


class XtensaIllegalInstruction(Exception):
    """An instruction this core would refuse, such as an access to a
    special register it doesn't have."""


def _special_name(access: XtensaAccess, table, number: int, kind: str) -> str:
    name = table.get(number)
    if name is None or (name != "br" and not access.has(name)):
        raise XtensaIllegalInstruction(f"no {kind} register {number} on this core")
    if name == "br" and not access.has("b0"):
        raise XtensaIllegalInstruction(f"no {kind} register {number} on this core")
    return name


def xtensa_read_special(access: XtensaAccess, number: int) -> typing.Any:
    """What ``rsr`` reads from special register ``number``."""
    if XTENSA_SPECIAL_REGISTERS.get(number) in access.platform_def.write_ignored:
        if number == 89:
            raise XtensaIllegalInstruction("MMID is write-only")
    name = _special_name(access, XTENSA_SPECIAL_REGISTERS, number, "special")
    if name == "br":
        # Ghidra keeps the Boolean registers apart from BR; BR is them.
        value: typing.Any = 0
        for i in range(16):
            value = value | ((access.read(f"b{i}") & 1) << i)
        return value
    if name == "intclear":
        raise XtensaIllegalInstruction("INTCLEAR is write-only")
    value = access.read(name)
    if name == "acchi":
        # The accumulator is 40 bits; ACCHI reads its top 8, sign-extended.
        value = value & 0xFF
        value = (value ^ 0x80) - 0x80
        value = value & _M32
    return value


def xtensa_write_special(access: XtensaAccess, number: int, value: typing.Any) -> None:
    """What ``wsr`` writes to special register ``number``."""
    if XTENSA_SPECIAL_REGISTERS.get(number) in access.platform_def.write_ignored:
        return
    name = _special_name(access, XTENSA_SPECIAL_REGISTERS, number, "special")
    if name == "br":
        for i in range(16):
            access.write(f"b{i}", (value >> i) & 1)
    elif name == "interrupt":
        # Written, special register 226 is INTSET: it raises the software
        # interrupts it sets; nothing else can be raised from software.
        raised = value & access.platform_def.software_interrupts
        access.write("interrupt", access.read("interrupt") | raised)
    elif name == "intclear":
        # INTCLEAR clears software and edge-triggered interrupts: a
        # level-triggered one clears when its device lets go of the line, and
        # a timer's when its CCOMPARE is written.
        cleared = value & access.platform_def.clearable_interrupts
        access.write("interrupt", access.read("interrupt") & ~cleared & _M32)
    elif name in ("prid", "debugcause", "configid1"):
        raise XtensaIllegalInstruction(f"{name.upper()} is read-only")
    else:
        mask = access.platform_def.write_masks.get(name, _M32)
        access.write(name, value & mask)


def xtensa_exchange_special(
    access: XtensaAccess, number: int, value: typing.Any
) -> typing.Any:
    """What ``xsr`` does to special register ``number``: writes ``value``,
    and returns what was there."""
    if XTENSA_SPECIAL_REGISTERS.get(number) == "configid0":
        # RSR and WSR reach it, but no XSR.
        raise XtensaIllegalInstruction("CONFIGID0 has no XSR")
    old = xtensa_read_special(access, number)
    xtensa_write_special(access, number, value)
    return old


def xtensa_read_user(access: XtensaAccess, number: int) -> typing.Any:
    """What ``rur`` reads from user register ``number``."""
    return access.read(_special_name(access, XTENSA_USER_REGISTERS, number, "user"))


def xtensa_write_user(access: XtensaAccess, number: int, value: typing.Any) -> None:
    """What ``wur`` writes to user register ``number``."""
    name = _special_name(access, XTENSA_USER_REGISTERS, number, "user")
    access.write(name, value & access.platform_def.write_masks.get(name, _M32))


# Register windows.
#
# a0-a15 are a view of 16 of the 64 physical registers, ar0-ar63, starting
# at ar(4 * WindowBase). SmallWorld keeps the view in a0-a15, as Ghidra's
# language does, and the physical registers of every other window in
# ar0-ar63; the current window's physical registers are stale until it
# rotates away. WindowStart has a bit for each window that starts a frame.
#
# When ENTRY rotates into windows another frame still holds, the hardware
# raises a window overflow exception, and the handler (_WindowOverflow4/8/12)
# spills that frame to the stack; RETW to a spilled frame raises a window
# underflow, and the handler fills it back. SmallWorld does what those
# handlers do, at ENTRY and RETW, without the exception: a frame's a0-a3 go
# to the 16 bytes below its callee's stack pointer, and a call8 or call12
# frame's other registers to the top of its own frame, found through the
# stack pointer its caller's spill left 12 bytes below its own. One
# difference: the hardware spills a frame only when the callee first uses
# a register that frame holds, and SmallWorld spills every frame the callee's
# whole window would overlap.


def _window_read(access: XtensaAccess, window: int, i: int) -> typing.Any:
    return access.read(f"ar{(window * 4 + i) % XTENSA_NUM_AR}")


def _window_write(access: XtensaAccess, window: int, i: int, value: typing.Any) -> None:
    access.write(f"ar{(window * 4 + i) % XTENSA_NUM_AR}", value)


def _frame_windows(start: int, window: int) -> int:
    """How many windows the frame starting at ``window`` holds."""
    for distance in range(1, _NUM_WINDOWS):
        if (start >> ((window + distance) % _NUM_WINDOWS)) & 1:
            return distance
    return _NUM_WINDOWS


def _extra_save_area(access: XtensaAccess, sp: typing.Any, windows: int):
    # The caller's stack pointer, which its own spill left below this one.
    return access.load(sp - 12) - 16 * windows


def _spill(access: XtensaAccess, start: int, window: int) -> int:
    """Spill the frame starting at ``window``; returns the new WindowStart."""
    windows = _frame_windows(start, window)
    if windows > 3:
        raise XtensaIllegalInstruction(
            f"window {window} holds a frame {windows} windows long"
        )
    callee_sp = _window_read(access, window + windows, 1)
    for i in range(4):
        access.store(callee_sp - 16 + 4 * i, _window_read(access, window, i))
    if windows > 1:
        area = _extra_save_area(access, _window_read(access, window, 1), windows)
        for i in range(4, 4 * windows):
            access.store(area + 4 * (i - 4), _window_read(access, window, i))
    return start & ~(1 << window)


def _fill(access: XtensaAccess, window: int, windows: int, callee_sp) -> None:
    """Fill a ``windows``-window frame at ``window`` back from the stack."""
    for i in range(4):
        _window_write(access, window, i, access.load(callee_sp - 16 + 4 * i))
    if windows > 1:
        area = _extra_save_area(access, _window_read(access, window, 1), windows)
        for i in range(4, 4 * windows):
            _window_write(access, window, i, access.load(area + 4 * (i - 4)))


def _window_state(access: XtensaAccess) -> typing.Tuple[int, int]:
    if not access.has("windowbase"):
        raise XtensaIllegalInstruction("this core has no register windows")
    base = access.concrete(access.read("windowbase"), "WindowBase") % _NUM_WINDOWS
    start = access.concrete(access.read("windowstart"), "WindowStart")
    # The running frame always starts its window, though a harness that
    # starts in a fresh CPU leaves WindowStart at 0.
    return base, (start & 0xFFFF) | (1 << base)


def _save_view(access: XtensaAccess, base: int) -> None:
    for i in range(16):
        _window_write(access, base, i, access.read(f"a{i}"))


def _load_view(access: XtensaAccess, base: int) -> None:
    for i in range(16):
        access.write(f"a{i}", _window_read(access, base, i))


def xtensa_entry_fields(instruction: int) -> typing.Tuple[int, int]:
    """(as, frame size in bytes) of ENTRY ``instruction``, given as the
    little-endian integer of its three bytes.

    ENTRY sets the callee's register as to the caller's as less the frame
    size; as must be a0-a3, which the rotation leaves in place.
    """
    register = (instruction >> 8) & 0xF
    if register > 3:
        raise XtensaIllegalInstruction(f"ENTRY can't set a{register}")
    return register, ((instruction >> 12) & 0xFFF) * 8


def xtensa_window_entry(access: XtensaAccess, callinc: int) -> None:
    """Rotate the window forward by ``callinc``, as ENTRY does after a
    call4, call8 or call12, spilling any frame the new window overlaps.

    This doesn't allocate the callee's stack frame; ENTRY does that next.
    """
    base, start = _window_state(access)
    _save_view(access, base)
    new_base = (base + callinc) % _NUM_WINDOWS
    for distance in (1, 2, 3):
        # The farthest window from the running frame holds the oldest frame,
        # which must be spilled first: the next one's spill needs its stack
        # pointer.
        window = (new_base + distance) % _NUM_WINDOWS
        if window != base and (start >> window) & 1:
            start = _spill(access, start, window)
    start |= 1 << new_base
    access.write("windowbase", new_base)
    access.write("windowstart", start)
    _load_view(access, new_base)


def xtensa_window_return(access: XtensaAccess) -> None:
    """Rotate the window back to the caller, as RETW does, filling the
    caller's frame from the stack if it was spilled.

    The call increment is the top two bits of a0; RETW itself computes
    where it returns to.
    """
    base, start = _window_state(access)
    callinc = access.concrete(access.read("a0"), "a0") >> 30
    if callinc == 0:
        raise XtensaIllegalInstruction("retw from a function called with call0")
    callee_sp = access.read("a1")
    _save_view(access, base)
    start &= ~(1 << base)
    new_base = (base - callinc) % _NUM_WINDOWS
    if not (start >> new_base) & 1:
        _fill(access, new_base, callinc, callee_sp)
        start |= 1 << new_base
    access.write("windowbase", new_base)
    access.write("windowstart", start)
    _load_view(access, new_base)


def xtensa_instruction_length(first_byte: int) -> int:
    """The length of the instruction that starts with ``first_byte``: the
    Code Density option's narrow instructions are two bytes."""
    return 2 if 8 <= (first_byte & 0xF) <= 0xD else 3


def xtensa_is_loop_instruction(data: bytes) -> bool:
    """Whether ``data`` starts with LOOP, LOOPNEZ or LOOPGTZ."""
    return len(data) >= 2 and data[0] == 0x76 and (data[1] >> 4) in (8, 9, 10)


def xtensa_loop_back(
    access: XtensaAccess,
    pc: int,
    previous_end: int,
    previous_was_loop: bool,
    exception_mode: bool,
) -> typing.Optional[int]:
    """Where a zero-overhead loop sends execution after an instruction
    that fell through to ``pc``, or None if it doesn't.

    The Loop option goes back to LBEG, and counts LCOUNT down, when an
    instruction that ends at LEND falls through to it with LCOUNT not zero
    and PS.EXCM clear. A branch to LEND leaves the loop, as LOOPNEZ and
    LOOPGTZ do to skip it, even one to the very next instruction; so only
    call this for an instruction that fell through.

    Arguments:
        access: The emulator's state.
        pc: The next instruction's address.
        previous_end: Where the instruction that fell through ended.
        previous_was_loop: Whether that was LOOP, LOOPNEZ or LOOPGTZ, which
            set up a loop rather than end one.
        exception_mode: Whether PS.EXCM is set.
    """
    if previous_end != pc or previous_was_loop:
        return None
    if access.concrete(access.read("lend"), "LEND") != pc:
        return None
    count = access.concrete(access.read("lcount"), "LCOUNT")
    if count == 0 or exception_mode:
        return None
    access.write("lcount", count - 1)
    return access.concrete(access.read("lbeg"), "LBEG")


#: Where PS.CALLINC is: bits 17:16.
XTENSA_PS_CALLINC_SHIFT = 16


def xtensa_rsil(access: XtensaAccess, level: int) -> typing.Any:
    """RSIL: return PS, and set PS.INTLEVEL to ``level``."""
    if not access.has("ps"):
        raise XtensaIllegalInstruction("this core has no PS")
    old = access.read("ps")
    access.write("ps", (old & ~0xF & _M32) | (level & 0xF))
    return old


_UNNAMED_USER_REGISTERS = {"expstate": 230, "f64r_lo": 234, "f64r_hi": 235, "f64s": 236}


def xtensa_sleigh_register(name: str) -> str:
    """The name Ghidra's Xtensa language gives SmallWorld's register ``name``.

    Mostly SmallWorld's name in upper case.  Ghidra's language puts INTERRUPT
    at special register 225; 226, which it calls INTSET, is INTERRUPT when
    read.  The physical address registers live in its user registers 0-63,
    which no Xtensa SmallWorld supports has; and EXPSTATE, F64R_LO, F64R_HI
    and F64S, which it doesn't name, in its user registers 230 and 234-236.
    """
    if name == "interrupt":
        return "INTSET"
    if name in _UNNAMED_USER_REGISTERS:
        return f"user{_UNNAMED_USER_REGISTERS[name]}"
    if name in ("windowbase", "windowstart"):
        return "Window" + name[len("window") :].capitalize()
    if name.startswith("ar"):
        return f"user{name[2:]}"
    if name[0] in "abf" and name[1:].isdigit():
        return name
    return name.upper()


def xtensa_rsr_fields(instruction: int) -> typing.Tuple[int, int]:
    """(special register, at) of an RSR, WSR, XSR or WUR instruction, given
    as the little-endian integer of its three bytes."""
    return (instruction >> 8) & 0xFF, (instruction >> 4) & 0xF


def xtensa_rur_fields(instruction: int) -> typing.Tuple[int, int]:
    """(user register, ar) of an RUR instruction."""
    return (instruction >> 4) & 0xFF, (instruction >> 12) & 0xF


class Xtensa(PlatformDef):
    architecture = Architecture.XTENSA
    byteorder = Byteorder.LITTLE
    ghidra_language_id = "Xtensa:LE:32:default"

    #: The bits WSR, XSR and WUR keep in special and user registers narrower
    #: than 32 bits:
    #: the core's SAR, and for a processor model, the registers its
    #: configuration (Espressif's dynconfig library for it, in the toolchain)
    #: gives narrower widths.
    write_masks: typing.Dict[str, int] = {"sar": 0x3F}

    #: Special registers WSR writes to no effect, on a processor model:
    #: MMID, which only feeds a trace port (no register holds it, and RSR
    #: can't read it), and CONFIGID0, a hardwired ID.
    write_ignored: typing.FrozenSet[str] = frozenset()

    address_size = 4

    conditional_branch_mnemonics = {
        # Compare to zero and branch
        "beqz",
        "bnez",
        "bgez",
        "bltz",
        # Compare to immediate and branch
        "beqi",
        "bnei",
        "bgei",
        "blti",
        # Compare to unsigned immediate and branch
        "bgeui",
        "bltui",
        # Compare to register and branch
        "beq",
        "bne",
        "bge",
        "blt",
        # Compare to unsigned register and branch
        "bgeu",
        "bltu",
        # Bit test versus immediate and branch
        "bbci",
        "bbsi",
        # Bit test versus register and branch
        "bbc",
        "bbs",
        # Test against bitmask and branch
        "bany",
        "bnone",
        "ball",
        "bnall",
    }

    # Xtensa core has no comparison operations;
    # they're built into the branch instructions.
    compare_mnemonics = set()

    # NOTE: Capstone does not yet support xtensa
    # It looks like it's either planned, or present in a newer version than we use.
    capstone_arch = -1
    capstone_mode = -1

    pc_register = "pc"
    sp_register = "sp"

    # Special registers:
    # - a0 is the default link register
    # - a1 is the stack pointer
    general_purpose_registers = [f"a{i}" for i in range(2, 16)]

    registers = {
        # *** General Purpose Registers ***
        # a0 is also the default link register, but it doesn't get an alias
        "a0": RegisterDef(name="a0", size=4),
        # a1 is also the stack pointer
        "a1": RegisterDef(name="a1", size=4),
        "sp": RegisterAliasDef(name="sp", parent="a1", size=4, offset=0),
        "a2": RegisterDef(name="a2", size=4),
        "a3": RegisterDef(name="a3", size=4),
        "a4": RegisterDef(name="a4", size=4),
        "a5": RegisterDef(name="a5", size=4),
        "a6": RegisterDef(name="a6", size=4),
        "a7": RegisterDef(name="a7", size=4),
        "a8": RegisterDef(name="a8", size=4),
        "a9": RegisterDef(name="a9", size=4),
        "a10": RegisterDef(name="a10", size=4),
        "a11": RegisterDef(name="a11", size=4),
        "a12": RegisterDef(name="a12", size=4),
        "a13": RegisterDef(name="a13", size=4),
        "a14": RegisterDef(name="a14", size=4),
        "a15": RegisterDef(name="a15", size=4),
        # *** Program Counter ***
        "pc": RegisterDef(name="pc", size=4),
        # *** Shift Amount Register ***
        # This thing is actually 6 bits.
        "sar": RegisterDef(name="sar", size=4),
    }


class XtensaBE(Xtensa):
    """Big-endian Xtensa.

    Same register model as little-endian Xtensa -- register names don't depend
    on byte order -- so only the byte order and the Ghidra language differ.
    Capstone does not support Xtensa in either byte order (arch/mode -1).
    """

    byteorder = Byteorder.BIG
    ghidra_language_id = "Xtensa:BE:32:default"


class _XtensaProcessor(Xtensa):
    """An Xtensa processor model: a core configured with a known option set.

    Subclasses set the options and the configuration parameters, and get the
    registers those options define on top of the core's.
    """

    #: The ISA options this core is configured with.
    xtensa_options: typing.FrozenSet[XtensaOption] = frozenset({XtensaOption.CORE})

    #: The highest interrupt level, the number of timers, and the number of
    #: instruction and data breakpoints.
    interrupt_levels = 1
    timers = 0
    debug_pairs = 0

    #: Registers the core has beyond its options', as its configuration
    #: (Espressif's, in the toolchain) lists them.
    extra_registers: typing.Tuple[str, ...] = ()

    #: CONFIGID0 and CONFIGID1, the core's hardwired configuration IDs, as
    #: Espressif's core-isa.h gives them (XCHAL_HW_CONFIGID0 and 1).
    config_ids = (0, 0)

    write_ignored = frozenset({"mmid", "configid0"})

    #: The interrupts INTSET can raise, the software ones; and those INTCLEAR
    #: can clear, the software, edge-triggered and write-error ones; as
    #: Espressif's core-isa.h (XCHAL_INTTYPE_MASK_*) gives the core's types.
    software_interrupts = 0
    clearable_interrupts = 0

    #: The option-defined registers, in declaration order.
    option_registers: typing.Tuple[str, ...] = ()

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        names: typing.List[str] = []
        for option in XtensaOption:
            if option in cls.xtensa_options:
                names.extend(
                    xtensa_option_registers(
                        option, cls.interrupt_levels, cls.timers, cls.debug_pairs
                    )
                )
        names.extend(cls.extra_registers)
        cls.option_registers = tuple(names)
        cls.registers = {
            **Xtensa.registers,
            **{
                name: RegisterDef(name=name, size=_REGISTER_SIZES.get(name, 4))
                for name in names
            },
        }


class XtensaESP8266(_XtensaProcessor):
    """The Espressif ESP8266's Tensilica L106 core (call0 ABI)."""

    architecture = Architecture.XTENSA_ESP8266
    xtensa_options = ESP8266_OPTIONS
    interrupt_levels = 3
    timers = 1
    debug_pairs = 1
    software_interrupts = 0x00000080
    clearable_interrupts = 0x00003F80
    # ESP8266_RTOS_SDK's core-isa.h, core "lx106".
    config_ids = (0xC28CDAFA, 0x1082B6F6)
    # PS and EPSn have no window fields: INTLEVEL, EXCM and UM.
    write_masks = {
        "sar": 0x3F,
        "ps": 0x3F,
        "eps2": 0x3F,
        "eps3": 0x3F,
        "exccause": 0x3F,
        "vecbase": 0xFFFFFF80,
        "litbase": 0xFFFFF001,
        "intenable": 0x7FFF,
        "dbreakc0": 0xC000003F,
        "ibreakenable": 0x1,
        "icountlevel": 0xF,
    }


class XtensaESP32(_XtensaProcessor):
    """The Espressif ESP32's Tensilica LX6 cores (windowed ABI)."""

    architecture = Architecture.XTENSA_ESP32
    xtensa_options = ESP32_OPTIONS
    interrupt_levels = 7
    timers = 3
    debug_pairs = 2
    software_interrupts = 0x20000080
    clearable_interrupts = 0x70400480
    # ESP-IDF's core-isa.h, core "esp32_v3_49_prod".
    config_ids = (0xC2BCFFFE, 0x1CC5FE96)
    # A 32-bit user register Espressif's core adds, which LLVM doesn't know.
    extra_registers = ("expstate",)
    # PS and EPSn: WOE, CALLINC, OWB, UM, EXCM and INTLEVEL.
    write_masks = {
        "sar": 0x3F,
        "ps": 0x70F3F,
        **{f"eps{level}": 0x70F3F for level in range(2, 8)},
        "exccause": 0x3F,
        "vecbase": 0xFFFFFC00,
        "windowbase": 0xF,
        "windowstart": 0xFFFF,
        "dbreakc0": 0xC000003F,
        "dbreakc1": 0xC000003F,
        "ibreakenable": 0x3,
        "icountlevel": 0xF,
        "cpenable": 0xFF,
        "atomctl": 0x3F,
        # FCR: RoundMode and the five exception enables; FSR: the five flags.
        "fcr": 0x7F,
        "fsr": 0xF80,
        # One bit, which the configuration doesn't name. The core has no
        # caches, so none of MEMCTL's cache fields, but a loop buffer, whose
        # enable is MEMCTL's bit 0 (QEMU's MEMCTL_IL0EN).
        "memctl": 0x1,
    }

    conditional_branch_mnemonics = Xtensa.conditional_branch_mnemonics | {
        # Boolean option
        "bt",
        "bf",
        # Loop option: skip the loop when the count is zero
        "loopnez",
        "loopgtz",
    }
