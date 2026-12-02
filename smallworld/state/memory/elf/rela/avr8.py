from ..... import platforms
from .....exceptions import ConfigurationError
from ..structs import ElfRela
from .rela import ElfRelocator

# AVR relocation types, from binutils' include/elf/avr.h.
#
# ABI shorthand used in the comments below:
#   A: addend
#   P: address of the relocation itself (ElfRela.offset is absolute)
#   S: resolved symbol value
#
# Code addresses are byte addresses, as SmallWorld's are; the "PM" (program
# memory) relocations and CALL store them as word addresses.  Data addresses
# carry GNU's 0x800000 data-space offset, which an 8- or 16-bit field drops.
R_AVR_NONE = 0  # No-op.
R_AVR_32 = 1  # Write S + A as a 32-bit value.
R_AVR_7_PCREL = 2  # (S + A - P - 2) / 2 into a branch's 7-bit field.
R_AVR_13_PCREL = 3  # (S + A - P - 2) / 2 into rjmp or rcall's 12-bit field.
R_AVR_16 = 4  # Write S + A as a 16-bit value.
R_AVR_16_PM = 5  # Write (S + A) / 2 as a 16-bit value.
R_AVR_LO8_LDI = 6  # Byte 0 of S + A into ldi's immediate.
R_AVR_HI8_LDI = 7  # Byte 1 of S + A into ldi's immediate.
R_AVR_HH8_LDI = 8  # Byte 2 of S + A into ldi's immediate.
R_AVR_LO8_LDI_NEG = 9  # As R_AVR_LO8_LDI, of -(S + A).
R_AVR_HI8_LDI_NEG = 10  # As R_AVR_HI8_LDI, of -(S + A).
R_AVR_HH8_LDI_NEG = 11  # As R_AVR_HH8_LDI, of -(S + A).
R_AVR_LO8_LDI_PM = 12  # Byte 0 of (S + A) / 2 into ldi's immediate.
R_AVR_HI8_LDI_PM = 13  # Byte 1 of (S + A) / 2 into ldi's immediate.
R_AVR_HH8_LDI_PM = 14  # Byte 2 of (S + A) / 2 into ldi's immediate.
R_AVR_LO8_LDI_PM_NEG = 15  # As R_AVR_LO8_LDI_PM, of -(S + A) / 2.
R_AVR_HI8_LDI_PM_NEG = 16  # As R_AVR_HI8_LDI_PM, of -(S + A) / 2.
R_AVR_HH8_LDI_PM_NEG = 17  # As R_AVR_HH8_LDI_PM, of -(S + A) / 2.
R_AVR_CALL = 18  # (S + A) / 2 into call or jmp's 22-bit field.
R_AVR_LDI = 19  # S + A, -128 to 255, into ldi's immediate.
R_AVR_6 = 20  # S + A, 0 to 63, into ldd or std's displacement.
R_AVR_6_ADIW = 21  # S + A, 0 to 63, into adiw or sbiw's immediate.
R_AVR_MS8_LDI = 22  # Byte 3 of S + A into ldi's immediate.
R_AVR_MS8_LDI_NEG = 23  # As R_AVR_MS8_LDI, of -(S + A).
R_AVR_LO8_LDI_GS = 24  # As R_AVR_LO8_LDI_PM, through a stub if need be.
R_AVR_HI8_LDI_GS = 25  # As R_AVR_HI8_LDI_PM, through a stub if need be.
R_AVR_8 = 26  # Write S + A, -256 to 255, as an 8-bit value.
R_AVR_8_LO8 = 27  # Write byte 0 of S + A.
R_AVR_8_HI8 = 28  # Write byte 1 of S + A.
R_AVR_8_HLO8 = 29  # Write byte 2 of S + A.
R_AVR_DIFF8 = 30  # Linker relaxation's record of a difference; the
R_AVR_DIFF16 = 31  # assembler has already written the difference, which
R_AVR_DIFF32 = 32  # holds while nothing is relaxed.
R_AVR_LDS_STS_16 = 33  # AVRtiny's lds and sts.
R_AVR_PORT6 = 34  # S + A, 0 to 63, into in or out's I/O address.
R_AVR_PORT5 = 35  # S + A, 0 to 31, into sbi, cbi, sbic or sbis's I/O address.
R_AVR_32_PCREL = 36  # Write S + A - P as a 32-bit value.
R_AVR_NUM = 37  # This and higher aren't valid

_NAMES = {
    value: name
    for name, value in globals().items()
    if name.startswith("R_AVR_") and name != "R_AVR_NUM"
}


class AVR8ElfRelocator(ElfRelocator):
    supported_platforms = frozenset(
        {platforms.Platform(platforms.Architecture.AVR8, platforms.Byteorder.LITTLE)}
    )

    def _pack(self, val: int, size: int) -> bytes:
        return (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little")

    def _name(self, rela: ElfRela) -> str:
        return _NAMES.get(rela.type, str(rela.type))

    def _word(self, rela: ElfRela, value: int) -> int:
        if value % 2 != 0:
            raise ConfigurationError(
                f"{self._name(rela)} for {rela.symbol.name} is odd: {value:#x}"
            )
        return value // 2

    def _fit(self, rela: ElfRela, value: int, bits: int) -> int:
        # An unsigned field, which the value must fit.
        return self._range(rela, value, 0, (1 << bits) - 1)

    def _range(self, rela: ElfRela, value: int, low: int, high: int) -> int:
        # The value, as the signed 32-bit number GNU's linker takes it,
        # which must lie in [low, high], as GNU's linker checks.
        signed = ((value + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)
        if signed < low or signed > high:
            raise ConfigurationError(
                f"{self._name(rela)} for {rela.symbol.name} out of range: {value:#x}"
            )
        return signed

    def _insn(self, elf, rela: ElfRela, mask: int, bits: int) -> bytes:
        # Replace the bits `mask` selects in the instruction with `bits`.
        insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
        return self._pack((insn & ~mask) | bits, 2)

    def _ldi(self, elf, rela: ElfRela, byte: int) -> bytes:
        # ldi Rd, K: K's high nibble in bits 8-11 and its low nibble in 0-3.
        insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
        insn = (insn & 0xF0F0) | ((byte & 0xF0) << 4) | (byte & 0x0F)
        return self._pack(insn, 2)

    def _pcrel(self, rela: ElfRela, value: int, bits: int) -> int:
        disp = self._word(rela, value - rela.offset - 2)
        if disp < -(1 << (bits - 1)) or disp >= 1 << (bits - 1):
            raise ConfigurationError(
                f"{self._name(rela)} for {rela.symbol.name} out of range: {disp:#x}"
            )
        return disp & ((1 << bits) - 1)

    def _compute_value(self, rela: ElfRela, elf):
        if rela.type == R_AVR_NONE:
            return b""

        if not rela.is_rela:
            # GNU as always writes RELA relocations for the AVR.
            raise ConfigurationError(
                f"REL relocation for {rela.symbol.name} not supported: {rela.type}"
            )

        value = rela.symbol.value + rela.symbol.baseaddr + rela.addend

        neg = (-value) & 0xFFFFFFFF
        if rela.type == R_AVR_32:
            return self._pack(value, 4)
        elif rela.type == R_AVR_32_PCREL:
            return self._pack(value - rela.offset, 4)
        elif rela.type == R_AVR_16:
            return self._pack(value, 2)
        elif rela.type == R_AVR_8:
            return self._pack(self._range(rela, value, -0x100, 0xFF), 1)
        elif rela.type == R_AVR_8_LO8:
            return self._pack(value, 1)
        elif rela.type == R_AVR_8_HI8:
            return self._pack(value >> 8, 1)
        elif rela.type == R_AVR_8_HLO8:
            return self._pack(value >> 16, 1)
        elif rela.type == R_AVR_16_PM:
            return self._pack(self._word(rela, value), 2)
        elif rela.type in (R_AVR_DIFF8, R_AVR_DIFF16, R_AVR_DIFF32):
            # The assembler wrote the difference; leave it.
            return b""
        elif rela.type == R_AVR_LDI:
            return self._ldi(elf, rela, self._range(rela, value, -0x80, 0xFF))
        elif rela.type in (R_AVR_LO8_LDI, R_AVR_HI8_LDI, R_AVR_HH8_LDI, R_AVR_MS8_LDI):
            shift = {
                R_AVR_LO8_LDI: 0,
                R_AVR_HI8_LDI: 8,
                R_AVR_HH8_LDI: 16,
                R_AVR_MS8_LDI: 24,
            }[rela.type]
            return self._ldi(elf, rela, value >> shift)
        elif rela.type in (
            R_AVR_LO8_LDI_NEG,
            R_AVR_HI8_LDI_NEG,
            R_AVR_HH8_LDI_NEG,
            R_AVR_MS8_LDI_NEG,
        ):
            shift = {
                R_AVR_LO8_LDI_NEG: 0,
                R_AVR_HI8_LDI_NEG: 8,
                R_AVR_HH8_LDI_NEG: 16,
                R_AVR_MS8_LDI_NEG: 24,
            }[rela.type]
            return self._ldi(elf, rela, neg >> shift)
        elif rela.type in (R_AVR_LO8_LDI_PM, R_AVR_LO8_LDI_GS):
            return self._ldi(elf, rela, self._word(rela, value))
        elif rela.type in (R_AVR_HI8_LDI_PM, R_AVR_HI8_LDI_GS):
            return self._ldi(elf, rela, self._word(rela, value) >> 8)
        elif rela.type == R_AVR_HH8_LDI_PM:
            return self._ldi(elf, rela, self._word(rela, value) >> 16)
        elif rela.type in (
            R_AVR_LO8_LDI_PM_NEG,
            R_AVR_HI8_LDI_PM_NEG,
            R_AVR_HH8_LDI_PM_NEG,
        ):
            shift = {
                R_AVR_LO8_LDI_PM_NEG: 0,
                R_AVR_HI8_LDI_PM_NEG: 8,
                R_AVR_HH8_LDI_PM_NEG: 16,
            }[rela.type]
            return self._ldi(elf, rela, (-self._word(rela, value)) >> shift)
        elif rela.type == R_AVR_6:
            # ldd/std Rd, Y+q: q5 in bit 13, q4:3 in bits 11:10, q2:0 in 2:0.
            q = self._fit(rela, value, 6)
            return self._insn(
                elf, rela, 0x2C07, ((q & 0x20) << 8) | ((q & 0x18) << 7) | (q & 0x07)
            )
        elif rela.type == R_AVR_6_ADIW:
            # adiw/sbiw: K5:4 in bits 7:6, K3:0 in bits 3:0.
            k = self._fit(rela, value, 6)
            return self._insn(elf, rela, 0x00CF, ((k & 0x30) << 2) | (k & 0x0F))
        elif rela.type == R_AVR_PORT6:
            # in/out: A5:4 in bits 10:9, A3:0 in bits 3:0.
            a = self._fit(rela, value, 6)
            return self._insn(elf, rela, 0x060F, ((a & 0x30) << 5) | (a & 0x0F))
        elif rela.type == R_AVR_PORT5:
            # sbi/cbi/sbic/sbis: A4:0 in bits 7:3.
            a = self._fit(rela, value, 5)
            return self._insn(elf, rela, 0x00F8, a << 3)
        elif rela.type == R_AVR_7_PCREL:
            disp = self._pcrel(rela, value, 7)
            insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
            return self._pack((insn & ~0x03F8) | (disp << 3), 2)
        elif rela.type == R_AVR_13_PCREL:
            disp = self._pcrel(rela, value, 12)
            insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
            return self._pack((insn & 0xF000) | disp, 2)
        elif rela.type == R_AVR_CALL:
            # The target's top six bits sit in the first word, with the
            # opcode; its low 16 bits make the second.
            target = self._word(rela, value)
            insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
            insn = (insn & ~0x01F1) | ((target >> 13) & 0x01F0) | ((target >> 16) & 1)
            return self._pack(insn, 2) + self._pack(target, 2)
        elif rela.type >= 0 and rela.type < R_AVR_NUM:
            # R_AVR_LDS_STS_16: AVRtiny, which the loader refuses.
            raise ConfigurationError(
                f"Valid, but unsupported relocation for {rela.symbol.name}: "
                f"{self._name(rela)}"
            )
        else:
            raise ConfigurationError(
                f"Invalid relocation type for {rela.symbol.name}: {rela.type}"
            )
