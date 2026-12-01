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
R_AVR_LO8_LDI = 6  # Low byte of S + A into ldi's immediate.
R_AVR_HI8_LDI = 7  # Second byte of S + A into ldi's immediate.
R_AVR_LO8_LDI_PM = 12  # Low byte of (S + A) / 2 into ldi's immediate.
R_AVR_HI8_LDI_PM = 13  # Second byte of (S + A) / 2 into ldi's immediate.
R_AVR_CALL = 18  # (S + A) / 2 into call or jmp's 22-bit field.
R_AVR_LO8_LDI_GS = 24  # As R_AVR_LO8_LDI_PM, through a stub if need be.
R_AVR_HI8_LDI_GS = 25  # As R_AVR_HI8_LDI_PM, through a stub if need be.
R_AVR_8 = 26  # Write S + A as an 8-bit value.
R_AVR_NUM = 37  # This and higher aren't valid


class AVR8ElfRelocator(ElfRelocator):
    supported_platforms = frozenset(
        {platforms.Platform(platforms.Architecture.AVR8, platforms.Byteorder.LITTLE)}
    )

    def _pack(self, val: int, size: int) -> bytes:
        return (val & ((1 << (size * 8)) - 1)).to_bytes(size, "little")

    def _word(self, rela: ElfRela, value: int) -> int:
        if value % 2 != 0:
            raise ConfigurationError(
                f"Relocation {rela.type} for {rela.symbol.name} is odd: {value:#x}"
            )
        return value // 2

    def _ldi(self, elf, rela: ElfRela, byte: int) -> bytes:
        # ldi Rd, K: K's high nibble in bits 8-11 and its low nibble in 0-3.
        insn = elf.read_int(rela.offset, 2, platforms.Byteorder.LITTLE)
        insn = (insn & 0xF0F0) | ((byte & 0xF0) << 4) | (byte & 0x0F)
        return self._pack(insn, 2)

    def _pcrel(self, rela: ElfRela, value: int, bits: int) -> int:
        disp = self._word(rela, value - rela.offset - 2)
        if disp < -(1 << (bits - 1)) or disp >= 1 << (bits - 1):
            raise ConfigurationError(
                f"Relocation {rela.type} for {rela.symbol.name} out of range: {disp:#x}"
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

        if rela.type == R_AVR_32:
            return self._pack(value, 4)
        elif rela.type == R_AVR_16:
            return self._pack(value, 2)
        elif rela.type == R_AVR_8:
            return self._pack(value, 1)
        elif rela.type == R_AVR_16_PM:
            return self._pack(self._word(rela, value), 2)
        elif rela.type == R_AVR_LO8_LDI:
            return self._ldi(elf, rela, value)
        elif rela.type == R_AVR_HI8_LDI:
            return self._ldi(elf, rela, value >> 8)
        elif rela.type in (R_AVR_LO8_LDI_PM, R_AVR_LO8_LDI_GS):
            return self._ldi(elf, rela, self._word(rela, value))
        elif rela.type in (R_AVR_HI8_LDI_PM, R_AVR_HI8_LDI_GS):
            return self._ldi(elf, rela, self._word(rela, value) >> 8)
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
            raise ConfigurationError(
                f"Valid, but unsupported relocation for {rela.symbol.name}: {rela.type}"
            )
        else:
            raise ConfigurationError(
                f"Invalid relocation type for {rela.symbol.name}: {rela.type}"
            )
