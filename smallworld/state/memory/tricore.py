from ... import platforms
from ...platforms.defs.tricore import tricore_csa_address
from .. import state
from . import memory

__all__ = ["TriCoreContextSaveArea"]


class TriCoreContextSaveArea(memory.Memory):
    """A TriCore context save area (CSA), set up as a free list.

    TriCore's ``call`` saves the caller's upper context (PCXI, PSW, a10-a15
    and d8-d15) to a 64-byte CSA block taken from the free list that FCX
    heads, and ``ret`` restores it and returns the block. Traps and
    interrupts save to the same list. Code that calls functions needs this
    set up, the way a TriCore startup routine would: with FCX zero, the
    first ``call`` takes a free-context-list underflow trap.

    The first word of each block links to the next block; the last block's
    link is zero. ``lcx`` names the block whose use raises the
    free-context-list depletion trap, leaving ``reserve`` blocks after it
    for the trap handler.

    Add this to the machine, and point the CPU at it with
    :meth:`set_registers`.

    Arguments:
        address: The start address; it must be 64-byte aligned.
        size: The size in bytes; it must be a multiple of 64.
        reserve: The number of blocks after the one ``lcx`` names.
    """

    BLOCK_SIZE = 64

    platform = platforms.Platform(
        platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
    )

    def __init__(self, address: int, size: int, reserve: int = 2, *args, **kwargs):
        if address % self.BLOCK_SIZE or size % self.BLOCK_SIZE:
            raise ValueError(
                f"CSA at {address:#x} of size {size:#x} is not in whole "
                f"{self.BLOCK_SIZE}-byte blocks"
            )
        blocks = size // self.BLOCK_SIZE
        if blocks <= reserve:
            raise ValueError(f"CSA of {blocks} blocks has no room past {reserve}")
        for block in (address, address + size - self.BLOCK_SIZE):
            # Raises if a block is outside the addresses a link can name.
            self.link(block)

        super().__init__(address, size, *args, **kwargs)
        self.reserve = reserve

        for i in range(blocks):
            nxt = 0 if i == blocks - 1 else self.link(self._block(i + 1))
            self[i * self.BLOCK_SIZE] = state.IntegerValue(
                nxt, 4, f"CSA block {i} link", self.platform.byteorder
            )

    def _block(self, index: int) -> int:
        return self.address + index * self.BLOCK_SIZE

    @classmethod
    def link(cls, address: int) -> int:
        """The link word that names the CSA block at ``address``.

        A link holds address bits 31:28 in bits 19:16 and address bits 21:6
        in bits 15:0, so a block's address must have bits 27:22 and 5:0 clear.
        """
        if address & 0x0FC0003F:
            raise ValueError(f"No CSA link can name the block at {address:#x}")
        return ((address >> 12) & 0xF0000) | ((address >> 6) & 0xFFFF)

    @staticmethod
    def address_of(link: int) -> int:
        """The address of the CSA block that ``link`` names."""
        return tricore_csa_address(link)

    @property
    def fcx(self) -> int:
        """The link to the first free block, for FCX."""
        return self.link(self.address)

    @property
    def lcx(self) -> int:
        """The link to the block that raises the depletion trap, for LCX."""
        blocks = self.size // self.BLOCK_SIZE
        return self.link(self._block(blocks - 1 - self.reserve))

    def set_registers(self, cpu) -> None:
        """Point ``cpu``'s FCX and LCX at this CSA, with no saved context.

        This also sets ICR to its reset value, zero: a context save records
        ICR's priority and interrupt enable in PCXI, and angr would otherwise
        take them as unconstrained, so that the links a context restore
        returns to FCX read as symbolic.
        """
        cpu.fcx.set(self.fcx)
        cpu.lcx.set(self.lcx)
        cpu.pcxi.set(0)
        cpu.icr.set(0)
