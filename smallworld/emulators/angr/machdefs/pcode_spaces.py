import typing

from .machdef import PcodeEngine


class FlatSpacesPcodeEngine(PcodeEngine):
    """angr's p-code engine, with a Harvard machine's address spaces on a flat map.

    angr's p-code engine knows one memory space, named "ram" or "mem".  A
    Harvard machine such as the 8051 or the AVR keeps code and data in
    separate SLEIGH spaces; this engine moves every access in one of them to
    that space's place in SmallWorld's flat map, the same map the Ghidra
    backend uses (`GhidraMachineDef.address_spaces`).  Two spaces listed with
    the same flat range share its bytes, as the AVR's byte-addressed
    ``codebyte`` and word-addressed ``code`` do.

    Subclasses set :attr:`address_spaces`, and may set :attr:`space_units`,
    :attr:`register_memory` and :attr:`flat_bits`.
    """

    #: The address spaces on the flat map, as (SLEIGH space name, flat base
    #: address, size).
    address_spaces: typing.Tuple[typing.Tuple[str, int, int], ...] = ()

    #: The addressable unit of each space whose unit is not a byte, as
    #: {space name: bytes}.  A LOAD or STORE address counts units: the AVR's
    #: ``code`` is addressed in 2-byte words.  A varnode's offset counts bytes.
    space_units: typing.Mapping[str, int] = {}

    #: Flat ranges, as (start, end), of memory the language uses as
    #: registers, as the AVR maps r0-r31 into data memory.  An instruction's
    #: register operands there are not memory accesses: no memory hook sees
    #: them.  A load or store through a pointer that reaches them is.  The
    #: machine definition maps them, in `initialize_state`.
    register_memory: typing.Tuple[typing.Tuple[int, int], ...] = ()

    #: The width of a flat address; the flat map usually runs past the
    #: machine's own pointers.
    flat_bits: int = 32

    def _space_base(self, name: str) -> typing.Optional[int]:
        for space, base, _ in self.address_spaces:
            if space == name:
                return base
        return None

    def _flat_address(self, space_name: str, offset, units: int = 1):
        """The flat address of a byte offset, or of a count of `units`, into a
        space."""
        base = self._space_base(space_name)
        assert base is not None, space_name
        if isinstance(offset, int):
            return base + offset * units
        offset = offset.zero_extend(self.flat_bits - offset.size())
        return offset * units + base if units != 1 else offset + base

    def _is_register_memory(self, address: int, size: int) -> bool:
        return any(
            start <= address and address + size <= end
            for start, end in self.register_memory
        )

    def _note_flat_write(self, space_name: str, offset, size: int, address) -> None:
        """Called after each write to a space on the flat map, by a varnode
        or a STORE, for a machine that keeps state derived from memory.

        Arguments:
            space_name: The SLEIGH space written.
            offset: The byte offset into it written, which may be symbolic.
            size: The number of bytes written.
            address: The flat address written, which may be symbolic.
        """
        pass

    def _redirect_store(self, space_name: str, address, data) -> bool:
        """Perform a STORE some other way, as the hardware does, and whether
        it did; the engine then skips it.  Most machines never redirect one.
        """
        return False

    def _set_value(self, varnode, value) -> None:
        if self._space_base(varnode.space.name) is None:
            return super()._set_value(varnode, value)
        value = self._adjust_value_size(varnode.size * 8, value)
        address = self._flat_address(varnode.space.name, varnode.offset)
        if self._is_register_memory(address, varnode.size):
            self.state.memory.store(
                address,
                value,
                endness=self.project.arch.memory_endness,
                inspect=False,
                disable_actions=True,
            )
        else:
            self.state.memory.store(
                address, value, endness=self.project.arch.memory_endness
            )
        self._note_flat_write(varnode.space.name, varnode.offset, varnode.size, address)

    def _get_value(self, varnode):
        if self._space_base(varnode.space.name) is None:
            return super()._get_value(varnode)
        address = self._flat_address(varnode.space.name, varnode.offset)
        if self._is_register_memory(address, varnode.size):
            return self.state.memory.load(
                address,
                size=varnode.size,
                endness=self.project.arch.memory_endness,
                inspect=False,
                disable_actions=True,
            )
        return self.state.memory.load(
            address, size=varnode.size, endness=self.project.arch.memory_endness
        )

    def _execute_load(self) -> None:
        op = self._current_op
        assert op is not None
        space = op.inputs[0].getSpaceFromConst()
        if self._space_base(space.name) is None:
            return super()._execute_load()
        offset = self._get_value(op.inputs[1])
        out = op.output
        assert out is not None
        res = self.state.memory.load(
            self._flat_address(space.name, offset, self.space_units.get(space.name, 1)),
            out.size,
            endness=self.project.arch.memory_endness,
        )
        self._set_value(out, res)

    def _execute_store(self) -> None:
        op = self._current_op
        assert op is not None
        space = op.inputs[0].getSpaceFromConst()
        if self._space_base(space.name) is None:
            return super()._execute_store()
        units = self.space_units.get(space.name, 1)
        offset = self._get_value(op.inputs[1])
        data = self._get_value(op.inputs[2])
        address = self._flat_address(space.name, offset, units)
        if self._redirect_store(space.name, address, data):
            return
        self.state.memory.store(
            address,
            data,
            endness=self.project.arch.memory_endness,
        )
        self._note_flat_write(space.name, offset * units, op.inputs[2].size, address)


__all__ = ["FlatSpacesPcodeEngine"]
