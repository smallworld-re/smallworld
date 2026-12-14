from ..... import platforms
from .....exceptions import ConfigurationError
from ..structs import ElfRela
from .rela import ElfRelocator

# Xtensa ELF support in SmallWorld currently models no processor-specific
# relocation formulas here. This relocator is an explicit fail-fast so a harness
# author sees the unsupported relocation rather than silently receiving a wrong
# value.


class XtensaElfRelocator(ElfRelocator):
    supported_platforms = frozenset(
        platforms.Platform(architecture, platforms.Byteorder.LITTLE)
        for architecture in (
            platforms.Architecture.XTENSA,
            platforms.Architecture.XTENSA_ESP8266,
            platforms.Architecture.XTENSA_ESP32,
        )
    )

    def _compute_value(self, rela: ElfRela, elf):
        # Xtensa doesn't have a dynamic linker.
        raise ConfigurationError(
            f"Unknown relocation type for {rela.symbol.name}: {rela.type}"
        )
