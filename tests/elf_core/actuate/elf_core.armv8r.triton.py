import logging
import pathlib

import smallworld

# Set up logging and hinting
smallworld.logging.setup_logging(level=logging.INFO)

# Define the platform
platform = smallworld.platforms.Platform(
    smallworld.platforms.Architecture.ARM_V8R, smallworld.platforms.Byteorder.LITTLE
)

# Create a machine
machine = smallworld.state.Machine()

# Create a CPU
cpu = smallworld.state.cpus.CPU.for_platform(platform)
machine.add(cpu)

# Load and add core file into the state
filepath = pathlib.Path(__file__).resolve()
filename = (
    filepath.name.replace(".py", ".elf.core")
    .replace(".angr", "")
    .replace(".panda", "")
    .replace(".triton", "")
)
filename = (filepath.parent.parent / filename).as_posix()
with open(filename, "rb") as f:
    code = smallworld.state.memory.code.Executable.from_elf_core(f, platform=platform)
    machine.add(code)
    code.populate_cpu(cpu)

# Load the original binary so we can copy .text
# qemu-user zeroes out executable segments on non-amd64 targets.
# No clue why, but I know how to fix it.
origname = filename.replace(".core", "")
with open(origname, "rb") as f:
    orig = smallworld.state.memory.code.Executable.from_elf(
        f, platform=platform, address=code.address
    )

# Copy the original binary's executable segments, which the core leaves out.
# The core file reserves space before the true load address for its metadata,
# so the program sits some whole pages above `orig`. pc is in the program's
# code, within a page of its start, which says how many.
code_segments = [
    (orig.address + offset, segment)
    for offset, segment in sorted(orig.items())
    if orig.bounds.contains_value(orig.address + offset)
]
load_offset = (cpu.pc.get() - code_segments[0][0]) & ~0xFFF
for start, segment in code_segments:
    code.write_bytes(start + load_offset, segment.get_content())

# Replace the instruction bytes at pc with a nop
nop = b"\x00\x00\xa0\xe1"
code.write_bytes(cpu.pc.get(), nop)

# Set up a puts handler
# puts address recovered from manual RE
puts_addr = (cpu.pc.get() & 0xFFFFFFFFFFFFF000) | 0x454
puts = smallworld.state.models.Model.lookup(
    "puts", platform, smallworld.platforms.ABI.SYSTEMV, puts_addr
)
machine.add(puts)

# Add an exit point
machine.add_exit_point(cpu.pc.get() + 0x1C)

# Emulate
emulator = smallworld.emulators.TritonEmulator(platform)
# Extracting the full machine state is slow and unnecessary here.
machine.apply(emulator)
emulator.run()
