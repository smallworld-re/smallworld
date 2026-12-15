import contextlib
import copy
import ctypes
import functools
import importlib.util
import io
import json
import logging
import math
import os
import pathlib
import pickle
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import types
import typing
import unittest
import zlib
from types import SimpleNamespace
from unittest import mock

import capstone
import claripy
import lief
import unicorn
from abi.test import (  # noqa: F401 - registers the TestCases
    ABIArgumentReturnQueryTests,
    ABIEnumAndFeatureTests,
    ABIImportGraphTests,
    ABIMaskValidationTests,
    ABIPreservationQueryTests,
    ABIRecordIdentityTests,
    ABIRegistryLoaderTests,
    ABIResolveTests,
    ABISpecialRegisterQueryTests,
    ABIValidationTests,
    PlatformDefForPlatformTests,
)
from harness.coverage import wrap_python_command
from harness.framework import (
    CaseRunner,
    CaseSpec,
    DetailedCalledProcessError,
    load_case_timings,
    managed_output_logger,
    run_cases,
    stable_shards,
    summaries_json,
)
from harness.scenarios import fuzz as fuzz_scenario
from harness.scenarios import static_buf as static_buf_scenario
from ihex.test import (  # noqa: F401 - registers the TestCases
    AsxxxxMapTests,
    IHexLoaderTests,
    MCS51XpageSfrTests,
)
from mcs51_interrupts.test import (  # noqa: F401 - registers the TestCases
    C8051F33xInterruptTests,
    EFM8BB2FlashTests,
    EFM8BB2InterruptTests,
    EFM8BB2SFRPagingTests,
    MCS51DeviceTests,
    MCS51FlashTests,
    MCS51InterruptChoiceTests,
    MCS51InterruptServiceTests,
    MCS51RaiseInterruptTests,
    MCS51SFRPagingTests,
    MCS51StackTests,
    MCS51StackWrapTests,
)
from pcode_use_def.test import (  # noqa: F401 - registers the TestCases
    AddressMaskingTests,
    AddressOnlyReadsCapstoneFallbackTests,
    AddressRoleTests,
    DecodeStateTests,
    GetCmpInfoDegradationTests,
    GhidraMachdefRegisterAliasTests,
    InstructionFetchesTests,
    InstructionUseDefTests,
    MemoryOperandIdentityTests,
    PcodeAnalysisRobustnessTests,
    PcodeNamingTests,
    PcodeUseDefDegradationTests,
    SegmentAddressTests,
    ThumbUseDefBackendTests,
    UseDefBackendSelectionTests,
    UseDefCorpusTests,
)

from smallworld import emulators, exceptions, helpers, hinting, platforms, state, utils
from smallworld.analyses import trace_execution
from smallworld.analyses.colorizer_read_write import (
    ColorizerReadWrite,
    MemLvalDvKey,
    MemoryLvalInfo,
    RegDvKey,
    RegisterInfo,
    WRGraph,
    WriteInfo,
    dvk_info_match,
)
from smallworld.analyses.colorizer_summary import ColorizerSummary
from smallworld.analyses.crash_triage.printer import CrashTriagePrinter
from smallworld.analyses.field_detection import field_analysis
from smallworld.analyses.field_detection.hints import UnknownFieldHint
from smallworld.analyses.field_detection.malloc import MallocModel
from smallworld.analyses.trace_execution_types import CmpEntry, TraceElement, TraceRes
from smallworld.analyses.unstable.pointer_finder import PointerFinder
from smallworld.arch import amd64_arch
from smallworld.emulators.angr.exceptions import PathTerminationSignal
from smallworld.emulators.angr.replacement import MemoizingReplacementSolver
from smallworld.emulators.hookable import (
    QMemoryReadHookable,
    QMemoryWriteHookable,
    check_hookable_range,
    ranges_overlap,
)
from smallworld.emulators.unicorn.machdefs import ppc as ppc_machdefs
from smallworld.emulators.unicorn.machdefs.ppc import PPC64MachineDef, PPCMachineDef
from smallworld.exceptions import UnsupportedModelError
from smallworld.extern.ctypes import TypedPointer, create_typed_pointer
from smallworld.hinting import (
    DynamicMemoryValueHint,
    DynamicRegisterValueHint,
    MemoryUnavailableHint,
    MemoryUnavailableSummaryHint,
)
from smallworld.hinting.hints import (
    MemoryPointerHint,
    MemoryPointsToHint,
    PointerHint,
    RegisterPointerHint,
    TraceExecutionHint,
)
from smallworld.instructions import (
    Instruction,
    RegisterOperand,
    x86RealModeInstruction,
    x86RealModeMemoryReferenceOperand,
)
from smallworld.instructions.bsid import BSIDMemoryReferenceOperand
from smallworld.state.memory.code import Executable
from smallworld.state.memory.elf import ElfExecutable
from smallworld.state.memory.elf.coredump.coredump import ElfCoreFile
from smallworld.state.memory.elf.coredump.prstatus.i386 import I386 as I386PrStatus
from smallworld.state.memory.elf.rela import ElfRelocator
from smallworld.state.memory.elf.rela.aarch64 import AArch64ElfRelocator
from smallworld.state.memory.elf.rela.amd64 import AMD64ElfRelocator
from smallworld.state.memory.elf.rela.arm import (
    Armv4ElfRelocator,
    Armv4TBEElfRelocator,
    Armv4TElfRelocator,
    Armv5TBEElfRelocator,
    Armv5TElfRelocator,
    Armv6KElfRelocator,
    Armv6MElfRelocator,
    Armv7AElfRelocator,
)
from smallworld.state.memory.elf.rela.i386 import I386ElfRelocator
from smallworld.state.memory.elf.rela.loongarch import (
    LoongArch32ElfRelocator,
    LoongArch64ElfRelocator,
)
from smallworld.state.memory.elf.rela.m68k import M68KElfRelocator
from smallworld.state.memory.elf.rela.mips import MIPSElfRelocator
from smallworld.state.memory.elf.rela.ppc import (
    PowerPC64ElfRelocator,
    PowerPCElfRelocator,
    PowerPCVLEElfRelocator,
)
from smallworld.state.memory.elf.rela.riscv32 import RISCV32ElfRelocator
from smallworld.state.memory.elf.rela.riscv64 import RISCV64ElfRelocator
from smallworld.state.memory.elf.rela.v850 import V850ElfRelocator
from smallworld.state.memory.elf.structs import ElfRela, ElfSymbol
from smallworld.state.memory.heap import BumpAllocator
from smallworld.state.memory.heap import BumpAllocator as _AnalysesBumpAllocator
from smallworld.state.memory.pe.pe import PEExecutable
from smallworld.state.memory.stack.amd64 import AMD64Stack
from smallworld.state.memory.stack.loongarch import LoongArch64Stack, LoongArchStack
from smallworld.state.memory.stack.m68k import M68KStack
from smallworld.state.memory.stack.msp430 import MSP430Stack
from smallworld.state.memory.stack.riscv import RISCV32Stack, RISCV64Stack
from smallworld.state.models.aarch64.systemv.systemv import AArch64SysVCallingContext
from smallworld.state.models.aarch64be.systemv.systemv import (
    AArch64BESysVCallingContext,
)
from smallworld.state.models.aarch64v85abe.systemv.systemv import (
    AArch64V85ABESysVCallingContext,
)
from smallworld.state.models.amd64.systemv.c99.string import (
    AMD64SysVStrcoll,
    AMD64SysVStrxfrm,
)
from smallworld.state.models.amd64.systemv.systemv import AMD64SysVCallingContext
from smallworld.state.models.armv7a.systemv.systemv import ArmV7ASysVCallingContext
from smallworld.state.models.c99.libc import C99Libc
from smallworld.state.models.c99.stdio import Freopen, Vsprintf, Vsscanf
from smallworld.state.models.c99.stdlib import TlsGetAddr
from smallworld.state.models.c99.string import _require_c_locale
from smallworld.state.models.c99.utils import _emu_memcmp, _emu_strncmp, _emu_strnlen
from smallworld.state.models.cstd import (
    ArgumentType,
    CStdCallingContext,
    VariadicContext,
)
from smallworld.state.models.defaultmmio import (
    LogAccessModel,
    NullMemoryMappedModel,
    RAMMemoryMappedModel,
    SparseMemoryMappedModel,
    UnmappedMemoryMappedModel,
)
from smallworld.state.models.filedesc import BytesIO as SWBytesIO
from smallworld.state.models.filedesc import FileDescriptorManager
from smallworld.state.models.loongarch64.systemv.systemv import (
    LoongArch64SysVCallingContext,
)
from smallworld.state.models.m68k.systemv.systemv import M68KSysVCallingContext
from smallworld.state.models.mips64.systemv.systemv import MIPS64SysVCallingContext
from smallworld.state.models.mips64el.systemv.systemv import (
    MIPS64ELSysVCallingContext,
)
from smallworld.state.models.mips.systemv.systemv import MIPSSysVCallingContext
from smallworld.state.models.mipsel.systemv.systemv import MIPSELSysVCallingContext
from smallworld.state.models.model import Model
from smallworld.state.models.posix import POSIXLibc
from smallworld.state.models.posix.filedesc import SockaddrIn, SocketIO
from smallworld.state.models.posix.filedesc.sockaddr import SockaddrIn6
from smallworld.state.models.posix.filedesc.socket import BytesSocketIO
from smallworld.state.models.posix.procinfo import ProcInfoManager
from smallworld.state.models.powerpc64.systemv.systemv import (
    PowerPC64SysVCallingContext,
)
from smallworld.state.models.powerpc.systemv.systemv import (
    PowerPCSysVCallingContext,
)
from smallworld.state.models.returnconstant import ReturnConstant
from smallworld.state.models.riscv32.systemv.systemv import RiscV32SysVCallingContext
from smallworld.state.models.riscv64.systemv.systemv import RiscV64SysVCallingContext
from smallworld.state.models.sparc32.systemv.systemv import SPARC32SysVCallingContext
from smallworld.state.models.tls import (
    RELOCATED_TLS_MODULE,
    TlsArenaBorrower,
    TlsArenaOwner,
)

logging.getLogger("angr").setLevel(logging.ERROR)
logging.getLogger("claripy").setLevel(logging.ERROR)
logging.getLogger("cle").setLevel(logging.ERROR)

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent


def _load_local_module(module_name: str, filename: str) -> types.ModuleType:
    module_path = TESTS_DIR / filename
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"Failed loading module spec for {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MockConcreteEmulator(emulators.Emulator):
    pass


class assertTimeout:
    """Raise if the enclosed block takes longer than the given timeout.

    This should be used as a context manager.

    Arguments:
        timeout: Maximum time in seconds.
        message: Error message.

    Raises:
        `AssertionError` if the enclosed block takes longer than `timeout`
        seconds.
    """

    def __init__(self, timeout: int, message: typing.Optional[str] = None):
        if message is None:
            message = f"took too long (>{timeout}s)"

        self.timeout = timeout
        self.message = message

    def handle_timeout(self, signum, frame):
        raise AssertionError(self.message)

    def __enter__(self):
        signal.signal(signal.SIGALRM, self.handle_timeout)
        signal.alarm(self.timeout)

    def __exit__(self, exc_type, exc_val, exc_tb):
        signal.alarm(0)


class StateTests(unittest.TestCase):
    def assertClaripyEqual(self, actual, expected, msg=None):
        if not isinstance(actual, claripy.ast.bv.BV):
            self.fail(msg=f"Actual value {actual} is not a bitvector expression")

        if not isinstance(expected, claripy.ast.bv.BV):
            self.fail(msg=f"Expected value {expected} is not a bitvector expression")
        if msg is None:
            msg = f"Expected {expected}, but got {actual}"
        return self.assertTrue(expected.structurally_match(actual), msg=msg)

    def test_register_assignment(self):
        foo = state.Register("foo", 4)
        foo_c = 0xAAAAAAAA
        foo_v = claripy.BVV(foo_c, 32)
        foo_s = claripy.BVS("foo", 32, explicit_name=True)
        bad_s = claripy.BVS("bad", 1)

        # Integer without label
        foo.set(foo_c)
        foo.set_label(None)
        self.assertEqual(foo.get(), foo_c)
        self.assertClaripyEqual(foo.to_symbolic(), foo_v)

        # Integer with label
        foo.set(foo_c)
        foo.set_label("foo")
        self.assertEqual(foo.get(), foo_c)
        self.assertClaripyEqual(foo.to_symbolic(), foo_s)

        # Symbolic without label
        foo.set(foo_v)
        foo.set_label(None)
        self.assertClaripyEqual(foo.get(), foo_v)
        self.assertClaripyEqual(foo.to_symbolic(), foo_v)

        # Sybolic with label
        foo.set(foo_v)
        foo.set_label("foo")
        self.assertClaripyEqual(foo.get(), foo_v)
        self.assertClaripyEqual(foo.to_symbolic(), foo_s)

        # Invalid symbolic value
        with self.assertRaises(ValueError):
            foo.set(bad_s)

    def test_register_aliasing(self):
        foo = state.Register("foo", 4)
        bar = state.RegisterAlias("bar", foo, 2, 2)
        foo_c = 0xAAAAAAAA
        bar_c = 0xBBBB
        foo_v = claripy.BVV(foo_c, 32)
        bar_v = claripy.BVV(bar_c, 16)
        foo_s = claripy.BVS("foo", 32)
        bar_s = claripy.BVS("bar", 16)

        # Test integer/integer
        foo.set(foo_c)
        bar.set(bar_c)
        self.assertEqual(foo.get(), (foo_c & 0xFFFF) | (bar_c << 16))
        self.assertEqual(bar.get(), bar_c)

        # Test symbol/integer
        foo.set(foo_s)
        bar.set(bar_c)
        res_s = claripy.Concat(bar_v, foo_s[15:0])

        self.assertClaripyEqual(res_s, foo.get())
        self.assertClaripyEqual(bar_v, bar.get())

        # Test integer/symbol
        foo.set(foo_c)
        bar.set(bar_s)
        res_s = claripy.Concat(bar_s, foo_v[15:0])

        self.assertClaripyEqual(res_s, foo.get())
        self.assertClaripyEqual(bar_s, bar.get())

        # Test symbol/symbol
        foo.set(foo_s)
        bar.set(bar_s)
        res_s = claripy.Concat(bar_s, foo_s[15:0])

        self.assertClaripyEqual(res_s, foo.get())
        self.assertClaripyEqual(bar_s, bar.get())

    def test_memory_write_bytes(self):
        # test write to entire segment
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcdefgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"ABCDEFGH")

        # test write to sub-segment
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcdefgh", None)
        memory.write_bytes(0x1003, b"DE")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"abcDEfgh")

        # test write split over 2 segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcd", None)
        memory[4] = state.BytesValue(b"efgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"ABCDEFGH")

        # test memory split over 3 segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.BytesValue(b"de", None)
        memory[5] = state.BytesValue(b"fgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"ABCDEFGH")

        # test write discontinuous
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[5] = state.BytesValue(b"fgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"ABCDEFGH")

        # test write discontinuous on ends
        memory = state.memory.Memory(0x1000, 0x8)
        memory[2] = state.BytesValue(b"cde", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"ABCDEFGH")

        # test write overlapping segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[1] = state.BytesValue(b"fgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory[0].get_content(), b"ABC")
        self.assertEqual(memory[1].get_content(), b"BCD")

        # test write out of bounds
        memory = state.memory.Memory(0x1000, 0x8)
        memory.write_bytes(0x1000, b"abcdefgh")
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.write_bytes(0x1000, b"abcdefghijklmnop"),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.write_bytes(0x0500, b"abcdefghijklmnop"),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.write_bytes(0x0FFC, b"abcdefgh"),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.write_bytes(0x1004, b"abcdefgh"),
        )

        # test overwrite IntegerValue bytes
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.IntegerValue(0xDEADBEEF, 4, None, platforms.Byteorder.LITTLE)
        memory[7] = state.BytesValue(b"f", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(
            memory.read_bytes(0x1000, 0x8),
            b"ABCDEFGH",
        )

        # test overwrite CTypeValue bytes
        class TestStruct(ctypes.LittleEndianStructure):
            _pack_ = 4
            _fields_ = (("test_field", ctypes.c_int32),)

        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        struct = TestStruct()
        struct.test_field = 0xDEADBEEF
        memory[3] = state.Value.from_ctypes(struct, None)
        memory[7] = state.BytesValue(b"f", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(
            memory.read_bytes(0x1000, 0x8),
            b"ABCDEFGH",
        )
        self.assertEqual(
            memory[3].get_content().test_field, int.from_bytes(b"DEFG", "little")
        )

        # test overwrite SymbolicValue bytes
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.SymbolicValue(2, None, None, None)
        memory[5] = state.BytesValue(b"fgh", None)
        self.assertRaises(
            exceptions.SymbolicValueError,
            lambda: memory.read_bytes(0x1000, 0x8),
        )

        # test to_bytes method
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[5] = state.BytesValue(b"fgh", None)
        memory.write_bytes(0x1000, b"ABCDEFGH")
        self.assertEqual(memory.to_bytes(), b"ABCDEFGH")

    def test_memory_read_bytes(self):
        # test read entire segment
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcdefgh", None)
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"abcdefgh")

        # test read sub-segment
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcdefgh", None)
        self.assertEqual(memory.read_bytes(0x1001, 0x4), b"bcde")

        # test read split over 2 segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abcd", None)
        memory[4] = state.BytesValue(b"efgh", None)
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"abcdefgh")

        # test read split over 3 segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.BytesValue(b"de", None)
        memory[5] = state.BytesValue(b"fgh", None)
        self.assertEqual(memory.read_bytes(0x1000, 0x8), b"abcdefgh")

        # test read with unused segments and sub-segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"a", None)
        memory[1] = state.BytesValue(b"bcd", None)
        memory[4] = state.BytesValue(b"efg", None)
        memory[7] = state.BytesValue(b"h", None)
        self.assertEqual(memory.read_bytes(0x1002, 0x4), b"cdef")

        # test read discontinuous
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[5] = state.BytesValue(b"fgh", None)
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x1000, 0x8),
        )

        # test read discontinuous on ends
        memory = state.memory.Memory(0x1000, 0x8)
        memory[2] = state.BytesValue(b"cde", None)
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x1000, 0x8),
        )

        # test read overlapping segments
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[1] = state.BytesValue(b"fgh", None)
        self.assertEqual(memory.read_bytes(0x1000, 0x4), b"abch")

        # test read out of bounds
        memory = state.memory.Memory(0x1000, 0x8)
        memory.write_bytes(0x1000, b"abcdefgh")
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x1000, 0x10),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x500, 0x8),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x0FFC, 0x8),
        )
        self.assertRaises(
            exceptions.ConfigurationError,
            lambda: memory.read_bytes(0x1004, 0x8),
        )

        # test read IntegerValue bytes
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.IntegerValue(0xDEADBEEF, 4, None, platforms.Byteorder.LITTLE)
        memory[7] = state.BytesValue(b"f", None)
        self.assertEqual(
            memory.read_bytes(0x1000, 0x8),
            b"abc\xef\xbe\xad\xdef",
        )

        # test read CTypeValue bytes
        class TestStruct(ctypes.LittleEndianStructure):
            _pack_ = 4
            _fields_ = (("test_field", ctypes.c_int32),)

        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        struct = TestStruct()
        struct.test_field = 0xDEADBEEF
        memory[3] = state.Value.from_ctypes(struct, None)
        memory[7] = state.BytesValue(b"f", None)
        self.assertEqual(
            memory.read_bytes(0x1000, 0x8),
            b"abc\xef\xbe\xad\xdef",
        )

        # test read SymbolicValue bytes
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.BytesValue(b"abc", None)
        memory[3] = state.SymbolicValue(2, None, None, None)
        memory[5] = state.BytesValue(b"fgh", None)
        self.assertRaises(
            exceptions.SymbolicValueError,
            lambda: memory.read_bytes(0x1000, 0x8),
        )

    def test_memory_read_int(self):
        addr = 0x1000
        memory = state.memory.Memory(addr, 4)
        memory.write_bytes(
            addr,
            int.to_bytes(0b11110000000011111111000000001111, 4, "big"),
        )

        self.assertEqual(memory.read_int(addr, 1, platforms.Byteorder.LITTLE), 240)
        self.assertEqual(memory.read_int(addr, 1, platforms.Byteorder.BIG), 240)
        self.assertEqual(memory.read_int(addr, 2, platforms.Byteorder.LITTLE), 4080)
        self.assertEqual(memory.read_int(addr, 2, platforms.Byteorder.BIG), 61455)
        self.assertEqual(
            memory.read_int(addr, 4, platforms.Byteorder.LITTLE), 267390960
        )
        self.assertEqual(memory.read_int(addr, 4, platforms.Byteorder.BIG), 4027576335)

    def test_memory_write_int(self):
        addr = 0x1000
        memory = state.memory.Memory(addr, 4)

        memory.write_int(addr, 240, 1, platforms.Byteorder.LITTLE)
        self.assertEqual(memory.read_bytes(addr, 1), b"\xf0")
        memory.write_int(addr, 240, 1, platforms.Byteorder.BIG)
        self.assertEqual(memory.read_bytes(addr, 1), b"\xf0")
        memory.write_int(addr, 4080, 2, platforms.Byteorder.LITTLE)
        self.assertEqual(memory.read_bytes(addr, 2), b"\xf0\x0f")
        memory.write_int(addr, 4080, 2, platforms.Byteorder.BIG)
        self.assertEqual(memory.read_bytes(addr, 2), b"\x0f\xf0")
        memory.write_int(addr, 4027576335, 4, platforms.Byteorder.LITTLE)
        self.assertEqual(memory.read_bytes(addr, 4), b"\x0f\xf0\x0f\xf0")
        memory.write_int(addr, 4027576335, 4, platforms.Byteorder.BIG)
        self.assertEqual(memory.read_bytes(addr, 4), b"\xf0\x0f\xf0\x0f")

    def test_memory_ranges_initialized(self):
        # empty memory has no initialized ranges
        memory = state.memory.Memory(0x1000, 0x8)
        self.assertEqual(memory.get_ranges_initialized(), [])

        # single memory region
        memory.write_bytes(memory.address + 1, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_initialized(),
            [range(memory.address + 1, memory.address + 2)],
        )

        # non-contiguous initialized regions
        memory.write_bytes(memory.address + 6, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_initialized(),
            [
                range(memory.address + 1, memory.address + 2),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # contiguous and non-contiguous initialized regions
        memory[3] = state.SymbolicValue(1, None, None, None)
        self.assertEqual(
            memory.get_ranges_initialized(),
            [
                range(memory.address + 1, memory.address + 3),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # fully initialized
        memory = state.memory.Memory(0x1000, 0x8)
        memory.write_bytes(
            memory.address,
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
        )
        self.assertEqual(
            memory.get_ranges_initialized(),
            [range(memory.address, memory.address + 7)],
        )

    def test_memory_ranges_uninitialized(self):
        # empty memory has no initialized ranges
        memory = state.memory.Memory(0x1000, 0x8)
        self.assertEqual(
            memory.get_ranges_uninitialized(),
            [range(memory.address, memory.address + 7)],
        )

        # single memory region
        memory.write_bytes(memory.address + 1, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_uninitialized(),
            [
                range(memory.address, memory.address),
                range(memory.address + 3, memory.address + 7),
            ],
        )

        # non-contiguous initialized regions
        memory.write_bytes(memory.address + 6, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_uninitialized(),
            [
                range(memory.address, memory.address),
                range(memory.address + 3, memory.address + 5),
            ],
        )

        # contiguous and non-contiguous initialized regions
        memory[3] = state.SymbolicValue(1, None, None, None)
        self.assertEqual(
            memory.get_ranges_uninitialized(),
            [
                range(memory.address, memory.address),
                range(memory.address + 4, memory.address + 5),
            ],
        )

        # fully initialized
        memory = state.memory.Memory(0x1000, 0x8)
        memory.write_bytes(
            memory.address,
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
        )
        self.assertEqual(
            memory.get_ranges_uninitialized(),
            [],
        )

    def test_memory_ranges_symbolic(self):
        # empty memory has no symbolic ranges
        memory = state.memory.Memory(0x1000, 0x8)
        self.assertEqual(memory.get_ranges_symbolic(), [])

        # single symbolic memory region
        memory[1] = state.SymbolicValue(2, None, None, None)
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [range(memory.address + 1, memory.address + 2)],
        )

        # non-contiguous symbolic regions
        memory[6] = state.SymbolicValue(2, None, None, None)
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [
                range(memory.address + 1, memory.address + 2),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # contiguous and non-contiguous symbolic regions
        memory[3] = state.SymbolicValue(1, None, None, None)
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [
                range(memory.address + 1, memory.address + 3),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # gaps filled with bytes values
        memory.write_bytes(memory.address, b"\xff")
        memory.write_bytes(memory.address + 4, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [
                range(memory.address + 1, memory.address + 3),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # fully symbolic
        memory = state.memory.Memory(0x1000, 0x8)
        memory[0] = state.SymbolicValue(8, None, None, None)
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [range(memory.address, memory.address + 7)],
        )

    def test_memory_ranges_concrete(self):
        # empty memory has no concrete ranges
        memory = state.memory.Memory(0x1000, 0x8)
        self.assertEqual(memory.get_ranges_concrete(), [])

        # single concrete memory region
        memory.write_bytes(memory.address + 1, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_concrete(),
            [range(memory.address + 1, memory.address + 2)],
        )

        # non-contiguous concrete regions
        memory.write_bytes(memory.address + 6, b"\xff\xff")
        self.assertEqual(
            memory.get_ranges_concrete(),
            [
                range(memory.address + 1, memory.address + 2),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # contiguous and non-contiguous concrete regions
        memory.write_bytes(memory.address + 3, b"\xff")
        self.assertEqual(
            memory.get_ranges_concrete(),
            [
                range(memory.address + 1, memory.address + 3),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # gaps filled with symbolic values
        memory[0] = state.SymbolicValue(1, None, None, None)
        memory[4] = state.SymbolicValue(2, None, None, None)
        self.assertEqual(
            memory.get_ranges_concrete(),
            [
                range(memory.address + 1, memory.address + 3),
                range(memory.address + 6, memory.address + 7),
            ],
        )

        # fully concrete initialized
        memory = state.memory.Memory(0x1000, 0x8)
        memory.write_bytes(
            memory.address,
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
        )
        self.assertEqual(
            memory.get_ranges_concrete(),
            [range(memory.address, memory.address + 7)],
        )


class ToSymbolicNumericValueTests(unittest.TestCase):
    """Value.to_symbolic must agree with the value the emulator actually holds.

    SW-052: for concrete int content, to_symbolic serialized the int to
    byteorder-specific bytes and rebuilt via claripy.BVV(bytes) (which reads
    big-endian), byte-reversing the value on little-endian. It now returns the
    numeric value directly (byte-order independent). These tests pin that
    end-to-end against the real AngrEmulator so a compensating byteswap in the
    emulator (which there isn't) could not hide a divergence.
    """

    VAL = 0x0102030405060708

    def _amd64(self):
        return platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )

    def test_angr_emulator_stores_numeric_register_value(self):
        # Ground truth (no collusion): the emulator holds the numeric value on a
        # little-endian target, NOT a byte-reversed one, so to_symbolic must too.
        emu = emulators.AngrEmulator(self._amd64())
        emu.write_code(0x1000, b"\x90\x90")
        emu.write_register("rdi", self.VAL)
        emu.initialize()
        self.assertEqual(emu.read_register("rdi"), self.VAL)

    def test_to_symbolic_returns_numeric_value(self):
        # Fails pre-fix on little-endian: to_symbolic returned the byte-reversed
        # value. It is now byte-order independent -- the numeric value.
        reg = state.Register("rdi", 8)
        reg.set_content(self.VAL)
        self.assertEqual(reg.to_symbolic().concrete_value, self.VAL)


class UtilsTests(unittest.TestCase):
    def test_range_collection_add(self):
        rc = utils.RangeCollection()
        a = (4, 9)
        b = (4, 6)  # entirely contained
        c = (9, 12)  # hitting right bound
        d = (2, 4)  # hitting left bound
        e = (1, 3)  # across left bound
        f = (10, 15)  # across right bound
        rc.add_range(a)
        compare = [(4, 9)]
        self.assertEqual(rc.ranges, compare)

        rc.add_range(b)
        compare = [(4, 9)]
        self.assertEqual(rc.ranges, compare)

        rc.add_range(c)
        compare = [(4, 12)]
        self.assertEqual(rc.ranges, compare)

        rc.add_range(d)
        compare = [(2, 12)]
        self.assertEqual(rc.ranges, compare)

        rc.add_range(e)
        compare = [(1, 12)]
        self.assertEqual(rc.ranges, compare)

        rc.add_range(f)
        compare = [(1, 15)]
        self.assertEqual(rc.ranges, compare)

        rc.add_value(18)
        self.assertEqual(rc.ranges, [(1, 15), (18, 19)])
        rc.add_value(16)
        self.assertEqual(rc.ranges, [(1, 15), (16, 17), (18, 19)])
        rc.add_value(15)
        self.assertEqual(rc.ranges, [(1, 17), (18, 19)])

    def test_range_collection_missing(self):
        rc = utils.RangeCollection()
        a = rc.get_missing_ranges((1, 3))
        self.assertEqual(a, [(1, 3)])

        start = [(22, 25), (2, 4), (8, 13), (19, 22), (13, 15), (29, 32)]
        for i in start:
            rc.add_range(i)

        self.assertEqual(rc.ranges, [(2, 4), (8, 15), (19, 25), (29, 32)])

        # Inside a range
        a = rc.get_missing_ranges((8, 15))
        self.assertEqual(a, [])
        a = rc.get_missing_ranges((8, 12))
        self.assertEqual(a, [])
        a = rc.get_missing_ranges((9, 15))
        self.assertEqual(a, [])
        a = rc.get_missing_ranges((9, 12))
        self.assertEqual(a, [])

        # Across a range
        a = rc.get_missing_ranges((10, 16))
        self.assertEqual(a, [(15, 16)])
        a = rc.get_missing_ranges((10, 19))
        self.assertEqual(a, [(15, 19)])
        a = rc.get_missing_ranges((10, 26))
        self.assertEqual(a, [(15, 19), (25, 26)])
        a = rc.get_missing_ranges((10, 40))
        self.assertEqual(a, [(15, 19), (25, 29), (32, 40)])

        a = rc.get_missing_ranges((16, 17))
        self.assertEqual(a, [(16, 17)])

    def test_range_collection_removal(self):
        pass

    def test_range_collection_find(self):
        # find closest
        rc = utils.RangeCollection()
        start = [(22, 25), (56, 70), (2, 4), (19, 22), (35, 41)]
        for i in start:
            rc.add_range(i)
        self.assertEqual(rc.ranges, [(2, 4), (19, 25), (35, 41), (56, 70)])

        a, b = rc.find_closest_range(3)
        self.assertEqual(a, (2, 4))
        self.assertEqual(b, True)
        a, b = rc.find_closest_range(8)
        self.assertEqual(a, (2, 4))
        self.assertEqual(b, False)
        a, b = rc.find_closest_range(19)
        self.assertEqual(a, (19, 25))
        self.assertEqual(b, True)
        a, b = rc.find_closest_range(25)
        self.assertEqual(a, (19, 25))
        self.assertEqual(b, False)
        a, b = rc.find_closest_range(1)
        self.assertEqual(a, (2, 4))
        self.assertEqual(b, False)

    def test_range_collection_update(self):
        rc = utils.RangeCollection()
        start = [(3, 4), (19, 25), (35, 41), (56, 70)]
        for i in start:
            rc.add_range(i)
        second = [(1, 2), (5, 10), (20, 26), (30, 36), (70, 72)]
        for i in second:
            rc.add_range(i)
        self.assertEqual(
            rc.ranges, [(1, 2), (3, 4), (5, 10), (19, 26), (30, 41), (56, 72)]
        )

    def test_range_collection_contains(self):
        rc = utils.RangeCollection()
        start = [(22, 25), (56, 70), (2, 4), (19, 22), (35, 41)]
        for i in start:
            rc.add_range(i)
        self.assertEqual(rc.ranges, [(2, 4), (19, 25), (35, 41), (56, 70)])

        a = rc.contains((0, 1))
        self.assertEqual(a, False)
        a = rc.contains((5, 6))
        self.assertEqual(a, False)

        a = rc.contains((1, 2))
        self.assertEqual(a, False)
        a = rc.contains((20, 27))
        self.assertEqual(a, True)
        a = rc.contains((20, 35))
        self.assertEqual(a, True)
        a = rc.contains((25, 27))
        self.assertEqual(a, False)


# The platforms each backend's register tests cover, keyed by the suffix of
# the generated test name. A backend that has no model for a platform says so
# in its class's `@platform_tests` decorator; every other platform must run.
UNIT_TEST_PLATFORMS = {
    "aarch64": (platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE),
    "amd64": (platforms.Architecture.X86_64, platforms.Byteorder.LITTLE),
    "amd64_avx512": (platforms.Architecture.X86_64_AVX512, platforms.Byteorder.LITTLE),
    "armv5t": (platforms.Architecture.ARM_V5T, platforms.Byteorder.LITTLE),
    "armv6m": (platforms.Architecture.ARM_V6M, platforms.Byteorder.LITTLE),
    "armv7m": (platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE),
    "armv7r": (platforms.Architecture.ARM_V7R, platforms.Byteorder.LITTLE),
    "armv7a": (platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE),
    "avr8": (platforms.Architecture.AVR8, platforms.Byteorder.LITTLE),
    "i386": (platforms.Architecture.X86_32, platforms.Byteorder.LITTLE),
    "loongarch32": (platforms.Architecture.LOONGARCH32, platforms.Byteorder.LITTLE),
    "loongarch64": (platforms.Architecture.LOONGARCH64, platforms.Byteorder.LITTLE),
    "m68k": (platforms.Architecture.M68K, platforms.Byteorder.BIG),
    "micromips": (platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG),
    "micromipsel": (
        platforms.Architecture.MIPS32_MICROMIPS,
        platforms.Byteorder.LITTLE,
    ),
    "mips": (platforms.Architecture.MIPS32, platforms.Byteorder.BIG),
    "mipsel": (platforms.Architecture.MIPS32, platforms.Byteorder.LITTLE),
    "mips64": (platforms.Architecture.MIPS64, platforms.Byteorder.BIG),
    "mips64el": (platforms.Architecture.MIPS64, platforms.Byteorder.LITTLE),
    "msp430": (platforms.Architecture.MSP430, platforms.Byteorder.LITTLE),
    "msp430x": (platforms.Architecture.MSP430X, platforms.Byteorder.LITTLE),
    "ppc": (platforms.Architecture.POWERPC32, platforms.Byteorder.BIG),
    "ppc64": (platforms.Architecture.POWERPC64, platforms.Byteorder.BIG),
    "ppcvle": (platforms.Architecture.POWERPC32_VLE, platforms.Byteorder.BIG),
    "riscv32": (platforms.Architecture.RISCV32, platforms.Byteorder.LITTLE),
    "riscv64": (platforms.Architecture.RISCV64, platforms.Byteorder.LITTLE),
    "sh1": (platforms.Architecture.SUPERH_SH1, platforms.Byteorder.BIG),
    "sh2": (platforms.Architecture.SUPERH_SH2, platforms.Byteorder.BIG),
    "sh2a": (platforms.Architecture.SUPERH_SH2A_FPU, platforms.Byteorder.BIG),
    "sh4": (platforms.Architecture.SUPERH_SH4, platforms.Byteorder.BIG),
    "sh4el": (platforms.Architecture.SUPERH_SH4, platforms.Byteorder.LITTLE),
    "tricore": (platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE),
    "v850": (platforms.Architecture.V850, platforms.Byteorder.LITTLE),
    "x86_16": (platforms.Architecture.X86_16, platforms.Byteorder.LITTLE),
    "xtensa": (platforms.Architecture.XTENSA, platforms.Byteorder.LITTLE),
    "xtensabe": (platforms.Architecture.XTENSA, platforms.Byteorder.BIG),
    "xtensa_esp8266": (
        platforms.Architecture.XTENSA_ESP8266,
        platforms.Byteorder.LITTLE,
    ),
    "xtensa_esp32": (platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE),
    "aarch64be": (platforms.Architecture.AARCH64, platforms.Byteorder.BIG),
    "aarch64v85abe": (platforms.Architecture.AARCH64_V8_5A, platforms.Byteorder.BIG),
    "armv4": (platforms.Architecture.ARM_V4, platforms.Byteorder.LITTLE),
    "armv4be": (platforms.Architecture.ARM_V4, platforms.Byteorder.BIG),
    "armv4t": (platforms.Architecture.ARM_V4T, platforms.Byteorder.LITTLE),
    "armv4tbe": (platforms.Architecture.ARM_V4T, platforms.Byteorder.BIG),
    "armv5tbe": (platforms.Architecture.ARM_V5T, platforms.Byteorder.BIG),
    "armv6k": (platforms.Architecture.ARM_V6K, platforms.Byteorder.LITTLE),
    "armv6kbe": (platforms.Architecture.ARM_V6K, platforms.Byteorder.BIG),
    "armv7abe": (platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG),
    "armv7em": (platforms.Architecture.ARM_V7EM, platforms.Byteorder.LITTLE),
    "armv7rbe": (platforms.Architecture.ARM_V7R, platforms.Byteorder.BIG),
    "armv8a": (platforms.Architecture.ARM_V8A, platforms.Byteorder.LITTLE),
    "armv8abe": (platforms.Architecture.ARM_V8A, platforms.Byteorder.BIG),
    "armv8m": (platforms.Architecture.ARM_V8M, platforms.Byteorder.LITTLE),
    "armv8r": (platforms.Architecture.ARM_V8R, platforms.Byteorder.LITTLE),
    "armv8rbe": (platforms.Architecture.ARM_V8R, platforms.Byteorder.BIG),
    "sparc32": (platforms.Architecture.SPARC32, platforms.Byteorder.BIG),
}


def platform_tests(
    prefix: str, unsupported: typing.Optional[typing.Mapping[str, str]] = None
):
    """Give a test class a `test_<prefix>_<name>` method per platform in
    UNIT_TEST_PLATFORMS.

    Each method calls the class's `run_test(platform)`. For a platform named
    in `unsupported`, it instead checks that `run_test` raises ValueError,
    and the reason becomes the method's docstring.
    """
    unsupported = unsupported or {}
    unknown = set(unsupported) - set(UNIT_TEST_PLATFORMS)
    if unknown:
        raise KeyError(f"Not in UNIT_TEST_PLATFORMS: {sorted(unknown)}")

    def make_test(platform, reason):
        if reason is None:

            def test(self):
                self.run_test(platform)

        else:

            def test(self):
                self.assertRaises(ValueError, self.run_test, platform)

            test.__doc__ = reason
        return test

    def decorate(cls):
        for name, (architecture, byteorder) in UNIT_TEST_PLATFORMS.items():
            test = make_test(
                platforms.Platform(architecture, byteorder), unsupported.get(name)
            )
            test.__name__ = test.__qualname__ = f"test_{prefix}_{name}"
            setattr(cls, test.__name__, test)
        return cls

    return decorate


@platform_tests("cpu")
class CPUTests(unittest.TestCase):
    def run_test(self, platform):
        pdef = platforms.PlatformDef.for_platform(platform)
        cpu = state.cpus.CPU.for_platform(platform)

        all_regs = set(pdef.registers.keys())

        reg: state.Register
        for reg in cpu:
            # Check that the register is supposed to exist
            self.assertTrue(
                reg.name in pdef.registers,
                msg=f"CPU for {platform} has unknown register {reg.name}",
            )

            # Track that we've seen this register
            all_regs.remove(reg.name)

            # Check that CPU byteorder was assigned
            self.assertEqual(reg.byteorder, cpu.platform.byteorder)

            # Check that the name agrees with the CPU attribute
            attr_name = reg.name
            if reg.name[0] in list(map(str, range(0, 10))):
                attr_name = "_" + attr_name
            self.assertTrue(
                hasattr(cpu, attr_name),
                msg=f"Register {reg.name} for platform {platform} is not in the expected attribute",
            )
            actual_name = getattr(cpu, attr_name).name
            self.assertEqual(
                actual_name,
                reg.name,
                msg=f"Expected {reg.name} at CPU attribute {attr_name}, got {actual_name}",
            )

            regdef = pdef.registers[reg.name]

            # Check that the size matches what's expected
            self.assertEqual(
                reg.size,
                regdef.size,
                msg=f"Expected size {regdef.size} for register {reg.name} of platform {platform}; got {reg.size}",
            )
            if isinstance(reg, state.RegisterAlias):
                # Check that the alias should be an alias
                self.assertTrue(
                    isinstance(regdef, platforms.defs.RegisterAliasDef),
                    msg=f"CPU for {platform} defines register {reg.name} as an alias; platform def does not",
                )
                parent = reg.reference

                # Check that the parent matches and exists
                self.assertEqual(
                    parent.name,
                    regdef.parent,
                    msg=f"Expected {reg.name} of {platform} to have parent {regdef.parent}; got {parent.name}",
                )
                self.assertTrue(
                    parent.name in pdef.registers,
                    msg=f"Parent {parent.name} of {reg.name} of {platform} is unknown",
                )

                # Check that the offset is what's expected
                self.assertEqual(
                    reg.offset,
                    regdef.offset,
                    msg=f"Expected {reg.name} of {platform} to have offset {regdef.offset}; got {reg.offset}",
                )
            else:
                # Check that the base register should not be an alias
                self.assertTrue(
                    not isinstance(regdef, platforms.defs.RegisterAliasDef),
                    msg=f"CPU for {platform} defines register {reg.name} as a base; platform def thinks it's an alias",
                )
        self.assertEqual(
            len(all_regs),
            0,
            msg=f"CPU for {platform} did not include the following registers: {all_regs}",
        )


class X86RealModeTests(unittest.TestCase):
    platform = platforms.Platform(
        platforms.Architecture.X86_16, platforms.Byteorder.LITTLE
    )

    def test_stack_segment(self):
        stack = state.memory.stack.Stack.for_platform(self.platform, 0x9C00, 0x2000)
        stack.push_integer(0x1234, 2, None)
        self.assertEqual(stack.get_pointer(), 0xBBFE)
        self.assertEqual(stack.get_segment(), 0x09C0)
        self.assertEqual(stack.get_offset(), 0x1FFE)

    def test_stack_must_fit_a_segment(self):
        for address, size in ((0x9C08, 0x1000), (0x10000, 0x10010)):
            with self.assertRaises(ValueError):
                state.memory.stack.Stack.for_platform(self.platform, address, size)

    def test_unicorn_pc_is_linear(self):
        emu = emulators.UnicornEmulator(self.platform)
        emu.write_register("cs", 0x07C0)
        emu.write_register("pc", 0x7C05)
        self.assertEqual(emu.read_register("ip"), 5)
        self.assertEqual(emu.read_register("pc"), 0x7C05)
        with self.assertRaises(exceptions.AnalysisError):
            # Beyond the 64 KiB segment at 0x7c00
            emu.write_register("pc", 0x17C00)

    def test_cpu_applies_pc_after_ip(self):
        cpu = state.cpus.CPU.for_platform(self.platform)
        self.assertEqual(cpu.ss.get(), 0)
        cpu.cs.set(0x07C0)
        cpu.ip.set(0x1234)
        cpu.pc.set(0x7C05)
        emu = emulators.UnicornEmulator(self.platform)
        cpu.apply(emu)
        self.assertEqual(emu.read_register("ip"), 5)
        self.assertEqual(emu.read_register("pc"), 0x7C05)

    def test_empty_full_segment_stack_offset(self):
        stack = state.memory.stack.Stack.for_platform(self.platform, 0x10000, 0x10000)
        self.assertEqual(stack.get_offset(), 0)

    def _emulator(self, engine):
        return {
            "unicorn": emulators.UnicornEmulator,
            "angr": emulators.AngrEmulator,
            "pcode": emulators.GhidraEmulator,
        }[engine](self.platform)

    def _run(self, engine, code, cs, stack_items=(), memory=(), registers=None):
        """Run `code` at cs:0, with `stack_items` (2-byte words, first on
        top) at 2000:0ff0 - ..., and return the final CPU state."""
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        executable = state.memory.code.Executable.from_bytes(code, address=cs << 4)
        machine.add(executable)
        for address, content in memory:
            machine.add(state.memory.RawMemory.from_bytes(content, address))
        stack = state.memory.stack.Stack.for_platform(self.platform, 0x20000, 0x1000)
        machine.add(stack)
        for item in reversed(stack_items):
            stack.push_integer(item, 2, None)
        cpu.cs.set(cs)
        cpu.ss.set(stack.get_segment())
        cpu.sp.set(stack.get_offset())
        for name, value in (registers or {}).items():
            getattr(cpu, name).set(value)
        cpu.pc.set(executable.address)
        return machine, cpu, executable

    def _final(self, machine, emulator):
        out = machine.emulate(emulator).get_cpu()

        def value(register):
            content = register.get()
            if isinstance(content, claripy.ast.bv.BV):
                return content.concrete_value if content.concrete else content
            return content

        return out, value

    def test_hook_returns_through_ss_and_cs(self):
        # call +0xfd (to cs:0100); mov ax,1; the model at cs:0100 returns to
        # the mov through ss:sp and cs, which are both non-zero.
        code = b"\xe8\xfd\x00\xb8\x01\x00" + b"\x90" * 0x10

        class Nop(state.models.Model):
            name = "nop"
            platform = X86RealModeTests.platform
            abi = platforms.ABI.NONE

            def model(self, emulator):
                pass

        for engine in ("unicorn", "angr", "pcode"):
            with self.subTest(engine=engine):
                machine, cpu, code_memory = self._run(
                    engine, code, 0x1000, registers={"ax": 0}
                )
                machine.add(Nop(code_memory.address + 0x100))
                emulator = self._emulator(engine)
                emulator.add_exit_point(code_memory.address + 6)
                out, value = self._final(machine, emulator)
                self.assertEqual(value(out.ax), 1)
                self.assertEqual(value(out.pc), 0x10006)
                self.assertEqual(value(out.sp), 0x1000)

    def test_memory_hooks_above_64k(self):
        # mov ax,[0004]; mov [0006],ax, through ds 3000: linear addresses
        # past 16 bits, which a load or store's hooks must still reach.
        code = b"\xa1\x04\x00\xa3\x06\x00"
        for engine in ("unicorn", "angr", "pcode"):
            with self.subTest(engine=engine):
                machine, cpu, code_memory = self._run(
                    engine,
                    code,
                    0x1000,
                    memory=((0x30000, b"\x00" * 4 + b"\x34\x12" + b"\x00" * 2),),
                    registers={"ds": 0x3000},
                )
                emulator = self._emulator(engine)
                emulator.add_exit_point(code_memory.address + len(code))
                reads = []
                writes = []
                emulator.hook_memory_read(
                    0x30004, 0x30006, lambda e, a, s, d: reads.append((a, s))
                )
                emulator.hook_memory_write(
                    0x30006, 0x30008, lambda e, a, s, d: writes.append((a, s))
                )
                out, value = self._final(machine, emulator)
                self.assertEqual(value(out.ax), 0x1234)
                self.assertEqual(emulator.read_memory(0x30006, 2), b"\x34\x12")
                self.assertEqual(reads, [(0x30004, 2)])
                self.assertEqual(writes, [(0x30006, 2)])

    def test_angr_lock_is_a_nop(self):
        # xchg ax,[bx], which sleigh brackets in LOCK() and UNLOCK()
        machine, cpu, code = self._run(
            "angr",
            b"\x87\x07",
            0x1000,
            memory=((0x10010, b"\x34\x12"),),
            registers={"ax": 0x5678, "bx": 0x10, "ds": 0x1000},
        )
        emulator = self._emulator("angr")
        emulator.add_exit_point(code.address + 2)
        out, value = self._final(machine, emulator)
        self.assertEqual(value(out.ax), 0x1234)

    def test_angr_refuses_unaligned_code_segment(self):
        machine, cpu, code = self._run("angr", b"\x90\x90", 0x07C0)
        emulator = self._emulator("angr")
        emulator.add_exit_point(code.address + 2)
        with self.assertRaises(exceptions.ConfigurationError):
            machine.emulate(emulator)

    # A far return to 2000:0005, where mov ax,7 is; int3 fills the rest of
    # that segment's start, so landing anywhere else faults.
    _FAR_TARGET = ((0x20000, b"\xcc" * 5 + b"\xb8\x07\x00"),)

    def _far_return(self, engine, code, stack_items):
        machine, cpu, executable = self._run(
            engine, code, 0x1000, stack_items, self._FAR_TARGET, {"ax": 0}
        )
        emulator = self._emulator(engine)
        emulator.add_exit_point(0x20008)
        out, value = self._final(machine, emulator)
        self.assertEqual(value(out.ax), 7)
        self.assertEqual(value(out.cs), 0x2000)
        self.assertEqual(value(out.pc), 0x20008)

    def test_iret_unicorn(self):
        self._far_return("unicorn", b"\xcf", (0x0005, 0x2000, 0x0002))

    @unittest.expectedFailure
    def test_retf_unicorn(self):
        # Unicorn 2.1.4 loads the new cs but keeps the old ip on a far
        # return while a memory-read hook is installed, as UnicornEmulator's
        # always is.
        self._far_return("unicorn", b"\xcb", (0x0005, 0x2000))

    @unittest.expectedFailure
    def test_iret_angr(self):
        # Real-mode sleigh returns from iret to the popped ip, without cs.
        self._far_return("angr", b"\xcf", (0x0005, 0x2000, 0x0002))

    def test_instruction_operands(self):
        instruction = Instruction.from_bytes(b"\x8b\x40\x04", 0x10000, self.platform)
        self.assertIsInstance(instruction, x86RealModeInstruction)
        (operand,) = [
            op
            for op in instruction.reads
            if isinstance(op, x86RealModeMemoryReferenceOperand)
        ]

        emu = emulators.UnicornEmulator(self.platform)
        emu.write_register("ds", 0x2000)
        emu.write_register("ss", 0x3000)
        emu.write_register("es", 0x4000)
        emu.write_register("bx", 0xFFF0)
        emu.write_register("si", 0x20)
        emu.write_register("bp", 0x10)
        # [bx+si+4] wraps within ds.
        self.assertEqual(operand.address(emu), 0x20014)

        for raw, address in (
            (b"\x8b\x46\x02", 0x30012),  # [bp+2] is in ss
            (b"\x26\x8a\x07", 0x4FFF0),  # es:[bx]
        ):
            with self.subTest(raw=raw.hex()):
                (operand,) = [
                    op
                    for op in Instruction.from_bytes(raw, 0x10000, self.platform).reads
                    if isinstance(op, x86RealModeMemoryReferenceOperand)
                ]
                self.assertEqual(operand.address(emu), address)


@platform_tests(
    "unicorn",
    unsupported={
        **{
            name: "Not supported by unicorn"
            for name in (
                "avr8",
                "loongarch32",
                "loongarch64",
                "msp430",
                "msp430x",
                "sh1",
                "sh2",
                "sh2a",
                "sh4",
                "sh4el",
                "v850",
                "xtensa",
                "xtensabe",
                "xtensa_esp8266",
                "xtensa_esp32",
            )
        },
        "ppcvle": "Unicorn has no VLE decoder",
    },
)
class UnicornMachdefTests(unittest.TestCase):
    def run_test(self, platform):
        platdef = platforms.PlatformDef.for_platform(platform)
        machdef = emulators.unicorn.machdefs.UnicornMachineDef.for_platform(platform)

        regs_needed = set(platdef.registers.keys())
        regs_needed -= machdef._registers.keys()
        if platdef.pc_register != "pc":
            regs_needed -= set(["pc"])

        self.assertEqual(
            len(regs_needed),
            0,
            msg=f"Unicorn machine def for {platform} is missing registers {regs_needed}",
        )

        extra_regs = set(machdef._registers.keys())
        extra_regs -= platdef.registers.keys()

        self.assertEqual(
            len(extra_regs),
            0,
            msg=f"Unicorn machine def for {platform} has extra registers {extra_regs}",
        )

        emu = emulators.UnicornEmulator(platform)

        bad_regs = set()
        for reg in platdef.registers.keys():
            try:
                emu.read_register(reg)
            except exceptions.UnsupportedRegisterError:
                continue
            except Exception as e:
                print(f" {reg} {e}")
                bad_regs.add(reg)
        self.assertEqual(
            len(bad_regs),
            0,
            msg=f"Unicorn did not handle the following registers for {platform}: {bad_regs}",
        )


@platform_tests(
    "angr",
    unsupported={name: "Not supported by angr" for name in ("amd64_avx512",)},
)
class AngrMachdefTests(unittest.TestCase):
    def run_test(self, platform):
        platdef = platforms.PlatformDef.for_platform(platform)
        machdef = emulators.angr.machdefs.AngrMachineDef.for_platform(platform)

        regs_needed = set(platdef.registers.keys())
        regs_needed -= machdef._registers.keys()
        if platdef.pc_register != "pc":
            regs_needed -= set(["pc"])

        self.assertEqual(
            len(regs_needed),
            0,
            msg=f"Angr machine def for {platform} is missing registers {regs_needed}",
        )

        extra_regs = set(machdef._registers.keys())
        extra_regs -= platdef.registers.keys()

        self.assertEqual(
            len(extra_regs),
            0,
            msg=f"Angr machine def for {platform} has extra registers {extra_regs}",
        )

        emu = emulators.AngrEmulator(platform)
        emu.write_code(0x1000, 0x1000 * b"\x00")
        emu.initialize()
        bad_regs = set()
        for reg in platdef.registers.keys():
            try:
                emu.read_register_symbolic(reg)
            except exceptions.UnsupportedRegisterError:
                continue
            except:
                bad_regs.add(reg)
        self.assertEqual(
            len(bad_regs),
            0,
            msg=f"Angr did not handle the following registers for {platform}: {bad_regs}",
        )

    def test_for_platform_unknown_raises_chained_valueerror(self):
        # MSP430 is little-endian only, so this combination has no angr machdef.
        platform = platforms.Platform(
            platforms.Architecture.MSP430, platforms.Byteorder.BIG
        )
        with self.assertRaises(ValueError) as ctx:
            emulators.angr.machdefs.AngrMachineDef.for_platform(platform)
        self.assertIn("No machine model", str(ctx.exception))
        # The bare `except:` used to discard the underlying failure; it must now
        # be chained so real errors (e.g. a malformed subclass) stay visible.
        self.assertIsInstance(ctx.exception.__cause__, ValueError)

    def test_angr_armv8m_stack_limits_are_separate(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V8M, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.write_code(0x1000, 0x1000 * b"\x00")
        emu.initialize()
        emu.write_register_content("msplim", 0x1000)
        emu.write_register_content("psplim", 0x2000)
        self.assertEqual(emu.read_register_content("msplim"), 0x1000)
        self.assertEqual(emu.read_register_content("psplim"), 0x2000)


class AngrArmV8MLiftTests(unittest.TestCase):
    """ARMv8-M's angr engine finds stack-limit moves in what angr lifted.

    The engine re-reads each instruction VEX lifted to nothing, so it must
    read the same bytes angr did: insn_bytes, then clemory, then state.
    """

    # msr msplim, r0; mrs r1, psplim
    CODE = bytes.fromhex("80f30a88" "eff30b81")
    ADDR = 0x2000

    def setUp(self):
        import cle

        self.cle = cle
        platform = platforms.Platform(
            platforms.Architecture.ARM_V8M, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.write_code(0x1000, 0x10 * b"\x00")
        emu.initialize()
        self.project = emu.proj
        self.arch = emu.proj.arch

    def _written(self, irsb):
        """Which of msplim and r1 the block writes"""
        import pyvex

        written = {
            stmt.offset for stmt in irsb.statements if isinstance(stmt, pyvex.stmt.Put)
        }
        return {
            name
            for name in ("msplim", "r1")
            if self.arch.get_register_offset(name) in written
        }

    def _lift(self, **kwargs):
        return self._written(
            self.project.factory.default_engine.lift_vex(
                addr=self.ADDR | 1, thumb=True, size=len(self.CODE), **kwargs
            )
        )

    def _clemory(self, data):
        memory = self.cle.Clemory(self.arch, root=True)
        memory.add_backer(self.ADDR, data)
        return memory

    def test_reads_insn_bytes(self):
        self.assertEqual(
            self._lift(insn_bytes=self.CODE, arch=self.arch), {"msplim", "r1"}
        )

    def test_reads_insn_bytes_from_offset(self):
        self.assertEqual(
            self._lift(insn_bytes=b"\xff\xff" + self.CODE, offset=2, arch=self.arch),
            {"msplim", "r1"},
        )

    def test_reads_clemory(self):
        self.assertEqual(self._lift(clemory=self._clemory(self.CODE)), {"msplim", "r1"})

    def test_leaves_instructions_it_cant_read(self):
        # The clemory ends after the msr, so the mrs stays as angr lifted it.
        self.assertEqual(self._lift(clemory=self._clemory(self.CODE[:4])), {"msplim"})

    def test_factory_block_with_insn_bytes(self):
        block = self.project.factory.block(
            self.ADDR | 1, insn_bytes=self.CODE, thumb=True
        )
        self.assertEqual(self._written(block.vex), {"msplim", "r1"})


def _f64(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def _lanes(values: typing.Sequence[int], bits: int) -> int:
    """Pack lanes into a vector register's value, lane 0 lowest"""
    return sum(v << (i * bits) for i, v in enumerate(values))


class AngrV8FPTests(unittest.TestCase):
    """angr rounds ties away from zero, and runs vmaxnm and vminnm.

    VEX lifts vrinta, vcvta, frinta, fcvtas and fcvtau with its ties-to-even
    rounding mode, and vmaxnm and vminnm to operations angr doesn't run.

    No value here is a NaN bit pattern, which includes small negative
    integers in S registers: angr corrupts those wherever they pass through
    a float (NEW-015).
    """

    A32 = (
        (platforms.Architecture.ARM_V8A, platforms.Byteorder.LITTLE),
        (platforms.Architecture.ARM_V8R, platforms.Byteorder.BIG),
    )
    A64 = (
        (platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE),
        (platforms.Architecture.AARCH64, platforms.Byteorder.BIG),
    )
    NOP = {"a32": "00f020e3", "t32": "00bf00bf", "a64": "1f2003d5"}

    INF = 0x7F800000

    # (input, ties-away result) as f32 values, or bits for the specials
    TIES = (
        (0.5, 1.0),
        (-0.5, -1.0),
        (2.5, 3.0),
        (-2.5, -3.0),
        (3.5, 4.0),
        (1.5, 2.0),
        (0.49999997, 0.0),
        (-0.49999997, -0.0),
        (1.25, 1.0),
        (1e20, 1e20),
    )

    def run_one(self, arch, byteorder, isa, insn, registers, thumb=False):
        emu = emulators.AngrEmulator(platforms.Platform(arch, byteorder))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, bytes.fromhex(insn + self.NOP[isa]))
        emu.write_register("pc", 0x1001 if thumb else 0x1000)
        for name, value in registers.items():
            emu.write_register(name, value)
        emu.add_exit_point(0x1000 + len(insn) // 2 + 4)
        emu.step()
        return emu

    def check(self, platforms_, isa, insn, inputs, output, cases, thumb=False):
        """Run insn on each platform and case: (inputs, expected output)"""
        for arch, byteorder in platforms_:
            for values, expected in cases:
                with self.subTest(
                    insn=insn, arch=arch.name, byteorder=byteorder.name, values=values
                ):
                    emu = self.run_one(
                        arch,
                        byteorder,
                        isa,
                        insn,
                        dict(zip(inputs, values)),
                        thumb=thumb,
                    )
                    self.assertEqual(hex(emu.read_register(output)), hex(expected))

    def test_vrinta(self):
        cases = [((_f32(x),), _f32(y)) for x, y in self.TIES]
        cases += [((self.INF,), self.INF), ((self.INF | 1 << 31,), self.INF | 1 << 31)]
        self.check(self.A32, "a32", "400af8fe", ("s0",), "s1", cases)
        self.check(
            self.A32,
            "a32",
            "401bb8fe",
            ("d0",),
            "d1",
            [((_f64(x),), _f64(y)) for x, y in self.TIES],
        )

    def test_vrinta_thumb(self):
        self.check(
            self.A32,
            "t32",
            "f8fe400a",
            ("s0",),
            "s1",
            [((_f32(2.5),), _f32(3.0)), ((_f32(-0.5),), _f32(-1.0))],
            thumb=True,
        )

    def test_vrintn_still_rounds_ties_to_even(self):
        self.check(
            self.A32,
            "a32",
            "400af9fe",
            ("s0",),
            "s1",
            [((_f32(2.5),), _f32(2.0)), ((_f32(0.5),), _f32(0.0))],
        )

    def test_vcvta(self):
        signed = [
            ((_f32(2.5),), 3),
            ((_f32(0.5),), 1),
            ((_f32(0.49999997),), 0),
            ((_f32(-0.49999997),), 0),
        ]
        self.check(self.A32, "a32", "c01abcfe", ("s0",), "s2", signed)
        self.check(self.A32, "a32", "401abcfe", ("s0",), "s2", [((_f32(2.5),), 3)])
        self.check(
            self.A32,
            "a32",
            "c01bbcfe",
            ("d0",),
            "s2",
            [((_f64(3.5),), 4)],
        )
        self.check(
            self.A32,
            "t32",
            "bcfec01a",
            ("s0",),
            "s2",
            [((_f32(2.5),), 3)],
            thumb=True,
        )

    def test_neon_vrinta_and_vcvta(self):
        lanes = (0.5, -2.5, 2.5, 1.25)
        q0 = _lanes([_f32(x) for x in lanes], 32)
        self.check(
            self.A32,
            "a32",
            "4025baf3",
            ("q0",),
            "q1",
            [((q0,), _lanes([_f32(x) for x in (1.0, -3.0, 3.0, 1.0)], 32))],
        )
        self.check(
            self.A32,
            "a32",
            "4020bbf3",
            ("q0",),
            "q1",
            [
                (
                    (_lanes([_f32(x) for x in (0.5, 3.5, 2.5, 1.25)], 32),),
                    _lanes([1, 4, 3, 1], 32),
                )
            ],
        )

    def test_frinta(self):
        self.check(
            self.A64,
            "a64",
            "0140261e",
            ("s0",),
            "s1",
            [((_f32(x),), _f32(y)) for x, y in self.TIES],
        )
        self.check(
            self.A64,
            "a64",
            "0140661e",
            ("d0",),
            "d1",
            [((_f64(x),), _f64(y)) for x, y in self.TIES],
        )
        self.check(
            self.A64,
            "a64",
            "0188216e",
            ("q0",),
            "q1",
            [
                (
                    (_lanes([_f32(x) for x in (0.5, -2.5, 2.5, 1.25)], 32),),
                    _lanes([_f32(x) for x in (1.0, -3.0, 3.0, 1.0)], 32),
                )
            ],
        )
        self.check(
            self.A64,
            "a64",
            "0188616e",
            ("q0",),
            "q1",
            [
                (
                    (_lanes([_f64(-0.5), _f64(2.5)], 64),),
                    _lanes([_f64(-1.0), _f64(3.0)], 64),
                )
            ],
        )

    def test_frintn_still_rounds_ties_to_even(self):
        self.check(
            self.A64, "a64", "0140241e", ("s0",), "s1", [((_f32(2.5),), _f32(2.0))]
        )

    def test_fcvtas_and_fcvtau(self):
        self.check(
            self.A64,
            "a64",
            "0100241e",
            ("s0",),
            "x1",
            [((_f32(-2.5),), 0xFFFFFFFD), ((_f32(0.5),), 1)],
        )
        self.check(
            self.A64,
            "a64",
            "0100649e",
            ("d0",),
            "x1",
            [((_f64(-2.5),), 0xFFFFFFFFFFFFFFFD)],
        )
        self.check(self.A64, "a64", "0100251e", ("s0",), "x1", [((_f32(2.5),), 3)])
        self.check(self.A64, "a64", "01c8215e", ("s0",), "s1", [((_f32(2.5),), 3)])
        self.check(
            self.A64,
            "a64",
            "01c8214e",
            ("q0",),
            "q1",
            [
                (
                    (_lanes([_f32(x) for x in (0.5, -2.5, 2.5, 1.25)], 32),),
                    _lanes([1, 0xFFFFFFFD, 3, 1], 32),
                )
            ],
        )
        self.check(
            self.A64,
            "a64",
            "01c8616e",
            ("q0",),
            "q1",
            [((_lanes([_f64(2.5), _f64(0.5)], 64),), _lanes([3, 1], 64))],
        )

    def test_vmaxnm(self):
        two, three = _f32(2.0), _f32(3.0)
        plus0, minus0 = 0, 0x80000000
        cases = [
            ((two, three), three),
            ((three, two), three),
            ((_f32(-2.0), _f32(-3.0)), _f32(-2.0)),
            ((plus0, minus0), plus0),
            ((minus0, plus0), plus0),
            ((self.INF, two), self.INF),
        ]
        self.check(self.A32, "a32", "811ac0fe", ("s1", "s2"), "s3", cases)
        self.check(self.A32, "t32", "c0fe811a", ("s1", "s2"), "s3", cases, thumb=True)

    def test_vminnm(self):
        cases = [
            ((_f64(2.0), _f64(3.0)), _f64(2.0)),
            ((0, 0x8000000000000000), 0x8000000000000000),
            ((0x8000000000000000, 0), 0x8000000000000000),
        ]
        self.check(self.A32, "a32", "423b81fe", ("d1", "d2"), "d3", cases)

    def test_neon_vmaxnm(self):
        q0 = _lanes([_f32(1.0), 0, _f32(-4.0), _f32(2.0)], 32)
        q1 = _lanes([_f32(0.5), 0x80000000, _f32(-5.0), _f32(3.0)], 32)
        expected = _lanes([_f32(1.0), 0, _f32(-4.0), _f32(3.0)], 32)
        self.check(
            self.A32, "a32", "524f00f3", ("q0", "q1"), "q2", [((q0, q1), expected)]
        )


class AngrLiftSourceTests(unittest.TestCase):
    """SmallWorld's angr engines find a lift's bytes by parameter name.

    They override angr's lift_vex, which isn't a public API, so a change in
    its parameters must not silently shift where the bytes come from.
    """

    def test_positional_and_keyword_arguments_bind_alike(self):
        from smallworld.emulators.angr.v8m import lift_source

        source = (0x1000, None, None, b"\x00\x00\xa0\xe1", 0)
        self.assertEqual(lift_source(source, {}), source)
        self.assertEqual(
            lift_source(
                (),
                {"offset": 0, "insn_bytes": source[3], "addr": 0x1000, "size": 4},
            ),
            source,
        )

    def test_a_renamed_parameter_raises(self):
        from smallworld.emulators.angr.v8m import lift_source

        def lift_vex(self, address=None, state=None, clemory=None, insn_bytes=None):
            pass

        with self.assertRaisesRegex(TypeError, "no parameter addr, offset"):
            lift_source((), {}, lift_vex)
        with self.assertRaisesRegex(TypeError, "lift_vex parameters have changed"):
            lift_source((), {"addr": 0x1000}, lift_vex)

    def test_the_engine_rewrites_a_lift_called_by_keyword(self):
        import angr
        import archinfo
        import pyvex

        from smallworld.emulators.angr.v8fp import V8FPEngine

        def rounding_modes(irsb):
            return {
                stmt.data.args[0].con.value
                for stmt in irsb.statements
                if isinstance(stmt, pyvex.stmt.WrTmp)
                and isinstance(stmt.data, pyvex.expr.Binop)
                and stmt.data.op == "Iop_RoundF32toInt"
            }

        vrinta = bytes.fromhex("400af8fe")  # vrinta.f32 s0, s0
        project = angr.load_shellcode(vrinta, archinfo.ArchARMEL(), load_address=0)
        engine = V8FPEngine(project)
        for kwargs in (
            {"addr": 0x1000, "insn_bytes": vrinta, "arch": project.arch},
            {"arch": project.arch, "insn_bytes": vrinta, "addr": 0x1000, "offset": 0},
        ):
            with self.subTest(kwargs=list(kwargs)):
                # Ties to even (0) becomes truncation (3) plus a correction.
                self.assertEqual(rounding_modes(engine.lift_vex(**kwargs)), {3})


class AngrUpstreamCanaryTests(unittest.TestCase):
    """angr, VEX and claripy still have the defects SmallWorld works around.

    Each test asserts an upstream defect a SmallWorld workaround depends on.
    A failure after an upgrade means upstream changed: review the named
    workaround, which may now be redundant or wrong, rather than changing the
    test to pass.
    """

    def lift(self, arch, code, thumb=False):
        import pyvex

        # angr lifts Thumb code at the odd address, one byte into the bytes.
        return pyvex.lift(
            bytes.fromhex(code),
            0x1001 if thumb else 0x1000,
            arch,
            bytes_offset=1 if thumb else 0,
            opt_level=1,
        )

    def test_vex_lifts_ties_away_rounding_as_ties_to_even(self):
        import archinfo
        import pyvex

        cases = (
            (archinfo.ArchARMEL(), "400af8fe", "Iop_RoundF32toInt"),  # vrinta
            (archinfo.ArchAArch64(), "0040261e", "Iop_RoundF32toInt"),  # frinta
            (archinfo.ArchAArch64(), "0000241e", "Iop_F32toI32S"),  # fcvtas
        )
        for arch, code, op in cases:
            with self.subTest(code=code):
                modes = [
                    stmt.data.args[0]
                    for stmt in self.lift(arch, code).statements
                    if isinstance(stmt, pyvex.stmt.WrTmp)
                    and isinstance(stmt.data, pyvex.expr.Binop)
                    and stmt.data.op == op
                ]
                self.assertEqual(
                    [str(mode) for mode in modes],
                    ["0x00000000"],
                    "VEX's ties-away lifting changed: review "
                    "smallworld/emulators/angr/v8fp.py's rounding rewrite",
                )

    def test_angr_has_no_maxnum_or_minnum(self):
        from angr.engines.vex.claripy import irop

        for op in ("MaxNumF32", "MaxNumF64", "MinNumF32", "MinNumF64"):
            with self.subTest(op=op):
                self.assertNotIn(
                    f"Iop_{op}",
                    irop.operations,
                    "angr runs maxNum/minNum now: review "
                    "smallworld/emulators/angr/v8fp.py's vmaxnm rewrite",
                )

    def test_vex_lifts_v8m_stack_limit_moves_as_nothing(self):
        import archinfo
        import pyvex

        # msr msplim, r0 (Thumb)
        irsb = self.lift(archinfo.ArchARMCortexM(), "80f30a88", thumb=True)
        self.assertEqual(
            [type(stmt) for stmt in irsb.statements],
            [pyvex.stmt.IMark],
            "VEX lifts msr msplim now: review smallworld/emulators/angr/v8m.py",
        )

    def test_vex_lifts_ldrexd_as_one_doubleword(self):
        import archinfo
        import pyvex

        # ldrexd r0, r1, [r2]
        irsb = self.lift(archinfo.ArchARMEL(), "9f0fb2e1")
        accesses = [
            irsb.tyenv.lookup(stmt.result)
            for stmt in irsb.statements
            if isinstance(stmt, pyvex.stmt.LLSC)
        ]
        self.assertEqual(
            accesses,
            ["Ity_I64"],
            "VEX's ldrexd lifting changed: review swap_exclusive_doublewords "
            "in smallworld/emulators/angr/be8.py",
        )

    def test_claripy_shares_one_object_between_live_nans(self):
        # NEW-015: documented in docs/concepts/emulators/angr.rst.
        held = claripy.BVV(0xFFFFFFFD, 32).raw_to_fp()
        other = claripy.BVV(0x7FC00002, 32).raw_to_fp()
        self.assertIs(
            other,
            held,
            "claripy keeps NaN bit patterns now: review NEW-015's warning in "
            "docs/concepts/emulators/angr.rst",
        )

    def test_claripy_quiets_single_precision_signalling_nans(self):
        # NEW-015: documented in docs/concepts/emulators/angr.rst. In a fresh
        # interpreter, since a NaN another test left alive would replace it.
        code = (
            "import claripy\n"
            "nan = claripy.BVV(0x7F800001, 32).raw_to_fp()\n"
            "print(nan.raw_to_bv().concrete_value)\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True
        )
        self.assertEqual(
            int(result.stdout),
            0x7FC00001,
            "claripy keeps signalling NaNs now: review NEW-015's warning in "
            "docs/concepts/emulators/angr.rst",
        )


class AngrThumbTests(unittest.TestCase):
    """angr addresses Thumb code with bit 0 set; harnesses use the address."""

    # movs r0, #1; movs r1, #2; movs r2, #3; nop; movs r3, #7; nop
    THUMB = bytes.fromhex("0120" "0221" "0322" "00bf" "0723" "00bf")
    # cmp r0, r0; nop
    CMP = bytes.fromhex("000050e1" "00f020e3")

    def emulator(self, arch, code, pc, byteorder=platforms.Byteorder.LITTLE):
        platform = platforms.Platform(arch, byteorder)
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.write_register("pc", pc)
        for reg in ("r0", "r1", "r2", "r3"):
            emu.write_register(reg, 0)
        return emu

    def hooked_run(self, arch, pc, unhook=False):
        emu = self.emulator(arch, self.THUMB, pc)
        seen = []
        emu.hook_instruction(0x1002, lambda e: seen.append(e.read_register("r0")))
        if unhook:
            emu.unhook_instruction(0x1002)
        emu.add_exit_point(0x1006)
        emu.run()
        return seen

    def test_instruction_hook_fires_on_m_profile(self):
        for arch in (platforms.Architecture.ARM_V7M, platforms.Architecture.ARM_V8M):
            with self.subTest(arch=arch):
                self.assertEqual(self.hooked_run(arch, 0x1000), [1])

    def test_instruction_unhook_on_m_profile(self):
        self.assertEqual(
            self.hooked_run(platforms.Architecture.ARM_V7M, 0x1000, unhook=True), []
        )

    def test_instruction_hook_fires_in_a_profile_thumb_code(self):
        self.assertEqual(self.hooked_run(platforms.Architecture.ARM_V7A, 0x1001), [1])

    def test_exit_point_in_a_profile_thumb_code(self):
        emu = self.emulator(platforms.Architecture.ARM_V7A, self.THUMB, 0x1001)
        emu.add_exit_point(0x1006)
        emu.run()
        self.assertEqual(emu.read_register("pc"), 0x1006)
        self.assertEqual(emu.read_register("r3"), 0)

    def test_pc_reads_without_the_thumb_bit(self):
        emu = self.emulator(platforms.Architecture.ARM_V7A, self.THUMB, 0x1001)
        emu.add_exit_point(0x1006)
        emu.step()
        self.assertEqual(emu.read_register("pc"), 0x1002)
        self.assertTrue(emu.get_isa_mode())
        # Writing back the even pc keeps Thumb state, as on Unicorn.
        emu.write_register("pc", 0x1002)
        self.assertTrue(emu.get_isa_mode())
        emu.step()
        self.assertEqual(emu.read_register("r1"), 2)

    def test_r15_is_the_pc(self):
        # r15 names the same register, so it gets the same Thumb handling.
        for arch, pc in (
            (platforms.Architecture.ARM_V7M, 0x1000),
            (platforms.Architecture.ARM_V7A, 0x1001),
        ):
            with self.subTest(arch=arch.name):
                emu = self.emulator(arch, self.THUMB, 0x1000)
                emu.write_register("r15", pc)
                emu.add_exit_point(0x1006)
                emu.run()
                self.assertEqual(emu.read_register("r2"), 3)
                self.assertEqual(emu.read_register("r15"), 0x1006)

    def test_bl_into_hooked_thumb_function(self):
        # blx 0x1100 (into Thumb); mov r0, #5
        code = bytes.fromhex("3e0000fa" "0500a0e3")
        emu = self.emulator(platforms.Architecture.ARM_V7A, code, 0x1000)
        seen = []
        emu.hook_function(0x1100, lambda e: seen.append(e.get_isa_mode()))
        emu.add_exit_point(0x1008)
        emu.run()
        self.assertEqual(seen, [True])
        # The hook returns to the ARM caller.
        self.assertEqual(emu.read_register("r0"), 5)
        self.assertFalse(emu.get_isa_mode())

    def test_set_thumb_before_and_after_initialization(self):
        emu = self.emulator(platforms.Architecture.ARM_V7A, self.THUMB, 0x1000)
        self.assertFalse(emu.get_isa_mode())
        emu.set_isa_mode(1)
        self.assertTrue(emu.get_isa_mode())
        emu.add_exit_point(0x1006)
        emu.step()
        self.assertEqual(emu.read_register("r0"), 1)
        emu.set_isa_mode(0)
        self.assertFalse(emu.get_isa_mode())
        self.assertEqual(emu.read_register("pc"), 0x1002)

    def test_m_profile_is_thumb_only(self):
        emu = self.emulator(platforms.Architecture.ARM_V7M, self.THUMB, 0x1000)
        self.assertTrue(emu.get_isa_mode())
        with self.assertRaises(exceptions.ConfigurationError):
            emu.set_isa_mode(0)

    def test_get_thumb_needs_arm32(self):
        emu = emulators.AngrEmulator(
            platforms.Platform(
                platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
            )
        )
        with self.assertRaises(exceptions.ConfigurationError):
            emu.get_isa_mode()

    def test_cpsr_holds_flags_and_thumb_state(self):
        emu = self.emulator(platforms.Architecture.ARM_V7A, self.CMP, 0x1000)
        emu.add_exit_point(0x1008)
        emu.step()
        # Z and C, in SVC mode with A, I and F masked, in ARM state
        self.assertEqual(emu.read_register("cpsr"), 0x600001D3)
        emu.write_register("cpsr", 0x88070030)
        # N, Q and GE[2:0] stick, mode bits read fixed, and T moves pc.
        self.assertEqual(emu.read_register("cpsr"), 0x880701F3)
        self.assertTrue(emu.get_isa_mode())
        self.assertEqual(emu.read_register("pc"), 0x1004)

    def test_cpsr_before_initialization_sets_thumb_state(self):
        emu = self.emulator(platforms.Architecture.ARM_V7A, self.THUMB, 0x1000)
        emu.write_register("cpsr", 0x20)
        self.assertTrue(emu.get_isa_mode())
        emu.add_exit_point(0x1006)
        emu.step()
        self.assertEqual(emu.read_register("r0"), 1)
        self.assertEqual(emu.read_register("cpsr") & 0x20, 0x20)

    def test_be8_cpsr_reports_big_endian_data(self):
        emu = self.emulator(
            platforms.Architecture.ARM_V7A, self.CMP, 0x1000, platforms.Byteorder.BIG
        )
        emu.add_exit_point(0x1008)
        emu.step()
        self.assertEqual(emu.read_register("cpsr") & 0x200, 0x200)


class AngrArmIpTests(unittest.TestCase):
    """ip is r12 on angr arm32, not pc.

    The machdef passed "ip" to archinfo, which resolves it to pc, its
    generic instruction pointer.
    """

    PLATFORMS = (
        (platforms.Architecture.ARM_V5T, platforms.Byteorder.LITTLE),
        (platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE),
        (platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE),
        (platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG),
    )

    @staticmethod
    def emulator(arch, byteorder):
        emu = emulators.AngrEmulator(platforms.Platform(arch, byteorder))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, bytes(8))
        emu.write_register("r12", 0x1234)
        emu.write_register("pc", 0x1000)
        emu.initialize()
        return emu

    def test_ip_reads_r12(self):
        for arch, byteorder in self.PLATFORMS:
            with self.subTest(arch=arch.name, byteorder=byteorder.name):
                emu = self.emulator(arch, byteorder)
                self.assertEqual(emu.read_register("ip"), 0x1234)

    def test_ip_writes_r12(self):
        for arch, byteorder in self.PLATFORMS:
            with self.subTest(arch=arch.name, byteorder=byteorder.name):
                emu = self.emulator(arch, byteorder)
                emu.write_register("ip", 0x5678)
                self.assertEqual(emu.read_register("r12"), 0x5678)
                self.assertEqual(emu.read_register("pc"), 0x1000)


class M68KAngrTests(unittest.TestCase):
    platform = platforms.Platform(platforms.Architecture.M68K, platforms.Byteorder.BIG)

    # cas.l d1,d2,(a0); seq d3; nop
    CAS = bytes.fromhex("0ed0008157c34e71")

    def _cas(self, d1):
        emu = emulators.AngrEmulator(self.platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, self.CAS)
        emu.map_memory(0x2000, 0x1000)
        emu.write_memory_content(0x2000, bytes.fromhex("11223344"))
        for name, value in (("a0", 0x2000), ("d1", d1), ("d2", 0x55667788), ("d3", 0)):
            emu.write_register(name, value)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(self.CAS))
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        return emu

    def test_cas_is_refused(self):
        # cas branches within its own p-code, which angr can't run
        for d1 in (0x11223344, 0x11223345):
            with self.subTest(d1=hex(d1)):
                with self.assertRaises(exceptions.EmulationExecFailure) as raised:
                    self._cas(d1)
                self.assertEqual(raised.exception.pc, 0x1000)

    @unittest.expectedFailure
    def test_cas(self):
        for d1, memory, d3 in (
            (0x11223344, "55667788", 0xFF),
            (0x11223345, "11223344", 0),
        ):
            with self.subTest(d1=hex(d1)):
                emu = self._cas(d1)
                self.assertEqual(emu.read_memory_content(0x2000, 4).hex(), memory)
                self.assertEqual(emu.read_register("d3") & 0xFF, d3)


class PandaSetupFailureTests(unittest.TestCase):
    """An exception while PANDA sets up its CPU reaches PandaEmulator's
    constructor instead of leaving it waiting forever."""

    SCRIPT = """
import os
from smallworld import emulators, platforms
from smallworld.emulators.panda.machdefs import PandaMachineDef

def configure_cpu(self, panda_obj, panda_cpu):
    raise RuntimeError("configure_cpu failed")

PandaMachineDef.configure_cpu = configure_cpu
try:
    emulators.PandaEmulator(
        platforms.Platform(platforms.Architecture.X86_64, platforms.Byteorder.LITTLE)
    )
except RuntimeError as e:
    print(e, flush=True)
    os._exit(0)
os._exit(1)
"""

    def test_setup_exception_is_raised(self):
        # A separate process, since one process can't run two PANDAs.
        cwd = os.path.abspath(os.path.dirname(__file__))
        try:
            result = subprocess.run(
                wrap_python_command(["python3", "-c", self.SCRIPT]),
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            self.fail("PandaEmulator hung after a setup exception")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"configure_cpu failed", result.stdout)


# Upstream QEMU has no SH-2A CPU model at all - only the SH-4 ones - so sh2a
# runs on the `sh7264` model that nix/patches/panda-qemu-sh2a.patch adds along
# with the SH-2A instruction set.
@platform_tests(
    "panda",
    unsupported={
        **{
            name: "Not supported by Panda"
            for name in (
                "amd64_avx512",
                "avr8",
                "loongarch32",
                "loongarch64",
                "m68k",
                "micromips",
                "micromipsel",
                "msp430",
                "msp430x",
                "ppcvle",
                "riscv32",
                "riscv64",
                "sparc32",
                "v850",
                "x86_16",
                "xtensa",
                "xtensabe",
                "xtensa_esp8266",
                "xtensa_esp32",
            )
        },
        **{
            name: "The patched QEMU models SH-2A and SH-4, but not SH-1 or SH-2."
            for name in ("sh1", "sh2")
        },
        **{
            name: "PANDA's BE32 is word-invariant, which SmallWorld doesn't model"
            for name in ("armv4be", "armv4tbe", "armv5tbe")
        },
    },
)
class PandaMachdefTests(unittest.TestCase):
    def run_test(self, platform):
        platdef = platforms.PlatformDef.for_platform(platform)
        machdef = emulators.panda.machdefs.PandaMachineDef.for_platform(platform)

        regs_needed = set(platdef.registers.keys())
        regs_needed -= machdef._registers.keys()
        regs_needed = set(filter(lambda x: not x.startswith("spr_"), regs_needed))
        if platdef.pc_register != "pc":
            regs_needed -= set(["pc"])

        self.assertEqual(
            len(regs_needed),
            0,
            msg=f"Panda machine def for {platform} is missing registers {regs_needed}",
        )

        extra_regs = set(machdef._registers.keys())
        extra_regs -= platdef.registers.keys()

        self.assertEqual(
            len(extra_regs),
            0,
            msg=f"Panda machine def for {platform} has extra registers {extra_regs}",
        )
        # Actually checking the Panda emulator can't happen here,
        # since I can't create multiple Panda emulators in one process
        cwd = os.path.abspath(os.path.dirname(__file__))
        script = cwd + os.sep + "unit-panda.py"
        cmd = ["python3", script, platform.architecture.name, platform.byteorder.name]
        failure = None
        try:
            subprocess.run(
                wrap_python_command(cmd),
                cwd=cwd,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        except subprocess.CalledProcessError as e:
            failure = e.stderr.decode()
        if failure is not None:
            self.fail(f"Not all registers for {platform} handled by Panda:\n{failure}")


@platform_tests(
    "ghidra",
    unsupported={
        **{name: "Not supported by ghidra" for name in ("amd64_avx512",)},
        "ppcvle": "Upstream Ghidra has no 32-bit e200 language",
    },
)
class GhidraMachdefTests(unittest.TestCase):
    def run_test(self, platform):
        platdef = platforms.PlatformDef.for_platform(platform)
        emu = emulators.ghidra.GhidraEmulator(platform)

        # Due to import issues, you can't access GhidraMachineDef directly
        machdef = emu.machdef

        regs_needed = set(platdef.registers.keys())
        regs_needed -= machdef._registers.keys()
        if platdef.pc_register != "pc":
            regs_needed -= set(["pc"])

        self.assertEqual(
            len(regs_needed),
            0,
            msg=f"Ghidra machine def for {platform} is missing registers {regs_needed}",
        )

        extra_regs = set(machdef._registers.keys())
        extra_regs -= platdef.registers.keys()

        self.assertEqual(
            len(extra_regs),
            0,
            msg=f"Ghidra machine def for {platform} has extra registers {extra_regs}",
        )

        bad_regs = set()
        for reg in platdef.registers.keys():
            try:
                emu.read_register(reg)
            except exceptions.UnsupportedRegisterError:
                continue
            except:
                bad_regs.add(reg)
        self.assertEqual(
            len(bad_regs),
            0,
            msg=f"Ghidra did not handle the following registers for {platform}: {bad_regs}",
        )


class PlatformDefMetadataTests(unittest.TestCase):
    """PlatformDef metadata that silently degrades disassembly/analysis.

    Each of these is pure config on a platform definition (no backend), so
    assert the values directly.
    """

    @staticmethod
    def _pdef(arch):
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        return platforms.PlatformDef.for_platform(platform)

    def test_armv6m_uses_thumb_capstone_mode(self):
        # SW-081: the Thumb platform inherited CS_MODE_ARM, so a disassembler
        # built from capstone_mode decoded ARM instead of Thumb.
        pdef = self._pdef(platforms.Architecture.ARM_V6M)
        self.assertEqual(
            pdef.capstone_mode, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS
        )

    def test_armv7r_has_v7_ghidra_language_id(self):
        # SW-164: v7R inherited None, skipping the p-code use/def analysis.
        pdef = self._pdef(platforms.Architecture.ARM_V7R)
        self.assertEqual(pdef.ghidra_language_id, "ARM:LE:32:v7")

    def test_loongarch_conditional_branches_include_bnez(self):
        # SW-165: bnez was missing next to its beqz counterpart.
        pdef = self._pdef(platforms.Architecture.LOONGARCH64)
        self.assertIn("bnez", pdef.conditional_branch_mnemonics)

    def test_msp430_conditional_branches_include_jne_jnz(self):
        # SW-166: jne/jnz (jump-if-not-equal) were missing.
        pdef = self._pdef(platforms.Architecture.MSP430)
        self.assertLessEqual({"jne", "jnz"}, pdef.conditional_branch_mnemonics)

    def test_tricore_capstone_mode_decodes_tricore_1_6(self):
        # The emulators run TriCore 1.6.1; a TriCore 1.3 decoder couldn't
        # decode the instructions it added, such as fret and div.u.
        pdef = self._pdef(platforms.Architecture.TRICORE)
        md = capstone.Cs(pdef.capstone_arch, pdef.capstone_mode)
        for code, mnemonic in (("0070", "fret"), ("4b101122", "div.u")):
            with self.subTest(mnemonic=mnemonic):
                insns = list(md.disasm(bytes.fromhex(code), 0x1000))
                self.assertEqual([i.mnemonic for i in insns], [mnemonic])


class GhidraMachdefLanguageIdTests(unittest.TestCase):
    """The SLEIGH language id belongs to PlatformDef, not the machine defs.

    ``GhidraMachineDef.language_id`` is a property that reads
    ``PlatformDef.ghidra_language_id``, so the id has one home shared by the
    Ghidra emulator and the p-code use/def analysis. A machine def that
    declares its own ``language_id`` shadows that property, and the failure
    is silent and one-sided: the emulator keeps working off the literal
    while the platform definition reports ``None`` to everyone else. That
    regressed once already, when the SuperH machine defs were written in
    parallel with the refactor that centralized the ids, so assert it.
    """

    @classmethod
    def setUpClass(cls):
        # machdefs/machdef.py imports Ghidra Java classes at module scope,
        # so the JVM must be up before the module can be imported at all.
        _ensure_pyghidra_started()

    @staticmethod
    def _machdefs():
        """Every GhidraMachineDef subclass, abstract bases included."""
        import smallworld.emulators.ghidra.machdefs  # noqa: F401  (registers them)
        from smallworld.emulators.ghidra.machdefs.machdef import GhidraMachineDef

        found, stack = [], list(GhidraMachineDef.__subclasses__())
        while stack:
            machdef = stack.pop()
            found.append(machdef)
            stack.extend(machdef.__subclasses__())
        return found

    def test_no_machdef_declares_its_own_language_id(self):
        shadowed = sorted(
            machdef.__name__
            for machdef in self._machdefs()
            if "language_id" in vars(machdef)
        )
        self.assertEqual(
            shadowed,
            [],
            msg=f"machine defs shadowing the language_id property: {shadowed}; "
            f"set ghidra_language_id on the platform definition instead",
        )

    def test_every_machdef_resolves_its_platform_language_id(self):
        from smallworld.emulators.ghidra.machdefs.machdef import GhidraMachineDef

        checked = 0
        for machdef in self._machdefs():
            arch = getattr(machdef, "arch", None)
            byteorder = getattr(machdef, "byteorder", None)
            if not isinstance(arch, platforms.Architecture) or not isinstance(
                byteorder, platforms.Byteorder
            ):
                # A shared base (e.g. SuperH4MachineDef) that leaves one of
                # them abstract; find_subclass never selects it.
                continue
            checked += 1
            with self.subTest(machdef=machdef.__name__):
                platdef = platforms.PlatformDef.for_platform(
                    platforms.Platform(arch, byteorder)
                )
                self.assertIsNotNone(
                    platdef.ghidra_language_id,
                    msg=f"{machdef.__name__} is selectable for {arch}:{byteorder} "
                    f"but {type(platdef).__name__} defines no ghidra_language_id",
                )
                # Read the property off the class rather than constructing:
                # GhidraMachineDef.__init__ loads the SLEIGH language, which
                # is far more work than resolving the id it is asked for.
                resolved = GhidraMachineDef.language_id.fget(machdef)
                self.assertEqual(resolved, platdef.ghidra_language_id)

        # Guard against the loop silently skipping everything.
        self.assertGreater(checked, 0, msg="no concrete machine defs found")


SPARC32_PLATFORM = platforms.Platform(
    platforms.Architecture.SPARC32, platforms.Byteorder.BIG
)


def _sparc32_add(rd, rs1, rs2):
    """Encode `add %rs1, %rs2, %rd` (register numbers, %i0 = 24)."""
    return (2 << 30) | (rd << 25) | (rs1 << 14) | rs2


class _SPARC32SetO0(state.models.sparc32.SPARC32Model):
    """Sets %o0 and returns; runs in the caller's register window."""

    name = "sparc32_unit_test_set_o0"
    platform = SPARC32_PLATFORM
    abi = platforms.ABI.NONE

    def model(self, emulator):
        emulator.write_register("o0", 0x99)


class UnicornSPARCPatchTests(unittest.TestCase):
    """Unicorn SPARC32 needs SmallWorld's translator patches, which upstream
    Unicorn (and its PyPI wheel) lacks."""

    def test_bundled_unicorn_has_fixes(self):
        from smallworld.emulators.unicorn.machdefs import sparc

        self.assertTrue(sparc.unicorn_has_sparc_fixes())

    def test_unpatched_unicorn_is_refused(self):
        from smallworld.emulators.unicorn.machdefs import sparc

        with mock.patch.object(sparc, "unicorn_has_sparc_fixes", return_value=False):
            with self.assertRaisesRegex(
                exceptions.ConfigurationError, "unicorn-sparc-dynamic-npc-hook"
            ):
                emulators.UnicornEmulator(SPARC32_PLATFORM)


class SPARC32Tests(unittest.TestCase):
    """SPARC register windows and returns behave alike on every backend.

    The program calls a function that opens a register window, writes a
    local, computes its result in %i0 and returns through `ret; restore`.
    The caller's %l and %i registers must come back unchanged, and the
    result must arrive in the caller's %o0.  The checks cover the faults
    each backend needs worked around:

    - Unicorn 2.1.4 sent every jmpl-based return (`ret`, `retl`) to
      address 1 while a code hook was installed (fixed by
      nix/patches/unicorn-sparc-dynamic-npc-hook.patch);
    - Ghidra's `save`/`restore` lose %l2 and %l7, and skip the window copy
      unless DECOMPILE_MODE is 0;
    - angr turns the p-code Ghidra emits after a `call` into a second
      successor.
    """

    ENTRY = 0x1000
    EXIT = 0x1008
    MODEL = 0x2000
    CODE = {
        0x1000: 0x40000004,  # call 0x1010
        0x1004: 0x01000000,  # nop (delay slot)
        0x1008: 0x01000000,  # exit point
        0x1010: 0x9DE3BFA0,  # save %sp, -96, %sp
        0x1014: 0xA4102007,  # mov 7, %l2
        0x1018: _sparc32_add(24, 24, 24),  # add %i0, %i0, %i0
        0x101C: 0x81C7E008,  # ret
        0x1020: 0x81E80000,  # restore (delay slot)
    }
    INITIAL = {
        "o0": 0x15,
        "l2": 0x22,
        "l3": 0x33,
        "l6": 0x66,
        "l7": 0x77,
        "i0": 0x44,
        "sp": 0x8000,
    }
    EXPECTED = {
        "o0": 0x2A,
        "l2": 0x22,
        "l3": 0x33,
        "l6": 0x66,
        "l7": 0x77,
        "i0": 0x44,
        "sp": 0x8000,
        "pc": 0x1008,
    }

    def _image(self, code):
        image = bytearray(max(code) + 4 - self.ENTRY)
        for address, word in code.items():
            offset = address - self.ENTRY
            image[offset : offset + 4] = struct.pack(">I", word)
        return bytes(image)

    def _load(self, emu, code):
        emu.map_memory(self.ENTRY, 0x1000)
        emu.write_code(self.ENTRY, self._image(code))
        # Stack below %sp only.  Ghidra keeps its register-window bank at
        # 0x8000 in the register space; mapping RAM there once hid a bug that
        # treated those stores as memory writes.
        emu.map_memory(0x7000, 0x1000)
        for name, value in self.INITIAL.items():
            emu.write_register(name, value)
        emu.write_register("pc", self.ENTRY)
        emu.add_exit_point(self.EXIT)

    def _run(self, emu, step):
        if step:
            for _ in range(20):
                try:
                    emu.step_instruction()
                except exceptions.EmulationStop:
                    return
                if emu.read_register("pc") == self.EXIT:
                    return
            self.fail("did not reach the exit point")
        else:
            try:
                emu.run()
            except exceptions.EmulationStop:
                pass

    def _check_call(self, make_emulator):
        for step in (False, True):
            with self.subTest(step=step):
                emu = make_emulator()
                self._load(emu, self.CODE)
                self._run(emu, step)
                got = {name: emu.read_register(name) for name in self.EXPECTED}
                self.assertEqual(
                    {k: hex(v) for k, v in got.items()},
                    {k: hex(v) for k, v in self.EXPECTED.items()},
                )

    def _check_model_return(self, make_emulator):
        # A model returns to %o7 + 8, past the call and its delay slot.
        emu = make_emulator()
        code = {
            0x1000: 0x40000000 | ((self.MODEL - 0x1000) >> 2),  # call MODEL
            0x1004: 0x01000000,  # nop (delay slot)
            0x1008: 0x01000000,  # exit point
        }
        self._load(emu, code)
        _SPARC32SetO0(self.MODEL).apply(emu)
        self._run(emu, step=False)
        self.assertEqual(emu.read_register("pc"), self.EXIT)
        self.assertEqual(emu.read_register("o0"), 0x99)

    def test_platformdef(self):
        pdef = platforms.PlatformDef.for_platform(SPARC32_PLATFORM)
        self.assertEqual(pdef.registers["sp"].parent, "o6")
        self.assertEqual(pdef.registers["fp"].parent, "i6")
        self.assertLessEqual({"ret", "retl", "call", "ba,a"}, pdef.delay_slot_mnemonics)
        self.assertIn("bne,a", pdef.conditional_branch_mnemonics)
        self.assertNotIn("ba", pdef.conditional_branch_mnemonics)

        md = capstone.Cs(pdef.capstone_arch, pdef.capstone_mode)
        mnemonics = [i.mnemonic for i in md.disasm(self._image(self.CODE), self.ENTRY)]
        self.assertEqual(
            mnemonics,
            ["call", "nop", "nop", "unimp", "save", "mov", "add", "ret", "restore"],
        )

    def test_unicorn_call(self):
        self._check_call(lambda: emulators.UnicornEmulator(SPARC32_PLATFORM))

    def test_unicorn_model_return(self):
        self._check_model_return(lambda: emulators.UnicornEmulator(SPARC32_PLATFORM))

    def test_angr_call(self):
        self._check_call(lambda: emulators.AngrEmulator(SPARC32_PLATFORM))

    def test_angr_model_return(self):
        self._check_model_return(lambda: emulators.AngrEmulator(SPARC32_PLATFORM))

    def test_angr_window_copy_fix(self):
        # Without the fix, Ghidra's p-code hands back %l3's value for %l2
        # and %l6's for %l7; make sure the test above would catch that.
        from smallworld.emulators.angr.machdefs import sparc as angr_sparc

        emu = emulators.AngrEmulator(SPARC32_PLATFORM)
        self._load(emu, self.CODE)
        with mock.patch.object(angr_sparc, "_fix_window_copies", lambda irsb: None):
            self._run(emu, step=False)
        self.assertEqual(emu.read_register("l2"), 0x33)
        self.assertEqual(emu.read_register("l7"), 0x66)

    def test_ghidra_call(self):
        _ensure_pyghidra_started()
        self._check_call(lambda: emulators.GhidraEmulator(SPARC32_PLATFORM))

    def test_ghidra_model_return(self):
        _ensure_pyghidra_started()
        self._check_model_return(lambda: emulators.GhidraEmulator(SPARC32_PLATFORM))

    def test_ghidra_window_copy_fix(self):
        _ensure_pyghidra_started()
        emu = emulators.GhidraEmulator(SPARC32_PLATFORM)
        self._load(emu, self.CODE)
        with mock.patch.object(type(emu.machdef), "fixes_pcode", False):
            self._run(emu, step=False)
        self.assertEqual(emu.read_register("l2"), 0x33)
        self.assertEqual(emu.read_register("l7"), 0x66)


def _sparc32_op3(rd, op3, rs1, imm=None, rs2=0):
    """Encode a format-3 (op 2) instruction with an immediate or %rs2."""
    word = (2 << 30) | (rd << 25) | (op3 << 19) | (rs1 << 14)
    if imm is None:
        return word | rs2
    return word | (1 << 13) | (imm & 0x1FFF)


_SPARC32_NOP = 0x01000000

_SPARC32_CMP_G0_0 = _sparc32_op3(0, 0x14, 0, 0)  # subcc %g0, 0, %g0: sets Z


def _sparc32_mov(imm, rd):
    return _sparc32_op3(rd, 0x02, 0, imm)  # or %g0, imm, %rd


def _sparc32_wr_y(rs1):
    return _sparc32_op3(0, 0x30, rs1, 0)  # wr %rs1, 0, %y


class SPARC32BackendDifferenceTests(unittest.TestCase):
    """Pins where the SPARC32 backends knowingly differ (see support.rst)."""

    ENTRY = 0x1000

    def _load(self, emu, code, exit_point):
        emu.map_memory(self.ENTRY, 0x1000)
        image = bytearray(max(code) + 4 - self.ENTRY)
        for address, word in code.items():
            offset = address - self.ENTRY
            image[offset : offset + 4] = struct.pack(">I", word)
        emu.write_code(self.ENTRY, bytes(image))
        for name in ("o0", "o1", "o2", "g1"):
            emu.write_register(name, 0)
        emu.write_register("pc", self.ENTRY)
        emu.add_exit_point(exit_point)

    def _emulators(self):
        def ghidra():
            _ensure_pyghidra_started()
            return emulators.GhidraEmulator(SPARC32_PLATFORM)

        return {
            "unicorn": lambda: emulators.UnicornEmulator(SPARC32_PLATFORM),
            "angr": lambda: emulators.AngrEmulator(SPARC32_PLATFORM),
            "ghidra": ghidra,
        }

    def _run(self, emu):
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass

    def _step_from(self, emu, address):
        """Step until pc is `address`, then step once more; the new pc."""
        # angr cannot read registers before its first step.
        if address != self.ENTRY:
            for _ in range(8):
                emu.step_instruction()
                if emu.read_register("pc") == address:
                    break
            self.assertEqual(emu.read_register("pc"), address)
        try:
            emu.step_instruction()
        except exceptions.EmulationStop:
            pass
        return emu.read_register("pc")

    # cmp sets Z, so `bne,a` is not taken and annuls its slot at 0x100c.
    UNTAKEN_BNE_A = {
        0x1000: _SPARC32_CMP_G0_0,
        0x1004: _SPARC32_NOP,
        0x1008: 0x32800004,  # bne,a 0x1018
        0x100C: _sparc32_mov(2, 8),  # annulled
        0x1010: _sparc32_mov(1, 8),
        0x1014: _SPARC32_NOP,
        0x1018: _SPARC32_NOP,  # exit point
    }
    BA_A = {
        0x1000: 0x30800003,  # ba,a 0x100c
        0x1004: _sparc32_mov(2, 8),  # annulled
        0x1008: _sparc32_mov(3, 8),  # skipped
        0x100C: _sparc32_mov(1, 8),
        0x1010: _SPARC32_NOP,
        0x1014: _SPARC32_NOP,
        0x1018: _SPARC32_NOP,  # exit point
    }

    def test_annulled_branch_run(self):
        for name, make in self._emulators().items():
            for label, code in (("bne,a", self.UNTAKEN_BNE_A), ("ba,a", self.BA_A)):
                with self.subTest(emulator=name, branch=label):
                    emu = make()
                    self._load(emu, code, 0x1018)
                    self._run(emu)
                    self.assertEqual(emu.read_register("o0"), 1)

    def test_annulled_branch_step(self):
        # Stepping an annulled branch on Unicorn also runs the instruction
        # after the annulled slot; angr and Ghidra stop before it.
        expected = {
            "unicorn": {"bne,a": (0x1014, 1), "ba,a": (0x1010, 1)},
            "angr": {"bne,a": (0x1010, 0), "ba,a": (0x100C, 0)},
            "ghidra": {"bne,a": (0x1010, 0), "ba,a": (0x100C, 0)},
        }
        for name, make in self._emulators().items():
            for label, code, branch in (
                ("bne,a", self.UNTAKEN_BNE_A, 0x1008),
                ("ba,a", self.BA_A, 0x1000),
            ):
                with self.subTest(emulator=name, branch=label):
                    emu = make()
                    self._load(emu, code, 0x1018)
                    pc = self._step_from(emu, branch)
                    self.assertEqual(
                        (pc, emu.read_register("o0")), expected[name][label]
                    )

    MULSCC = {
        0x1000: _SPARC32_CMP_G0_0,
        0x1004: _sparc32_wr_y(0),  # Y = 0: the low bit is clear
        0x1008: _SPARC32_NOP,
        0x100C: _SPARC32_NOP,
        0x1010: _SPARC32_NOP,
        0x1014: _sparc32_mov(5, 8),
        0x1018: _sparc32_mov(3, 9),
        0x101C: _sparc32_op3(10, 0x24, 8, rs2=9),  # mulscc %o0, %o1, %o2
        0x1020: _SPARC32_NOP,
        0x1024: _SPARC32_NOP,  # exit point
    }

    def test_mulscc(self):
        for name, make in self._emulators().items():
            for step in (False, True):
                with self.subTest(emulator=name, step=step):
                    emu = make()
                    self._load(emu, self.MULSCC, 0x1024)
                    if name == "angr":
                        # Refused at the mulscc, after the code before it.
                        with self.assertRaises(
                            exceptions.EmulationExecInvalidFailure
                        ) as ctx:
                            if step:
                                for _ in range(10):
                                    emu.step_instruction()
                            else:
                                emu.run()
                        self.assertEqual(ctx.exception.pc, 0x101C)
                        self.assertIn("mulscc", ctx.exception.args[0])
                        self.assertEqual(emu.read_register("o1"), 3)
                    else:
                        if step:
                            self._step_from(emu, 0x101C)
                        else:
                            self._run(emu)
                        self.assertEqual(emu.read_register("o2"), 2)

    def test_divide_overflow(self):
        # Y:0 = 0x20_00000000, divided by 16, does not fit in 32 bits.  V8
        # saturates (Unicorn); Ghidra's sleigh truncates (angr and Ghidra).
        code = {
            0x1000: _sparc32_mov(0x20, 1),
            0x1004: _sparc32_wr_y(1),
            0x1008: _SPARC32_NOP,
            0x100C: _SPARC32_NOP,
            0x1010: _SPARC32_NOP,
            0x1014: _sparc32_op3(8, 0x0E, 0, 16),  # udiv %g0, 16, %o0
            0x1018: _sparc32_op3(9, 0x0F, 0, 16),  # sdiv %g0, 16, %o1
            0x101C: _SPARC32_NOP,
            0x1020: _SPARC32_NOP,  # exit point
        }
        expected = {
            "unicorn": (0xFFFFFFFF, 0x7FFFFFFF),
            "angr": (0, 0),
            "ghidra": (0, 0),
        }
        for name, make in self._emulators().items():
            with self.subTest(emulator=name):
                emu = make()
                self._load(emu, code, 0x1020)
                self._run(emu)
                self.assertEqual(
                    (emu.read_register("o0"), emu.read_register("o1")),
                    expected[name],
                )

    def test_npc_unsupported(self):
        for name, make in self._emulators().items():
            with self.subTest(emulator=name):
                emu = make()
                code = {self.ENTRY: _SPARC32_NOP, self.ENTRY + 4: _SPARC32_NOP}
                self._load(emu, code, self.ENTRY + 8)
                emu.step_instruction()  # angr reads registers only after a step
                with self.assertRaises(exceptions.UnsupportedRegisterError):
                    emu.read_register("npc")
                with self.assertRaises(exceptions.UnsupportedRegisterError):
                    emu.write_register("npc", 0x2000)

    def test_symbolic_save_refused(self):
        _ensure_pyghidra_started()
        emu = emulators.ghidra.GhidraSymbolicEmulator(SPARC32_PLATFORM)
        code = SPARC32Tests.CODE
        self._load(emu, code, SPARC32Tests.EXIT)
        emu.write_register("sp", 0x8000)
        with self.assertRaises(exceptions.EmulationExecInvalidFailure) as ctx:
            for _ in range(5):
                emu.step_instruction()
        self.assertEqual(ctx.exception.pc, 0x1010)  # save


class SPARC32ModelTests(unittest.TestCase):
    def test_errno(self):
        from smallworld.state.models.errno import ErrnoResolver

        resolver = ErrnoResolver.for_platform(SPARC32_PLATFORM, platforms.ABI.SYSTEMV)
        # Generic up to ERANGE, SunOS numbering above.
        self.assertEqual(resolver.get_label(34), "ERANGE")
        self.assertEqual(resolver.get_label(11), "EAGAIN")
        self.assertEqual(resolver.get_label(36), "EINPROGRESS")
        self.assertEqual(resolver.get_label(63), "ENAMETOOLONG")
        self.assertEqual(resolver.get_label(90), "ENOSYS")
        self.assertEqual(resolver.get_description(90), "Function not implemented")

    def test_open_flags(self):
        from smallworld.state.models.sparc32.systemv.posix.fcntl import SPARC32SysVOpen

        model = SPARC32SysVOpen(0x1000)
        # (readable, writable, create, truncate, append)
        self.assertEqual(model._decode_flags(0x202), (True, True, True, False, False))
        self.assertEqual(model._decode_flags(0x401), (False, True, False, True, False))
        self.assertEqual(model._decode_flags(0x009), (False, True, False, False, True))

    def test_sigprocmask_how(self):
        from smallworld.state.models.sparc32.systemv.posix.signal import (
            SPARC32SysVSigprocmask,
        )

        emu = emulators.UnicornEmulator(SPARC32_PLATFORM)
        emu.map_memory(0x4000, 0x1000)
        newset = 0x4000
        emu.write_memory(newset, b"\x01" + b"\0" * 127)
        model = SPARC32SysVSigprocmask(0x1000)
        model.allow_imprecise = True
        for how, mask in ((1, b"\x01"), (2, b"\x00"), (4, b"\x01")):
            with self.subTest(how=how):
                emu.write_register("o0", how)
                emu.write_register("o1", newset)
                emu.write_register("o2", 0)
                emu.write_register("o7", 0x2000)
                model.model(emu)
                self.assertEqual(emu.read_register("o0"), 0)
                self.assertEqual(model.sigmask[:1], mask)
        emu.write_register("o0", 3)
        emu.write_register("o1", newset)
        model.model(emu)
        self.assertEqual(emu.read_register("o0"), 0xFFFFFFFF)

    def test_v9_elf_refused(self):
        path = pathlib.Path(__file__).parent / "rela" / "rela.sparc32.elf"
        image = bytearray(path.read_bytes())
        for machine in (18, 43):
            with self.subTest(e_machine=machine):
                image[18:20] = machine.to_bytes(2, "big")
                with self.assertRaisesRegex(exceptions.ConfigurationError, "V8\\+/V9"):
                    state.memory.code.Executable.from_elf(
                        io.BytesIO(bytes(image)), platform=SPARC32_PLATFORM
                    )


class CoverageHarnessTests(unittest.TestCase):
    def test_wrap_python_command_passthrough_when_coverage_disabled(self):
        argv = [sys.executable, "demo.py"]

        self.assertEqual(wrap_python_command(argv, env={}), argv)

    def test_wrap_python_command_skips_non_python_commands(self):
        env = {"SMALLWORLD_COVERAGE": "1"}
        argv = ["afl-showmap", "--help"]

        self.assertEqual(wrap_python_command(argv, env=env), argv)

    def test_wrap_python_command_skips_inline_code(self):
        env = {"SMALLWORLD_COVERAGE": "1"}
        argv = [sys.executable, "-c", "print('demo')"]

        self.assertEqual(wrap_python_command(argv, env=env), argv)

    def test_wrap_python_command_wraps_module_invocation(self):
        env = {
            "SMALLWORLD_COVERAGE": "1",
            "SMALLWORLD_COVERAGE_RCFILE": "/tmp/demo-coveragerc",
        }
        argv = [sys.executable, "-m", "demo.module", "arg"]

        self.assertEqual(
            wrap_python_command(argv, env=env),
            [
                sys.executable,
                "-m",
                "coverage",
                "run",
                "--parallel-mode",
                "--rcfile",
                "/tmp/demo-coveragerc",
                "-m",
                "demo.module",
                "arg",
            ],
        )

    def test_wrap_python_command_preserves_interpreter_flags(self):
        env = {"SMALLWORLD_COVERAGE": "1"}
        argv = [sys.executable, "-B", "-X", "dev", "demo.py", "arg"]

        self.assertEqual(
            wrap_python_command(argv, env=env),
            [
                sys.executable,
                "-B",
                "-X",
                "dev",
                "-m",
                "coverage",
                "run",
                "--parallel-mode",
                "demo.py",
                "arg",
            ],
        )

    def test_wrap_python_command_does_not_double_wrap_coverage(self):
        env = {"SMALLWORLD_COVERAGE": "1"}
        argv = [
            sys.executable,
            "-B",
            "-m",
            "coverage",
            "run",
            "--parallel-mode",
            "demo.py",
        ]

        self.assertEqual(wrap_python_command(argv, env=env), argv)


class FrameworkHarnessTests(unittest.TestCase):
    def test_command_shell_logs_successful_subprocess_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "shell.log"
            with managed_output_logger(log_path) as logger:
                runner = CaseRunner(output_logger=logger)
                runner.active_case_id = "demo:shell"
                result = runner.command_shell(
                    "printf 'shell stdout\\n'; printf 'shell stderr\\n' >&2"
                )

            self.assertEqual(result.stdout, "shell stdout\n")
            self.assertEqual(result.stderr, "shell stderr\n")

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("case: demo:shell", log_text)
            self.assertIn(
                "command: printf 'shell stdout\\n'; printf 'shell stderr\\n' >&2",
                log_text,
            )
            self.assertIn("exit_code: 0", log_text)
            self.assertIn("shell stdout", log_text)
            self.assertIn("shell stderr", log_text)

    def test_command_shell_logs_failed_subprocess_output(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "shell-fail.log"
            with managed_output_logger(log_path) as logger:
                runner = CaseRunner(output_logger=logger)
                runner.active_case_id = "demo:shell-fail"
                with self.assertRaises(DetailedCalledProcessError):
                    runner.command_shell(
                        "printf 'shell stdout\\n'; printf 'shell stderr\\n' >&2; exit 2"
                    )

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("case: demo:shell-fail", log_text)
            self.assertIn("exit_code: 2", log_text)
            self.assertIn("shell stdout", log_text)
            self.assertIn("shell stderr", log_text)

    def test_run_cases_reports_skips(self):
        cases = [
            CaseSpec(
                id="demo:skip",
                tags=("demo",),
                run=lambda runner: None,
                skip_reason="not today",
            )
        ]
        stdout = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            result = run_cases(cases)

        self.assertEqual(result, 0)
        self.assertIn("Ran 1 cases", stdout.getvalue())
        self.assertIn("OK (skipped=1)", stdout.getvalue())

    def test_run_cases_reports_failures_and_continues(self):
        def fail(_: CaseRunner) -> None:
            raise AssertionError("boom")

        def succeed(_: CaseRunner) -> None:
            print("success path")

        cases = [
            CaseSpec(id="demo:bad", tags=("demo",), run=fail),
            CaseSpec(id="demo:good", tags=("demo",), run=succeed),
        ]
        stdout = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            result = run_cases(cases, verbose=True)

        self.assertEqual(result, 1)
        output = stdout.getvalue()
        self.assertIn("RUN  demo:bad", output)
        self.assertIn("FAIL demo:bad", output)
        self.assertIn("boom", output)
        self.assertIn("RUN  demo:good", output)
        self.assertIn("PASS demo:good", output)
        self.assertIn("FAILED (failures=1, skipped=0)", output)

    def test_summaries_json_contains_case_metadata(self):
        cases = [
            CaseSpec(
                id="demo:meta",
                tags=("demo", "meta"),
                run=lambda runner: None,
                skip_reason="skip me",
                weight=3,
                description="demo case",
            )
        ]

        payload = json.loads(summaries_json(cases))
        self.assertEqual(
            payload,
            [
                {
                    "description": "demo case",
                    "id": "demo:meta",
                    "skip_reason": "skip me",
                    "tags": ["demo", "meta"],
                    "weight": 3,
                }
            ],
        )

    def test_stable_shards_is_deterministic(self):
        cases = [
            CaseSpec(id="demo:one", tags=("demo",), run=lambda runner: None, weight=4),
            CaseSpec(id="demo:two", tags=("demo",), run=lambda runner: None, weight=3),
            CaseSpec(
                id="demo:three", tags=("demo",), run=lambda runner: None, weight=2
            ),
            CaseSpec(id="demo:four", tags=("demo",), run=lambda runner: None, weight=1),
        ]

        first = stable_shards(cases, 2)
        second = stable_shards(cases, 2)

        self.assertEqual(
            [[case.id for case in shard] for shard in first],
            [[case.id for case in shard] for shard in second],
        )
        self.assertEqual(
            [sum(case.weight for case in shard) for shard in first],
            [5, 5],
        )

    def test_manifest_shards_remain_balanced(self):
        from harness.manifest import all_cases

        shards = stable_shards(all_cases(), 50)
        weights = [sum(case.weight for case in shard) for shard in shards]

        self.assertLessEqual(max(weights) - min(weights), 1)

    def test_stable_shards_balances_with_measured_timings(self):
        cases = [
            CaseSpec(id="demo:slow", tags=("demo",), run=lambda runner: None),
            CaseSpec(id="demo:mid", tags=("demo",), run=lambda runner: None),
            CaseSpec(id="demo:fast", tags=("demo",), run=lambda runner: None),
            CaseSpec(id="demo:new", tags=("demo",), run=lambda runner: None, weight=2),
        ]
        # demo:new is unmeasured, so it is costed at the measured median
        # (20.0) times its weight (2) and lands on its own shard first.
        timings = {"demo:slow": 30.0, "demo:mid": 20.0, "demo:fast": 10.0}

        shards = stable_shards(cases, 2, timings=timings)

        self.assertEqual(
            [[case.id for case in shard] for shard in shards],
            [["demo:fast", "demo:new"], ["demo:mid", "demo:slow"]],
        )

    def test_run_cases_records_timings(self):
        cases = [
            CaseSpec(id="demo:timed", tags=("demo",), run=lambda runner: None),
            CaseSpec(
                id="demo:skipped",
                tags=("demo",),
                run=lambda runner: None,
                skip_reason="skip",
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            timings_path = pathlib.Path(tmp) / "timings.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                result = run_cases(cases, timings_path=timings_path)
            payload = json.loads(timings_path.read_text())
            loaded = load_case_timings(timings_path)

        self.assertEqual(result, 0)
        self.assertEqual(set(payload), {"demo:timed"})
        self.assertGreaterEqual(payload["demo:timed"], 0.0)
        self.assertEqual(loaded, payload)

    def test_load_case_timings_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "does-not-exist.json"
            self.assertEqual(load_case_timings(missing), {})


class IntegrationHarnessTests(unittest.TestCase):
    def test_matches_supports_substrings_regexes_and_invalid_regexes(self):
        integration = _load_local_module("integration_matches_test", "integration.py")

        self.assertTrue(
            integration._matches("square:amd64", ("scenario", "square"), ["square"])
        )
        self.assertTrue(
            integration._matches("square:amd64", ("scenario",), ["^square:"])
        )
        self.assertTrue(integration._matches("demo[list]", ("scenario",), ["demo["]))
        self.assertFalse(
            integration._matches("square:amd64", ("scenario",), ["^strlen:"])
        )

    def test_main_validates_shard_arguments(self):
        integration = _load_local_module(
            "integration_validation_test", "integration.py"
        )

        scenarios = [
            (
                ["integration.py", "--shard-index", "0"],
                "both --shard-index and --shard-count are required together",
            ),
            (
                ["integration.py", "--shard-index", "0", "--shard-count", "0"],
                "--shard-count must be greater than zero",
            ),
            (
                ["integration.py", "--shard-index", "2", "--shard-count", "2"],
                "--shard-index must be in [0, --shard-count)",
            ),
        ]

        with mock.patch.object(integration, "all_cases", return_value=[]):
            for argv, message in scenarios:
                with self.subTest(argv=argv):
                    with mock.patch.object(sys, "argv", argv):
                        with self.assertRaises(SystemExit) as error:
                            integration.main()
                    self.assertEqual(str(error.exception), message)

    def test_list_json_outputs_machine_readable_metadata(self):
        integration = _load_local_module("integration_json_test", "integration.py")
        cases = [
            CaseSpec(
                id="demo:list",
                tags=("demo", "json"),
                run=lambda runner: None,
                skip_reason="skip",
                weight=2,
                description="json case",
            )
        ]
        stdout = io.StringIO()

        with mock.patch.object(integration, "all_cases", return_value=cases):
            with mock.patch.object(
                sys, "argv", ["integration.py", "--list", "--format", "json"]
            ):
                with contextlib.redirect_stdout(stdout):
                    result = integration.main()

        self.assertEqual(result, 0)
        self.assertEqual(
            json.loads(stdout.getvalue()),
            [
                {
                    "description": "json case",
                    "id": "demo:list",
                    "skip_reason": "skip",
                    "tags": ["demo", "json"],
                    "weight": 2,
                }
            ],
        )

    def test_main_reports_when_filters_match_nothing(self):
        integration = _load_local_module("integration_nomatch_test", "integration.py")
        cases = [CaseSpec(id="demo:list", tags=("demo",), run=lambda runner: None)]
        stdout = io.StringIO()

        with mock.patch.object(integration, "all_cases", return_value=cases):
            with mock.patch.object(
                sys, "argv", ["integration.py", "--filter", "^missing:"]
            ):
                with contextlib.redirect_stdout(stdout):
                    result = integration.main()

        self.assertEqual(result, 0)
        self.assertIn(
            "No integration cases matched the current selection.", stdout.getvalue()
        )


class HarnessLoggingTests(unittest.TestCase):
    def test_run_cases_logs_main_output_to_file_and_console(self):
        def run_case(_: CaseRunner) -> None:
            print("case stdout")
            print("case stderr", file=sys.stderr)

        cases = [
            CaseSpec(
                id="demo:ok",
                tags=("demo",),
                run=run_case,
            )
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "logs" / "integration.log"
            stdout = io.StringIO()
            stderr = io.StringIO()

            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                result = run_cases(cases, verbose=True, log_path=log_path)

            self.assertEqual(result, 0)
            self.assertIn("RUN  demo:ok", stdout.getvalue())
            self.assertIn("PASS demo:ok", stdout.getvalue())
            self.assertIn("Ran 1 cases", stdout.getvalue())
            self.assertIn("OK", stdout.getvalue())
            self.assertIn("case stdout", stdout.getvalue())
            self.assertIn("case stderr", stderr.getvalue())

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("RUN  demo:ok", log_text)
            self.assertIn("PASS demo:ok", log_text)
            self.assertIn("case stdout", log_text)
            self.assertIn("case stderr", log_text)

    def test_case_runner_logs_successful_subprocess_output(self):
        script = (
            "import sys; "
            "print('child stdout'); "
            "print('child stderr', file=sys.stderr)"
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "subprocess.log"
            with managed_output_logger(log_path) as logger:
                runner = CaseRunner(output_logger=logger)
                runner.active_case_id = "demo:child"
                result = runner.command([sys.executable, "-c", script])

            self.assertEqual(result.stdout, "child stdout\n")
            self.assertEqual(result.stderr, "child stderr\n")

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("case: demo:child", log_text)
            self.assertIn("exit_code: 0", log_text)
            self.assertIn("--- stdout ---\nchild stdout\n", log_text)
            self.assertIn("--- stderr ---\nchild stderr\n", log_text)

    def test_case_runner_logs_failed_subprocess_output(self):
        script = (
            "import sys; "
            "print('child stdout'); "
            "print('child stderr', file=sys.stderr); "
            "raise SystemExit(3)"
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "failure.log"
            with managed_output_logger(log_path) as logger:
                runner = CaseRunner(output_logger=logger)
                runner.active_case_id = "demo:fail"
                with self.assertRaises(DetailedCalledProcessError):
                    runner.command([sys.executable, "-c", script])

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("case: demo:fail", log_text)
            self.assertIn("exit_code: 3", log_text)
            self.assertIn("child stdout", log_text)
            self.assertIn("child stderr", log_text)

    def test_integration_list_writes_output_log(self):
        integration = _load_local_module(
            "integration_output_log_test",
            "integration.py",
        )

        cases = [
            CaseSpec(
                id="demo:list",
                tags=("demo", "list"),
                run=lambda runner: None,
            )
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = pathlib.Path(temp_dir) / "integration.log"
            log_path.write_text("stale data\n", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()

            with mock.patch.object(integration, "all_cases", return_value=cases):
                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "integration.py",
                        "--list",
                        "--output-log",
                        str(log_path),
                    ],
                ):
                    with (
                        contextlib.redirect_stdout(stdout),
                        contextlib.redirect_stderr(stderr),
                    ):
                        result = integration.main()

            self.assertEqual(result, 0)
            self.assertEqual(stderr.getvalue(), "")
            self.assertIn("demo:list\tdemo,list", stdout.getvalue())

            log_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn("stale data", log_text)
            self.assertIn("demo:list\tdemo,list", log_text)


class RunCaseHarnessTests(unittest.TestCase):
    def test_script_path_for_case_returns_legacy_script(self):
        run_case = _load_local_module("run_case_legacy_test", "run_case.py")

        path = run_case.script_path_for_case("struct", "amd64")

        self.assertEqual(path, TESTS_DIR / "struct" / "struct.amd64.py")

    def test_script_path_for_case_falls_back_to_ghidra_script(self):
        run_case = _load_local_module("run_case_ghidra_test", "run_case.py")

        path = run_case.script_path_for_case("memhook", "amd64.pcode")

        self.assertEqual(path, TESTS_DIR / "memhook" / "memhook.amd64.ghidra.py")

    def test_script_path_for_case_reports_candidates_on_failure(self):
        run_case = _load_local_module("run_case_missing_test", "run_case.py")

        with self.assertRaises(FileNotFoundError) as error:
            run_case.script_path_for_case("missing.case", "amd64")

        message = str(error.exception)
        self.assertIn("no scenario entrypoint for `missing.case` / `amd64`", message)
        self.assertIn("Tried:", message)
        self.assertIn("tests/missing/case/case.amd64.py", message)

    def test_main_prefers_registered_scenarios(self):
        run_case = _load_local_module("run_case_registered_test", "run_case.py")

        with mock.patch.object(run_case, "maybe_run_registered_case", return_value=7):
            with mock.patch.object(sys, "argv", ["run_case.py", "square", "amd64"]):
                with mock.patch.object(run_case, "script_path_for_case") as script_path:
                    with mock.patch.object(
                        run_case.subprocess, "run"
                    ) as subprocess_run:
                        result = run_case.main()

        self.assertEqual(result, 7)
        script_path.assert_not_called()
        subprocess_run.assert_not_called()

    def test_main_executes_legacy_script_fallback(self):
        run_case = _load_local_module("run_case_fallback_test", "run_case.py")
        script = TESTS_DIR / "struct" / "struct.amd64.py"
        completed = types.SimpleNamespace(returncode=9)

        with mock.patch.object(
            run_case, "maybe_run_registered_case", return_value=None
        ):
            with mock.patch.object(
                run_case, "script_path_for_case", return_value=script
            ):
                with mock.patch.object(
                    run_case,
                    "wrap_python_command",
                    side_effect=lambda argv: ["wrapped", *argv],
                ) as wrap:
                    with mock.patch.object(
                        run_case.subprocess, "run", return_value=completed
                    ) as subprocess_run:
                        with mock.patch.object(
                            sys,
                            "argv",
                            ["run_case.py", "struct", "amd64", "arg1"],
                        ):
                            result = run_case.main()

        self.assertEqual(result, 9)
        wrap.assert_called_once_with([sys.executable, str(script), "arg1"])
        subprocess_run.assert_called_once_with(
            ["wrapped", sys.executable, str(script), "arg1"],
            cwd=TESTS_DIR,
            check=False,
        )


class FuzzScenarioTests(unittest.TestCase):
    def test_afl_registered_scenario_uses_forwarded_input_file(self):
        class FakeRegister:
            def __init__(self):
                self.value = None

            def set_content(self, value):
                self.value = value

        class FakeCPU:
            def __init__(self):
                self.pc = FakeRegister()
                self.a0 = FakeRegister()
                self.v0 = FakeRegister()

        class FakeHeap:
            def __init__(self, base, size):
                self.base = base
                self.size = size
                self.allocated_bytes = None

            def allocate_integer(self, *_args, **_kwargs):
                return 0x2345

            def allocate_bytes(self, value, _label):
                self.allocated_bytes = value

        class FakeMachine:
            last_instance = None

            def __init__(self):
                self.added = []
                self.fuzz_call = None
                FakeMachine.last_instance = self

            def add(self, member):
                self.added.append(member)

            def fuzz_with_file(
                self,
                emulator,
                input_callback,
                input_file_path,
                crash_callback=None,
                always_validate=False,
                iterations=1,
            ):
                self.fuzz_call = {
                    "emulator": emulator,
                    "input_callback": input_callback,
                    "input_file_path": input_file_path,
                    "crash_callback": crash_callback,
                    "always_validate": always_validate,
                    "iterations": iterations,
                }

        fake_smallworld = types.SimpleNamespace(
            logging=types.SimpleNamespace(setup_logging=lambda **_kwargs: None),
            platforms=types.SimpleNamespace(
                Byteorder={"LITTLE": object(), "BIG": object()}
            ),
            state=types.SimpleNamespace(
                Machine=FakeMachine,
                cpus=types.SimpleNamespace(
                    CPU=types.SimpleNamespace(for_platform=lambda _platform: FakeCPU())
                ),
                memory=types.SimpleNamespace(
                    heap=types.SimpleNamespace(BumpAllocator=FakeHeap),
                ),
            ),
        )

        fake_platform = object()
        fake_code = object()
        fake_emulator = types.SimpleNamespace(add_exit_point=lambda _addr: None)
        seed_path = "/tmp/seed-input"

        with mock.patch.dict(sys.modules, {"smallworld": fake_smallworld}):
            with mock.patch.object(
                fuzz_scenario, "make_platform", return_value=fake_platform
            ):
                with mock.patch.object(
                    fuzz_scenario, "_load_code", return_value=fake_code
                ):
                    with mock.patch.object(
                        fuzz_scenario, "_configure_argument"
                    ) as configure_argument:
                        with mock.patch.object(
                            fuzz_scenario, "make_emulator", return_value=fake_emulator
                        ):
                            with mock.patch.object(
                                sys,
                                "argv",
                                ["run_case.py", "fuzz.afl_fuzz", "mipsel", "@@"],
                            ):
                                result = fuzz_scenario.run_case(
                                    "fuzz.afl_fuzz", "mipsel", [seed_path]
                                )

        self.assertEqual(result, 0)
        self.assertIsNotNone(FakeMachine.last_instance)
        self.assertEqual(
            FakeMachine.last_instance.fuzz_call["input_file_path"],
            seed_path,
        )
        configure_argument.assert_called_once()


try:
    import styx_emulator as _styx_emulator  # noqa: F401

    _STYX_AVAILABLE = True
except Exception:
    _STYX_AVAILABLE = False


try:
    import triton as _triton  # noqa: F401

    _TRITON_AVAILABLE = True
except Exception:
    _TRITON_AVAILABLE = False

# Triton only gained RISC-V support after (some of) its PyPI releases, so
# feature-detect ARCH.RV64 and skip RISCV64 checks on older builds.
_TRITON_HAS_RISCV = (
    _TRITON_AVAILABLE and hasattr(_triton, "ARCH") and hasattr(_triton.ARCH, "RV64")
)


@unittest.skipUnless(_TRITON_AVAILABLE, "triton not installed")
class TritonMachdefTests(unittest.TestCase):
    def run_test(self, platform):
        platdef = platforms.PlatformDef.for_platform(platform)
        machdef = emulators.triton.machdefs.TritonMachineDef.for_platform(platform)

        # Unlike the Unicorn machdef, we do NOT require Triton to cover every
        # platform register: Triton models a subset of some architectures (e.g.
        # ARM32 has no VFP/banked registers). We do require that (a) the machdef
        # never names a register the platform doesn't define, and (b) reading
        # any platform register either works or raises the dedicated
        # UnsupportedRegisterError (never some other exception).
        extra_regs = set(machdef._registers.keys()) - platdef.registers.keys()
        self.assertEqual(
            len(extra_regs),
            0,
            msg=f"Triton machine def for {platform} has extra registers {extra_regs}",
        )

        emu = emulators.TritonEmulator(platform)
        bad_regs = set()
        for reg in platdef.registers.keys():
            try:
                emu.read_register(reg)
            except exceptions.UnsupportedRegisterError:
                continue
            except Exception as e:
                print(f" {reg} {e}")
                bad_regs.add(reg)
        self.assertEqual(
            len(bad_regs),
            0,
            msg=f"Triton did not handle the following registers for {platform}: {bad_regs}",
        )

    def test_triton_amd64(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_amd64_avx512(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.X86_64_AVX512, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_i386(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.X86_32, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_aarch64(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv4t(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V4T, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv4(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V4, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv5t(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V5T, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv6k(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V6K, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv6m(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V6M, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv7m(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv7em(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V7EM, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv7r(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V7R, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv7a(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv8m(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V8M, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv8r(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V8R, platforms.Byteorder.LITTLE
            )
        )

    def test_triton_armv8a(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.ARM_V8A, platforms.Byteorder.LITTLE
            )
        )

    @unittest.skipUnless(_TRITON_HAS_RISCV, "installed triton lacks RISC-V support")
    def test_triton_riscv32(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.RISCV32, platforms.Byteorder.LITTLE
            )
        )

    @unittest.skipUnless(_TRITON_HAS_RISCV, "installed triton lacks RISC-V support")
    def test_triton_riscv64(self):
        self.run_test(
            platforms.Platform(
                platforms.Architecture.RISCV64, platforms.Byteorder.LITTLE
            )
        )

    def _assert_rejects(self, arch, byteorder):
        platform = platforms.Platform(arch, byteorder)
        with self.assertRaises(exceptions.ConfigurationError):
            emulators.triton.machdefs.TritonMachineDef.for_platform(platform)

    def test_mips_raises_configuration_error(self):
        self._assert_rejects(platforms.Architecture.MIPS32, platforms.Byteorder.BIG)

    def test_ppc_raises_configuration_error(self):
        self._assert_rejects(platforms.Architecture.POWERPC32, platforms.Byteorder.BIG)

    def test_m68k_raises_configuration_error(self):
        self._assert_rejects(platforms.Architecture.M68K, platforms.Byteorder.BIG)

    def test_xtensa_raises_configuration_error(self):
        self._assert_rejects(platforms.Architecture.XTENSA, platforms.Byteorder.LITTLE)

    def test_sparc32_raises_configuration_error(self):
        self._assert_rejects(platforms.Architecture.SPARC32, platforms.Byteorder.BIG)


@unittest.skipUnless(_TRITON_AVAILABLE, "triton not installed")
class TritonEmulatorTests(unittest.TestCase):
    """Black-box checks of the concrete TritonEmulator public surface."""

    def setUp(self):
        self.platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        self.emu = emulators.TritonEmulator(self.platform)

    def test_repr(self):
        self.assertIn("TritonEmulator", repr(self.emu))

    def test_map_memory_tracks_ranges(self):
        self.emu.map_memory(0x1000, 0x100)
        self.emu.map_memory(0x2000, 0x100)
        self.assertEqual(len(self.emu.get_memory_map()), 2)

    def test_unknown_register_rejected(self):
        with self.assertRaises(exceptions.UnsupportedRegisterError):
            self.emu.read_register_content("not_a_real_register")

    def test_symbolic_register_write_rejected(self):
        # The *concrete* emulator rejects symbolic values (contrast the symbolic
        # subclass, which accepts them).
        with self.assertRaises(exceptions.SymbolicValueError):
            self.emu.write_register_content("rdi", claripy.BVS("x", 64))

    def test_exit_point_bookkeeping(self):
        self.emu.add_exit_point(0x4000)
        self.assertIn(0x4000, self.emu.get_exit_points())

    def test_hook_instruction_records_locally(self):
        def cb(e):
            pass

        self.emu.hook_instruction(0x1000, cb)
        self.assertIs(self.emu.is_instruction_hooked(0x1000), cb)

    def test_register_roundtrip(self):
        self.emu.write_register_content("rdi", 0x1234)
        self.assertEqual(self.emu.read_register_content("rdi"), 0x1234)

    def test_memory_roundtrip(self):
        self.emu.write_memory_content(0x4000, b"\xde\xad\xbe\xef")
        self.assertEqual(self.emu.read_memory_content(0x4000, 4), b"\xde\xad\xbe\xef")

    def test_taint_roundtrip(self):
        self.emu.taint_register("rdi")
        self.assertTrue(self.emu.is_register_tainted("rdi"))
        self.emu.untaint_register("rdi")
        self.assertFalse(self.emu.is_register_tainted("rdi"))


@unittest.skipUnless(_TRITON_AVAILABLE, "triton not installed")
class TritonExecutionTests(unittest.TestCase):
    """End-to-end stepping checks: square(5) == 25 on every supported ISA.

    Uses minimal hand-assembled ``square`` snippets (imul/mul/mul) rather than
    the built ``tests/square/*.bin`` so the checks are self-contained.
    """

    def _square(self, arch, byteorder, code, arg_reg, res_reg, value=5, base=0x1000):
        platform = platforms.Platform(arch, byteorder)
        emu = emulators.TritonEmulator(platform)
        emu.write_code(base, code)
        emu.write_register_content("pc", base)
        emu.write_register_content(arg_reg, value)
        emu.add_exit_point(base + len(code))
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu.read_register_content(res_reg)

    def test_amd64(self):
        # imul edi, edi ; mov eax, edi
        self.assertEqual(
            self._square(
                platforms.Architecture.X86_64,
                platforms.Byteorder.LITTLE,
                bytes([0x0F, 0xAF, 0xFF, 0x89, 0xF8]),
                "rdi",
                "eax",
            ),
            25,
        )

    def test_i386(self):
        # imul edi, edi ; mov eax, edi
        self.assertEqual(
            self._square(
                platforms.Architecture.X86_32,
                platforms.Byteorder.LITTLE,
                bytes([0x0F, 0xAF, 0xFF, 0x89, 0xF8]),
                "edi",
                "eax",
            ),
            25,
        )

    def test_aarch64(self):
        # mul w0, w0, w0
        self.assertEqual(
            self._square(
                platforms.Architecture.AARCH64,
                platforms.Byteorder.LITTLE,
                bytes([0x00, 0x7C, 0x00, 0x1B]),
                "x0",
                "x0",
            ),
            25,
        )

    def test_armv7a(self):
        # mul r0, r0, r0
        self.assertEqual(
            self._square(
                platforms.Architecture.ARM_V7A,
                platforms.Byteorder.LITTLE,
                bytes([0x90, 0x00, 0x00, 0xE0]),
                "r0",
                "r0",
            ),
            25,
        )

    @unittest.skipUnless(_TRITON_HAS_RISCV, "installed triton lacks RISC-V support")
    def test_riscv32(self):
        # mul a0, a0, a0
        self.assertEqual(
            self._square(
                platforms.Architecture.RISCV32,
                platforms.Byteorder.LITTLE,
                bytes([0x33, 0x05, 0xA5, 0x02]),
                "a0",
                "a0",
            ),
            25,
        )

    @unittest.skipUnless(_TRITON_HAS_RISCV, "installed triton lacks RISC-V support")
    def test_riscv64(self):
        # mul a0, a0, a0
        self.assertEqual(
            self._square(
                platforms.Architecture.RISCV64,
                platforms.Byteorder.LITTLE,
                bytes([0x33, 0x05, 0xA5, 0x02]),
                "a0",
                "a0",
            ),
            25,
        )


@unittest.skipUnless(_TRITON_AVAILABLE, "triton not installed")
class TritonSymbolicTests(unittest.TestCase):
    """Checks for the linear symbolic TritonSymbolicEmulator."""

    def setUp(self):
        self.platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )

    def test_is_symbolic_and_constrained_emulator(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        self.assertIsInstance(emu, emulators.SymbolicEmulator)
        self.assertIsInstance(emu, emulators.ConstrainedEmulator)

    def test_symbolic_register_readback(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        emu.write_register_content("rdi", claripy.BVS("arg1", 64))
        val = emu.read_register_symbolic("rdi")
        self.assertTrue(val.symbolic)
        self.assertEqual(val.size(), 64)

    def test_read_content_raises_on_symbolic(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        emu.write_register_content("rdi", claripy.BVS("arg1", 64))
        with self.assertRaises(exceptions.SymbolicValueError):
            emu.read_register_content("rdi")

    def test_symbolic_square_and_solve(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        code = bytes([0x0F, 0xAF, 0xFF, 0x89, 0xF8])  # imul edi,edi ; mov eax,edi
        emu.write_code(0x1000, code)
        emu.write_register_content("pc", 0x1000)
        emu.write_register_content("rdi", claripy.BVS("arg1", 64))
        emu.add_exit_point(0x1000 + len(code))
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        eax = emu.read_register_symbolic("eax")
        self.assertTrue(eax.symbolic)
        # eax == arg1*arg1 (low 32 bits): 25 is reachable, 26 (a non-square) is not.
        self.assertTrue(emu.satisfiable([eax == claripy.BVV(25, eax.size())]))
        self.assertFalse(emu.satisfiable([eax == claripy.BVV(26, eax.size())]))

    def test_add_constraint_and_eval(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        emu.write_register_content("rdi", claripy.BVS("v", 64))
        rdi = emu.read_register_symbolic("rdi")
        emu.add_constraint(rdi == claripy.BVV(7, 64))
        self.assertEqual(emu.eval_atmost(rdi, 1), [7])

    def test_enable_branching_raises(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        with self.assertRaises(NotImplementedError):
            emu.enable_branching()

    def test_get_active_states_single(self):
        emu = emulators.TritonSymbolicEmulator(self.platform)
        states = list(emu.get_active_states())
        self.assertEqual(len(states), 1)
        self.assertIs(states[0], emu)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxMachdefTests(unittest.TestCase):
    """Sanity checks on the SmallWorld Styx machine definitions.

    Mirrors the shape of :class:`UnicornMachdefTests` but only covers the
    architectures Styx supports (32-bit ARM, 32-bit PowerPC and SuperH).
    """

    def _machdef_for(self, platform):
        return emulators.styx.machdefs.StyxMachineDef.for_platform(platform)

    def test_armv7em_machdef_resolves_fpu(self):
        # The Cortex-M4F target exposes its FPv4-SP registers.
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7EM, platforms.Byteorder.LITTLE
        )
        machdef = self._machdef_for(platform)
        for name in ("r0", "sp", "lr", "pc", "fpscr", "s0", "s31", "d0", "d15"):
            self.assertTrue(machdef.has_register(name))

    def test_armv5t_machdef_resolves(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V5T, platforms.Byteorder.LITTLE
        )
        machdef = self._machdef_for(platform)
        for name in ("r0", "r1", "r2", "sp", "lr", "pc", "cpsr"):
            self.assertTrue(machdef.has_register(name))

    def test_armv7a_machdef_resolves(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        machdef = self._machdef_for(platform)
        # Core ARM registers should all be addressable.
        for name in ("r0", "r1", "r2", "sp", "lr", "pc", "cpsr"):
            self.assertTrue(
                machdef.has_register(name),
                msg=f"armv7a machdef missing register '{name}'",
            )

    def test_ppc_machdef_resolves(self):
        platform = platforms.Platform(
            platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
        )
        machdef = self._machdef_for(platform)
        # Core PowerPC registers should all be addressable.
        for name in (
            "r0",
            "r1",
            "r3",
            "sp",
            "bp",
            "lr",
            "pc",
            "ctr",
            "cr0",
            "msr",
            "xer",
        ):
            self.assertTrue(
                machdef.has_register(name),
                msg=f"ppc machdef missing register '{name}'",
            )
        # FPRs and cr1-cr6 are intentionally unmapped: the PPC405 Pcode register
        # file can't access them, and the map is shared with the MPC860 core.
        self.assertFalse(machdef.has_register("f0"))
        self.assertFalse(machdef.has_register("cr3"))

    def test_sh2a_machdef_resolves(self):
        platform = platforms.Platform(
            platforms.Architecture.SUPERH_SH2A_FPU, platforms.Byteorder.BIG
        )
        machdef = self._machdef_for(platform)
        for name in ("r0", "r4", "sp", "fp", "pr", "ra", "lr", "pc", "sr", "tbr"):
            self.assertTrue(
                machdef.has_register(name),
                msg=f"sh2a machdef missing register '{name}'",
            )
        # `lr_register` is handed straight to Styx's own register lookup by
        # StyxEmulator.hook_function, and SuperHRegister has no Ra/Lr member -
        # so it must name the architectural register, not a SmallWorld alias.
        self.assertEqual(machdef.lr_register, "pr")
        # Only the double-precision pairs are reachable on this core; the fr
        # halves are computed in Python.  See the machdef's module docstring.
        self.assertTrue(machdef.has_register("dr0"))
        self.assertFalse(machdef.has_register("fr0"))

    def test_sh4_machdef_resolves_when_styx_is_patched(self):
        from smallworld.emulators.styx.machdefs.superh4 import STYX_SUPPORTS_SUPERH4

        for byteorder in (platforms.Byteorder.BIG, platforms.Byteorder.LITTLE):
            platform = platforms.Platform(platforms.Architecture.SUPERH_SH4, byteorder)
            if not STYX_SUPPORTS_SUPERH4:
                # nix/patches/styx-superh4-target.patch is not applied, so no
                # SH-4 machdef was registered at all.
                with self.assertRaises(exceptions.ConfigurationError):
                    self._machdef_for(platform)
                continue
            machdef = self._machdef_for(platform)
            for name in ("r0", "r4", "sp", "pr", "ra", "lr", "pc", "sr", "dr0"):
                self.assertTrue(
                    machdef.has_register(name),
                    msg=f"sh4 machdef missing register '{name}'",
                )
            self.assertEqual(machdef.lr_register, "pr")
            # SH-4 has no `tbr`, and styx's enum/arch spec cannot reach the
            # banked GPRs, ssr/spc/sgr/dbr or the alternate FP bank.
            for name in ("tbr", "ssr", "sgr", "r0_bank", "xd0", "xf0"):
                self.assertFalse(
                    machdef.has_register(name),
                    msg=f"sh4 machdef unexpectedly maps '{name}'",
                )

    def test_ppc64_raises_configuration_error(self):
        # Styx has no 64-bit PowerPC core, so POWERPC64 is unsupported.
        platform = platforms.Platform(
            platforms.Architecture.POWERPC64, platforms.Byteorder.BIG
        )
        with self.assertRaises(exceptions.ConfigurationError):
            self._machdef_for(platform)

    def test_aarch64_raises_configuration_error(self):
        platform = platforms.Platform(
            platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
        )
        with self.assertRaises(exceptions.ConfigurationError):
            self._machdef_for(platform)

    def test_amd64_raises_configuration_error(self):
        platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        with self.assertRaises(exceptions.ConfigurationError):
            self._machdef_for(platform)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxEmulatorTests(unittest.TestCase):
    """Black-box behavioural tests for :class:`StyxEmulator`.

    These tests exercise the public Emulator surface (register/memory I/O,
    bounds/exit-point bookkeeping, hook registration plumbing) without
    requiring an actual styx Processor to step instructions. Tests that need
    instruction execution are gated by the ``_STYX_AVAILABLE`` skip above.
    """

    def setUp(self):
        self.platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        self.emu = emulators.StyxEmulator(self.platform)

    def test_repr(self):
        self.assertIn("StyxEmulator", repr(self.emu))

    def test_map_memory_tracks_ranges(self):
        self.emu.map_memory(0x1000, 0x100)
        self.emu.map_memory(0x2000, 0x100)
        ranges = self.emu.get_memory_map()
        self.assertEqual(len(ranges), 2)

    def test_pending_register_writes_validate_name(self):
        # Unknown register names should fail eagerly even before _lazy_build.
        with self.assertRaises(exceptions.UnsupportedRegisterError):
            self.emu.write_register_content("not_a_real_register", 0)

    def test_symbolic_register_write_rejected(self):
        with self.assertRaises(exceptions.SymbolicValueError):
            self.emu.write_register_content("r0", claripy.BVS("x", 32))

    def test_symbolic_memory_write_rejected(self):
        with self.assertRaises(exceptions.SymbolicValueError):
            self.emu.write_memory_content(0x1000, claripy.BVS("x", 32))

    def test_exit_point_bookkeeping(self):
        self.emu.add_exit_point(0x4000)
        self.assertIn(0x4000, self.emu.get_exit_points())

    def test_hook_instruction_records_locally(self):
        called = []

        def cb(e):
            called.append(e)

        self.emu.hook_instruction(0x1000, cb)
        # The hookable mixin stores the function in ``instruction_hooks``.
        self.assertIs(self.emu.is_instruction_hooked(0x1000), cb)

    def test_ppc_cpu_model_selects_target(self):
        # The PowerPC machdef serves both Styx cores; cpu_model picks the
        # (Target, Backend) pair: PPC405 on Pcode, MPC860 on Unicorn.
        from styx_emulator.cpu import Backend
        from styx_emulator.processor import Target

        ppc = platforms.Platform(
            platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
        )
        default = emulators.StyxEmulator(ppc)
        self.assertEqual(
            (default._target, default._backend), (Target.Ppc4xx, Backend.Pcode)
        )
        ppc405 = emulators.StyxEmulator(ppc, cpu_model="ppc405")
        self.assertEqual(
            (ppc405._target, ppc405._backend), (Target.Ppc4xx, Backend.Pcode)
        )
        mpc860 = emulators.StyxEmulator(ppc, cpu_model="mpc860")
        self.assertEqual(
            (mpc860._target, mpc860._backend), (Target.Mpc8xx, Backend.Unicorn)
        )

    def test_unknown_cpu_model_rejected(self):
        ppc = platforms.Platform(
            platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
        )
        with self.assertRaises(exceptions.ConfigurationError):
            emulators.StyxEmulator(ppc, cpu_model="does-not-exist")


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxHookExecutionTests(unittest.TestCase):
    """Hooks that touch emulator state while Styx runs."""

    def _run(self, hook):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.StyxEmulator(platform)
        # ldr r0, [r1]; nop; nop
        emu.write_code(0x1000, bytes.fromhex("000091e5" "00f020e3" "00f020e3"))
        emu.write_register_content("pc", 0x1000)
        emu.write_register_content("r1", 0x2000)
        emu.add_exit_point(0x1008)
        hook(emu)
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu

    def test_instruction_hook_reads_and_writes_state(self):
        def hook(emu):
            emu.write_memory_content(0x2000, (7).to_bytes(4, "little"))

            def cb(e):
                e.write_register_content("r2", e.read_register_content("r0") + 1)
                e.write_memory_content(0x2100, e.read_memory_content(0x2000, 4))

            emu.hook_instruction(0x1004, cb)

        emu = self._run(hook)
        self.assertEqual(emu.read_register_content("r2"), 8)
        self.assertEqual(emu.read_memory_content(0x2100, 4), (7).to_bytes(4, "little"))

    def test_memory_read_hook_substitutes_value(self):
        def hook(emu):
            emu.hook_memory_read(
                0x2000, 0x2004, lambda e, addr, size, data: (42).to_bytes(4, "little")
            )

        self.assertEqual(self._run(hook).read_register_content("r0"), 42)

    def test_memory_read_hook_rejects_a_wrong_length(self):
        emus = []

        def hook(emu):
            emus.append(emu)
            emu.write_memory_content(0x2000, bytes(range(8)))
            emu.hook_memory_read(0x2000, 0x2004, lambda e, addr, size, data: bytes(8))

        with self.assertRaises(exceptions.EmulationError):
            self._run(hook)
        self.assertEqual(emus[0].read_memory_content(0x2004, 4), bytes(range(4, 8)))

    def test_hook_exception_reaches_the_caller(self):
        # Styx aborts the process on an exception from a hook.
        def hook(emu):
            def cb(e):
                raise ValueError("from the hook")

            emu.hook_instruction(0x1004, cb)

        with self.assertRaisesRegex(ValueError, "from the hook"):
            self._run(hook)

    def test_emulation_stop_from_a_hook_ends_the_run(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.StyxEmulator(platform)
        # nop; mov r3, #1; nop
        emu.write_code(0x1000, bytes.fromhex("00f020e3" "0130a0e3" "00f020e3"))
        emu.write_register_content("pc", 0x1000)
        emu.write_register_content("r3", 0)
        emu.add_exit_point(0x1008)

        def cb(e):
            raise exceptions.EmulationStop()

        emu.hook_instruction(0x1004, cb)
        emu.run()
        # Stopped before the hooked mov, as Unicorn does; ignoring the stop
        # would run on to the exit point.
        self.assertEqual(emu.read_register_content("pc"), 0x1004)
        self.assertEqual(emu.read_register_content("r3"), 0)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxArmHookRegisterTests(unittest.TestCase):
    """ARM register aliases and the status register inside Styx hooks.

    A hook reaches registers through the CPU it's handed, which knows only
    the core registers and the status register by their plain names, so
    aliases (ip, fp, r13, ...) and M-profile's xPSR were unreachable.
    """

    A_PROFILES = (platforms.Architecture.ARM_V6K, platforms.Architecture.ARM_V7A)
    M_PROFILES = (
        platforms.Architecture.ARM_V6M,
        platforms.Architecture.ARM_V7M,
        platforms.Architecture.ARM_V7EM,
    )
    ALIASES = {
        "sb": "r9",
        "sl": "r10",
        "fp": "r11",
        "ip": "r12",
        "r13": "sp",
        "r14": "lr",
    }

    def run_hooked(self, arch, cb):
        emu = emulators.StyxEmulator(
            platforms.Platform(arch, platforms.Byteorder.LITTLE)
        )
        if arch in self.M_PROFILES:
            emu.write_code(0x1000, bytes.fromhex("00bf00bf00bf"))
        else:
            emu.write_code(0x1000, bytes.fromhex("00f020e3" * 3))
        emu.write_register_content("pc", 0x1000)
        emu.add_exit_point(0x1008 if arch in self.A_PROFILES else 0x1004)
        emu.hook_instruction(0x1000, cb)
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu

    def test_aliases_in_a_hook(self):
        for arch in self.A_PROFILES + self.M_PROFILES:
            with self.subTest(arch=arch.name):
                seen = {}

                def cb(e):
                    for n, (alias, base) in enumerate(self.ALIASES.items()):
                        e.write_register_content(base, 0x100 + n)
                        seen[f"read {alias}"] = e.read_register_content(alias)
                        e.write_register_content(alias, 0x200 + n)
                        seen[f"write {alias}"] = e.read_register_content(base)
                    seen["read r15"] = e.read_register_content("r15")
                    seen["read pc"] = e.read_register_content("pc")

                self.run_hooked(arch, cb)
                for n, alias in enumerate(self.ALIASES):
                    self.assertEqual(seen[f"read {alias}"], 0x100 + n, alias)
                    self.assertEqual(seen[f"write {alias}"], 0x200 + n, alias)
                self.assertEqual(seen["read r15"], seen["read pc"])

    def test_a_profile_cpsr_in_a_hook(self):
        for arch in self.A_PROFILES:
            with self.subTest(arch=arch.name):
                seen = []
                emu = self.run_hooked(
                    arch, lambda e: seen.append(e.read_register_content("cpsr"))
                )
                self.assertEqual(seen, [emu.read_register_content("cpsr")])

    def test_m_profile_psr_in_a_hook(self):
        for arch in self.M_PROFILES:
            with self.subTest(arch=arch.name):
                seen = []

                def cb(e):
                    seen.append(e.read_register_content("psr"))
                    seen.append(e.read_register_content("cpsr"))

                emu = self.run_hooked(arch, cb)
                psr = emu.read_register_content("psr")
                # The xPSR's Thumb bit
                self.assertTrue(psr & (1 << 24))
                self.assertEqual(seen, [psr, psr])

    def test_fp_registers_in_a_hook_are_unsupported(self):
        for reg in ("s0", "d0", "fpscr"):
            for write in (False, True):
                with self.subTest(reg=reg, write=write):

                    def cb(e):
                        if write:
                            e.write_register_content(reg, 0)
                        else:
                            e.read_register_content(reg)

                    with self.assertRaisesRegex(
                        exceptions.UnsupportedRegisterError, "hooks can't reach"
                    ):
                        self.run_hooked(platforms.Architecture.ARM_V7EM, cb)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxThumbOnlyPcTests(unittest.TestCase):
    """Every name for pc keeps the Thumb bit on Thumb-only platforms.

    Only "pc" itself had bit 0 set on the way in, so an even address written
    as r15 or PC left the core in ARM state, which M-profile doesn't have.
    """

    def test_pc_names(self):
        for name in ("pc", "r15", "PC"):
            with self.subTest(name=name):
                emu = emulators.StyxEmulator(
                    platforms.Platform(
                        platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE
                    )
                )
                # movs r0, #1; movs r1, #2; movs r2, #3
                emu.write_code(0x1000, bytes.fromhex("012002210322"))
                emu.write_register_content(name, 0x1000)
                emu.add_exit_point(0x1006)
                try:
                    emu.run()
                except exceptions.EmulationExitpoint:
                    pass
                self.assertEqual(emu.read_register_content("r2"), 3)
                self.assertEqual(emu.read_register_content(name), 0x1006)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxArmHookReturnTests(unittest.TestCase):
    """A Styx function hook returns to its caller's instruction set.

    The return cleared bit 0 of lr on every platform but Thumb-only ones, so
    a model called from Thumb code returned in ARM state, decoded the caller
    as ARM and ran on past its exit point.
    """

    PLATFORMS = (platforms.Architecture.ARM_V5T, platforms.Architecture.ARM_V7A)

    def call_model(self, arch, code, pc, exit_point):
        emu = emulators.StyxEmulator(
            platforms.Platform(arch, platforms.Byteorder.LITTLE)
        )
        emu.write_code(0x1000, code)
        emu.write_code(0x1100, bytes(16))
        emu.write_register_content("r0", 0)
        emu.write_register_content("pc", pc)
        emu.add_exit_point(exit_point)
        emu.hook_function(0x1100, lambda e: None)
        steps = []

        def count(e):
            # A wrong return runs on forever; stop it instead.
            steps.append(e.read_register_content("pc"))
            if len(steps) > 16:
                raise exceptions.EmulationStop()

        emu.hook_instructions(count)
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu

    def test_thumb_caller_returns_in_thumb_state(self):
        # bl 0x1100; movs r0, #5
        for arch in self.PLATFORMS:
            with self.subTest(arch=arch.name):
                emu = self.call_model(
                    arch, bytes.fromhex("00f07ef80520"), 0x1001, 0x1006
                )
                self.assertEqual(emu.read_register_content("pc"), 0x1006)
                self.assertEqual(emu.read_register_content("r0"), 5)
                self.assertTrue(emu.read_register_content("cpsr") & 0x20)

    def test_arm_caller_returns_in_arm_state(self):
        # bl 0x1100; mov r0, #5
        for arch in self.PLATFORMS:
            with self.subTest(arch=arch.name):
                emu = self.call_model(
                    arch, bytes.fromhex("3e0000eb0500a0e3"), 0x1000, 0x1008
                )
                self.assertEqual(emu.read_register_content("pc"), 0x1008)
                self.assertEqual(emu.read_register_content("r0"), 5)
                self.assertFalse(emu.read_register_content("cpsr") & 0x20)


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxPowerPCExecutionTests(unittest.TestCase):
    """End-to-end execution checks for PowerPC on Styx.

    Loads the ``square`` test fixture (``mullw r3, r3, r3``) and runs it to an
    exit point, asserting the squared result lands back in ``r3``. The default
    core is the PPC405 (``Target.Ppc4xx``).
    """

    def _square_on(self, cpu_model, base=0x1000, value=5):
        platform = platforms.Platform(
            platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
        )
        emu = emulators.StyxEmulator(platform, cpu_model=cpu_model)
        code = (TESTS_DIR / "square" / "square.ppc.bin").read_bytes()
        emu.write_code(base, code)
        emu.write_register_content("pc", base)
        emu.write_register_content("r3", value)
        emu.add_exit_point(base + len(code))
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu.read_register_content("r3")

    def test_ppc405_squares_argument(self):
        self.assertEqual(self._square_on(None), 25)

    def test_mpc860_squares_argument(self):
        # MPC860 runs on the Unicorn backend (its Pcode path is unimplemented).
        self.assertEqual(self._square_on("mpc860"), 25)

    def _run_fuzz(self, user_input):
        # Runs the styx fuzz program (tests/fuzz/fuzz.ppc.bin) on MPC860, whose
        # firmware memory map leaves the bad-write target (0x12345678) unmapped
        # so the "bad!" trigger faults (PPC405 maps the full 4 GiB instead).
        platform = platforms.Platform(
            platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
        )
        emu = emulators.StyxEmulator(platform, cpu_model="mpc860")
        code = (TESTS_DIR / "fuzz" / "fuzz.ppc.bin").read_bytes()
        emu.write_code(0x1000, code)
        emu.write_memory_content(
            0x2000, len(user_input).to_bytes(4, "big") + user_input
        )
        emu.write_register_content("pc", 0x1000)
        emu.write_register_content("r3", 0x2000)
        emu.add_exit_point(0x1000 + 88)
        try:
            emu.run()
        except exceptions.EmulationExitpoint:
            pass
        return emu

    def test_mpc860_fuzz_benign_input_returns_zero(self):
        self.assertEqual(self._run_fuzz(b"goodgoodgood").read_register_content("r3"), 0)

    def test_mpc860_fuzz_trigger_input_crashes(self):
        # "bad!" + a 5th byte makes the program store to unmapped 0x12345678.
        with self.assertRaises(exceptions.EmulationError):
            self._run_fuzz(b"bad!AAAAAAAA")


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxFuzzScenarioTests(unittest.TestCase):
    """Mirror of :class:`FuzzScenarioTests` for the Styx fuzz scenario.

    Verifies that the registered ``styx.afl_fuzz`` scenario forwards the AFL
    input file path through to ``Machine.fuzz_with_file`` without actually
    invoking styxafl/afl-fuzz.
    """

    def test_afl_registered_scenario_uses_forwarded_input_file(self):
        try:
            from harness.scenarios import styx_fuzz as styx_fuzz_scenario
        except ImportError:
            self.skipTest("styx_fuzz scenario not registered")

        class FakeRegister:
            def __init__(self):
                self.value = None

            def set_content(self, value):
                self.value = value

        class FakeCPU:
            def __init__(self):
                self.pc = FakeRegister()
                self.r0 = FakeRegister()
                self.r1 = FakeRegister()

        class FakeHeap:
            def __init__(self, base, size):
                self.base = base
                self.size = size

            def allocate_integer(self, *_args, **_kwargs):
                return 0x2345

            def allocate_bytes(self, value, _label):
                pass

        class FakeMachine:
            last_instance = None

            def __init__(self):
                self.added = []
                self.fuzz_call = None
                FakeMachine.last_instance = self

            def add(self, member):
                self.added.append(member)

            def fuzz_with_file(
                self,
                emulator,
                input_callback,
                input_file_path,
                crash_callback=None,
                always_validate=False,
                iterations=1,
            ):
                self.fuzz_call = {
                    "emulator": emulator,
                    "input_callback": input_callback,
                    "input_file_path": input_file_path,
                    "crash_callback": crash_callback,
                    "always_validate": always_validate,
                    "iterations": iterations,
                }

        fake_smallworld = types.SimpleNamespace(
            logging=types.SimpleNamespace(setup_logging=lambda **_kwargs: None),
            platforms=types.SimpleNamespace(
                Byteorder={"LITTLE": object(), "BIG": object()}
            ),
            state=types.SimpleNamespace(
                Machine=FakeMachine,
                cpus=types.SimpleNamespace(
                    CPU=types.SimpleNamespace(for_platform=lambda _platform: FakeCPU())
                ),
                memory=types.SimpleNamespace(
                    heap=types.SimpleNamespace(BumpAllocator=FakeHeap),
                ),
            ),
        )

        fake_platform = object()
        fake_code = object()
        fake_emulator = types.SimpleNamespace(add_exit_point=lambda _addr: None)
        seed_path = "/tmp/seed-input-styx"

        with mock.patch.dict(sys.modules, {"smallworld": fake_smallworld}):
            with mock.patch.object(
                styx_fuzz_scenario, "make_platform", return_value=fake_platform
            ):
                with mock.patch.object(
                    styx_fuzz_scenario, "_load_code", return_value=fake_code
                ):
                    with mock.patch.object(
                        styx_fuzz_scenario, "_configure_argument"
                    ) as configure_argument:
                        with mock.patch.object(
                            styx_fuzz_scenario,
                            "make_emulator",
                            return_value=fake_emulator,
                        ):
                            with mock.patch.object(
                                sys,
                                "argv",
                                [
                                    "run_case.py",
                                    "styx.afl_fuzz",
                                    "armv7a",
                                    "@@",
                                ],
                            ):
                                result = styx_fuzz_scenario.run_case(
                                    "styx.afl_fuzz", "armv7a", [seed_path]
                                )

        self.assertEqual(result, 0)
        self.assertIsNotNone(FakeMachine.last_instance)
        self.assertEqual(
            FakeMachine.last_instance.fuzz_call["input_file_path"],
            seed_path,
        )
        configure_argument.assert_called_once()


class StaticBufferScenarioTests(unittest.TestCase):
    def test_riscv64_entry_offset_skips_compressed_breakpoint(self):
        code = (TESTS_DIR / "static_buf" / "static_buf.riscv64.bin").read_bytes()
        md = capstone.Cs(
            capstone.CS_ARCH_RISCV,
            capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC,
        )
        instructions = list(md.disasm(code, 0x1000))

        self.assertGreaterEqual(len(instructions), 2)
        self.assertEqual(instructions[0].mnemonic, "c.ebreak")
        self.assertEqual(instructions[1].address - instructions[0].address, 2)
        self.assertEqual(static_buf_scenario._SPECS["riscv64"].entry_offset, 2)


class DocumentationReferenceTests(unittest.TestCase):
    def test_documented_python_paths_exist(self):
        doc_files = [
            REPO_ROOT / "README.md",
            TESTS_DIR / "README.md",
            *sorted((REPO_ROOT / "docs").rglob("*.rst")),
            *sorted((REPO_ROOT / "docs").rglob("*.md")),
        ]
        missing: list[tuple[pathlib.Path, str]] = []

        for doc_file in doc_files:
            content = doc_file.read_text(encoding="utf-8")
            for match in sorted(
                set(re.findall(r"tests/[A-Za-z0-9_./-]+\.py", content))
            ):
                if not (REPO_ROOT / match).exists():
                    missing.append((doc_file, match))

        self.assertEqual(missing, [])


class RangeCollectionRemoveTests(unittest.TestCase):
    """Tests for utils.RangeCollection.remove_range."""

    def test_remove_range_clips_overhanging_range(self):
        # Removal starts inside an existing range but extends past its end;
        # the overlap must be clipped off the existing range.
        rc = utils.RangeCollection()
        rc.add_range((10, 20))
        rc.remove_range((15, 25))
        self.assertEqual(rc.ranges, [(10, 15)])

    def test_remove_range_exact_match(self):
        rc = utils.RangeCollection()
        rc.add_range((10, 20))
        rc.remove_range((10, 20))
        self.assertEqual(rc.ranges, [])

    def test_remove_range_interior_split(self):
        rc = utils.RangeCollection()
        rc.add_range((10, 30))
        rc.remove_range((15, 20))
        self.assertEqual(rc.ranges, [(10, 15), (20, 30)])

    def test_remove_range_spanning_multiple_ranges(self):
        # The low range must be clipped and the high range trimmed.
        rc = utils.RangeCollection()
        rc.add_range((10, 20))
        rc.add_range((30, 40))
        rc.remove_range((15, 35))
        self.assertEqual(rc.ranges, [(10, 15), (35, 40)])

    def test_remove_range_touching_end_is_noop(self):
        # Ranges are half-open; removing [20, 25) does not touch [10, 20).
        rc = utils.RangeCollection()
        rc.add_range((10, 20))
        rc.remove_range((20, 25))
        self.assertEqual(rc.ranges, [(10, 20)])


class SparseIOReadTests(unittest.TestCase):
    """Tests for utils.SparseIO.read."""

    def _make_sparse(self) -> utils.SparseIO:
        sio = utils.SparseIO()
        sio.seek(100)
        sio.write(b"ABCDEFGHIJ")
        return sio

    def test_read_window_inside_segment_is_clamped(self):
        # A read starting inside a segment and ending before its end must
        # return exactly the requested window, not the segment's whole tail.
        sio = self._make_sparse()
        sio.seek(102)
        data = sio.read(4)
        self.assertEqual(data, b"CDEF")
        self.assertEqual(len(data), 4)
        # The stream position must land at the end of the window.
        self.assertEqual(sio.read(2), b"GH")

    def test_read_window_overlapping_segment_end_zero_fills(self):
        sio = self._make_sparse()
        sio.seek(105)
        self.assertEqual(sio.read(10), b"FGHIJ" + b"\x00" * 5)

    def test_read_window_spanning_whole_segment_zero_fills(self):
        sio = self._make_sparse()
        sio.seek(95)
        self.assertEqual(sio.read(20), b"\x00" * 5 + b"ABCDEFGHIJ" + b"\x00" * 5)


class _FakePrStatusNote:
    """Minimal stand-in for a lief CorePrStatus note (only description.tobytes)."""

    class _Desc:
        def __init__(self, data):
            self._data = data

        def tobytes(self):
            return self._data

    def __init__(self, data):
        self.description = self._Desc(data)


class PrStatusParseTests(unittest.TestCase):
    """coredump prstatus register extraction (SW-170 seg-reg width, SW-172/171
    truncation guard wired through pr_regs_size)."""

    @staticmethod
    def _i386():
        # Bypass __init__ (which needs a real lief ELF core); _parse_prstatus
        # needs only these attributes plus the class-level coords/offsets.
        obj = I386PrStatus.__new__(I386PrStatus)
        obj._registers = {}
        obj.platform = platforms.Platform(
            I386PrStatus.architecture, I386PrStatus.byteorder
        )
        obj.platdef = platforms.PlatformDef.for_platform(obj.platform)
        return obj

    def _full_i386_note(self):
        # pr_regs_off (72) + pr_regs_size (68) = 140-byte register block.
        return bytearray(b"\x00" * 140)

    def test_full_note_parses_general_register(self):
        obj = self._i386()
        data = self._full_i386_note()
        data[72 + 0x18 : 72 + 0x18 + 4] = b"\xef\xbe\xad\xde"  # eax = 0xDEADBEEF
        obj._parse_prstatus(_FakePrStatusNote(bytes(data)))
        self.assertEqual(obj._registers["eax"], 0xDEADBEEF)

    def test_segment_register_reads_low_two_bytes(self):
        # SW-170: cs is a 2-byte selector in a 4-byte slot; the high bytes are
        # padding and must not leak into the (2-byte) CPU register.
        obj = self._i386()
        data = self._full_i386_note()
        data[72 + 0x34 : 72 + 0x34 + 4] = b"\x73\x00\xde\xad"  # selector 0x0073
        obj._parse_prstatus(_FakePrStatusNote(bytes(data)))
        self.assertEqual(obj._registers["cs"], 0x0073)

    def test_truncated_note_raises(self):
        # SW-172: a note shorter than the register block must fail loudly, not
        # silently slice short byte strings into wrong register values.
        obj = self._i386()
        with self.assertRaises(exceptions.ConfigurationError):
            obj._parse_prstatus(_FakePrStatusNote(b"\x00" * 100))


class MemoryToBytesTests(unittest.TestCase):
    """Tests for state.memory.Memory.to_bytes."""

    def test_to_bytes_zero_fills_gaps(self):
        memory = state.memory.Memory(0x1000, 8)
        memory[1] = state.BytesValue(b"\xaa\xbb", None)
        memory[5] = state.IntegerValue(0x1122, 2, None, platforms.Byteorder.LITTLE)
        data = memory.to_bytes()
        self.assertEqual(data, b"\x00\xaa\xbb\x00\x00\x22\x11\x00")
        self.assertEqual(len(data), memory.get_capacity())

    def test_to_bytes_empty_memory_is_all_zeroes(self):
        memory = state.memory.Memory(0x1000, 4)
        self.assertEqual(memory.to_bytes(), b"\x00" * 4)


class MemoryRangeMergeTests(unittest.TestCase):
    """Tests for segment merging in Memory.get_ranges_*."""

    def test_ranges_initialized_merges_adjacent_multibyte_segments(self):
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xff" * 4, None)
        memory[4] = state.BytesValue(b"\xee" * 4, None)
        self.assertEqual(
            memory.get_ranges_initialized(),
            [range(0x1000, 0x1007)],
        )

    def test_ranges_initialized_keeps_gapped_segments_separate(self):
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xff" * 2, None)
        memory[6] = state.BytesValue(b"\xee" * 2, None)
        self.assertEqual(
            memory.get_ranges_initialized(),
            [range(0x1000, 0x1001), range(0x1006, 0x1007)],
        )

    def test_ranges_initialized_no_false_merge_on_overlap(self):
        # Old code merged when the previous stop + 1 equaled the next
        # segment's END; with these overlapping segments it collapsed
        # everything into range(0x1000, 0x1004).
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xff" * 4, None)
        memory[2] = state.BytesValue(b"\xee" * 3, None)
        self.assertEqual(
            memory.get_ranges_initialized(),
            [range(0x1000, 0x1003), range(0x1002, 0x1004)],
        )

    def test_ranges_symbolic_merges_adjacent_multibyte_segments(self):
        memory = state.memory.Memory(0x1000, 0x10)
        memory[1] = state.SymbolicValue(2, None, None, None)
        memory[3] = state.SymbolicValue(2, None, None, None)
        self.assertEqual(
            memory.get_ranges_symbolic(),
            [range(0x1001, 0x1004)],
        )

    def test_ranges_concrete_merges_adjacent_multibyte_segments(self):
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xff" * 3, None)
        memory[3] = state.BytesValue(b"\xee" * 3, None)
        # A symbolic segment must not join the concrete range.
        memory[6] = state.SymbolicValue(2, None, None, None)
        self.assertEqual(
            memory.get_ranges_concrete(),
            [range(0x1000, 0x1005)],
        )

    def test_ranges_uninitialized_skips_overlapping_segments(self):
        # SW-177: overlapping segments (a 4-byte value at 0 and a 3-byte value
        # at 2) have no gap between them; the old code emitted a backwards
        # range(0x1004, 0x1001) here.
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xaa" * 4, None)  # [0x1000, 0x1003]
        memory[2] = state.BytesValue(b"\xbb" * 3, None)  # [0x1002, 0x1004]
        ranges = memory.get_ranges_uninitialized()
        self.assertTrue(all(r.start <= r.stop for r in ranges))
        # Only the tail past the union of the two segments is uninitialized.
        self.assertEqual(ranges, [range(0x1005, 0x100F)])


class CheckedBumpAllocatorTests(unittest.TestCase):
    """Tests for state.memory.heap.CheckedBumpAllocator."""

    def _make_heap(self) -> state.memory.heap.CheckedBumpAllocator:
        return state.memory.heap.CheckedBumpAllocator(0x200000, 0x1000, 16)

    def test_checked_heap_free_of_allocated_address_succeeds(self):
        heap = self._make_heap()
        addr = heap.allocate_bytes(b"AAAA", "buf")
        self.assertEqual(addr, heap.address)
        # free() takes the absolute address returned by allocate().
        heap.free(addr)

    def test_checked_heap_double_free_raises(self):
        heap = self._make_heap()
        addr = heap.allocate_bytes(b"AAAA", "buf")
        heap.free(addr)
        with self.assertRaisesRegex(ValueError, "Invalid Free"):
            heap.free(addr)

    def test_checked_heap_free_of_unallocated_address_raises(self):
        heap = self._make_heap()
        heap.allocate_bytes(b"AAAA", "buf")
        with self.assertRaisesRegex(ValueError, "Invalid Free"):
            heap.free(heap.address + 1)

    def test_checked_heap_use_after_free_detected(self):
        heap = self._make_heap()
        addr = heap.allocate_bytes(b"AAAA", "buf")
        heap.free(addr)
        with self.assertRaisesRegex(ValueError, "Access freed memory"):
            heap.check_access(None, addr, 4, b"AAAA")

    def test_checked_heap_valid_access_allowed(self):
        heap = self._make_heap()
        heap.allocate_bytes(b"AAAA", "first")
        # Second allocation lands at a non-zero offset into the heap.
        addr = heap.allocate_bytes(b"BBBB", "second")
        self.assertGreater(addr, heap.address)
        self.assertEqual(heap.check_access(None, addr, 4, b"BBBB"), b"BBBB")

    def test_checked_heap_access_below_base_rejected(self):
        heap = self._make_heap()
        heap.allocate_bytes(b"AAAA", "buf")
        with self.assertRaisesRegex(ValueError, "Invalid access"):
            heap.check_access(None, heap.address - 4, 4, b"AAAA")

    def test_checked_heap_access_beyond_capacity_rejected(self):
        heap = self._make_heap()
        heap.allocate_bytes(b"AAAA", "buf")
        with self.assertRaisesRegex(ValueError, "Invalid access"):
            heap.check_access(None, heap.address + 0x1000 - 2, 4, b"AAAA")


class MachineConcretizeTests(unittest.TestCase):
    """state.Machine.concretize value encoding (SW-114 zero, SW-206 negative)."""

    def test_concretize_zero_int_is_one_byte(self):
        # bit_length() of 0 is 0, so the old code returned empty bytes;
        # concretize_symbols already encodes 0 as b"\x00".
        self.assertEqual(state.Machine().concretize(0), b"\x00")

    def test_concretize_zero_bitvector_is_one_byte(self):
        self.assertEqual(state.Machine().concretize(claripy.BVV(0, 32)), b"\x00")

    def test_concretize_positive_int_is_minimal_big_endian(self):
        self.assertEqual(state.Machine().concretize(0x4142), b"\x41\x42")

    def test_concretize_negative_int_raises_configuration_error(self):
        # to_bytes(..., signed=False) would raise a cryptic OverflowError.
        with self.assertRaises(exceptions.ConfigurationError):
            state.Machine().concretize(-1)


class MachineReadMemoryTests(unittest.TestCase):
    """Tests for state.Machine.read_memory."""

    def test_read_memory_returns_slice_of_bytes_value(self):
        machine = state.Machine()
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\x01\x02\x03\x04\x05\x06\x07\x08", None)
        machine.add(memory)
        self.assertEqual(machine.read_memory(0x1002, 3), b"\x03\x04\x05")

    def test_read_memory_one_past_end_returns_none(self):
        machine = state.Machine()
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\x01\x02\x03\x04\x05\x06\x07\x08", None)
        machine.add(memory)
        # The value covers [0x1000, 0x1008); 0x1008 is one past the end.
        self.assertIsNone(machine.read_memory(0x1008, 1))

    def test_read_memory_of_integer_value_returns_bytes(self):
        machine = state.Machine()
        memory = state.memory.Memory(0x2000, 8)
        memory[0] = state.IntegerValue(
            0xDEADBEEF, 4, None, platforms.Byteorder.LITTLE, signed=False
        )
        machine.add(memory)
        self.assertEqual(machine.read_memory(0x2000, 4), b"\xef\xbe\xad\xde")
        self.assertEqual(machine.read_memory(0x2001, 2), b"\xbe\xad")

    def test_read_memory_assembles_across_adjacent_values(self):
        # SW-207: a read spanning two adjacent values must assemble the full
        # result, not truncate to the first value.
        machine = state.Machine()
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\xaa\xbb\xcc\xdd", None)  # [0x1000, 0x1004)
        memory[4] = state.BytesValue(b"\xee\xff\x11\x22", None)  # [0x1004, 0x1008)
        machine.add(memory)
        self.assertEqual(machine.read_memory(0x1002, 4), b"\xcc\xdd\xee\xff")

    def test_read_memory_raises_on_hole_after_mapped_start(self):
        # SW-207: a read that starts inside a value but runs into an unbacked
        # hole must signal clearly, never return a silent short read.
        machine = state.Machine()
        memory = state.memory.Memory(0x1000, 0x10)
        memory[0] = state.BytesValue(b"\x01\x02\x03\x04", None)  # only [0x1000, 0x1004)
        machine.add(memory)
        with self.assertRaises(exceptions.ConfigurationError):
            machine.read_memory(0x1002, 4)  # 0x1004 is an unbacked hole


class FuzzHelperTests(unittest.TestCase):
    """helpers.py fuzz(): exit-point derivation and public export.

    Covers the raw-bytes exit fallback (SW-075/076) and the missing __all__
    entry (SW-077).
    """

    def test_raw_bytes_executable_exit_is_whole_span(self):
        machine = state.Machine()
        code = state.memory.code.Executable.from_bytes(b"\x90" * 16, 0x1000)
        machine.add(code)
        # Raw-bytes code has no `bounds`; the exit is address + capacity. The
        # old code raised AttributeError on `code.bounds` here.
        self.assertEqual(helpers._fuzz_exit_points(machine), [0x1000 + 16])

    def test_no_code_raises_configuration_error(self):
        machine = state.Machine()
        with self.assertRaises(exceptions.ConfigurationError):
            helpers._fuzz_exit_points(machine)

    def test_fuzz_is_exported_from_package(self):
        import smallworld

        self.assertIn("fuzz", helpers.__all__)
        self.assertIs(smallworld.fuzz, helpers.fuzz)


AARCH64_LE_PLATFORM = platforms.Platform(
    platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
)
AMD64_LE_PLATFORM = platforms.Platform(
    platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
)

# The w-register aliases whose parents were wrong (w11/w12 pointed at x10,
# w21/w22 pointed at x20), plus a few neighbors that were always correct.
AARCH64_FIXED_W_ALIASES = [
    ("w11", "x11"),
    ("w12", "x12"),
    ("w21", "x21"),
    ("w22", "x22"),
]
AARCH64_SPOT_CHECK_W_ALIASES = [
    ("w10", "x10"),
    ("w13", "x13"),
    ("w20", "x20"),
    ("w23", "x23"),
]


class Amd64ArchInfoTests(unittest.TestCase):
    """The amd64 arch info dict mapped "gs" to the "fs" base register."""

    def test_gs_maps_to_gs_base_register(self):
        self.assertEqual(amd64_arch.info["gs"], ("gs", (0, 2)))

    def test_segment_registers_map_to_themselves(self):
        for seg in ("cs", "ds", "es", "fs", "gs"):
            with self.subTest(register=seg):
                base, (start, end) = amd64_arch.info[seg]
                self.assertEqual(base, seg)
                self.assertEqual((start, end), (0, 2))


class AArch64WAliasPlatformDefTests(unittest.TestCase):
    """w11/w12/w21/w22 alias defs pointed at the wrong parent registers."""

    def test_fixed_w_alias_parents(self):
        pdef = platforms.PlatformDef.for_platform(AARCH64_LE_PLATFORM)
        for alias, parent in AARCH64_FIXED_W_ALIASES:
            with self.subTest(alias=alias):
                regdef = pdef.registers[alias]
                self.assertIsInstance(regdef, platforms.defs.RegisterAliasDef)
                self.assertEqual(regdef.parent, parent)
                self.assertEqual(regdef.size, 4)
                self.assertEqual(regdef.offset, 0)

    def test_spot_check_w_alias_parents(self):
        pdef = platforms.PlatformDef.for_platform(AARCH64_LE_PLATFORM)
        for alias, parent in AARCH64_SPOT_CHECK_W_ALIASES:
            with self.subTest(alias=alias):
                self.assertEqual(pdef.registers[alias].parent, parent)


class AArch64WAliasCPUTests(unittest.TestCase):
    """The aarch64 CPU state had the same wrong-parent aliasing bug."""

    def setUp(self):
        self.cpu = state.cpus.CPU.for_platform(AARCH64_LE_PLATFORM)

    def test_w_alias_references(self):
        for alias, parent in AARCH64_FIXED_W_ALIASES + AARCH64_SPOT_CHECK_W_ALIASES:
            with self.subTest(alias=alias):
                self.assertEqual(getattr(self.cpu, alias).reference.name, parent)

    def test_w11_reads_low_half_of_x11(self):
        self.cpu.x10.set(0xAAAAAAAAAAAAAAAA)
        self.cpu.x11.set(0x1122334455667788)
        self.assertEqual(self.cpu.w11.get(), 0x55667788)

    def test_w21_reads_low_half_of_x21(self):
        self.cpu.x20.set(0xAAAAAAAAAAAAAAAA)
        self.cpu.x21.set(0x1122334455667788)
        self.assertEqual(self.cpu.w21.get(), 0x55667788)

    def test_w12_set_affects_x12_not_x10(self):
        self.cpu.x10.set(0x1111111122222222)
        self.cpu.x12.set(0x3333333344444444)
        self.cpu.w12.set(0xDEADBEEF)
        self.assertEqual(self.cpu.x12.get(), 0x33333333DEADBEEF)
        self.assertEqual(self.cpu.x10.get(), 0x1111111122222222)

    def test_w22_set_affects_x22_not_x20(self):
        self.cpu.x20.set(0x1111111122222222)
        self.cpu.x22.set(0x3333333344444444)
        self.cpu.w22.set(0xDEADBEEF)
        self.assertEqual(self.cpu.x22.get(), 0x33333333DEADBEEF)
        self.assertEqual(self.cpu.x20.get(), 0x1111111122222222)


class _ShadowRegister(state.Register):
    """A strict Register subclass, as some future CPU attribute might be."""

    pass


class _DeepCopyTestCPU(state.cpus.CPU):
    """Minimal CPU with one of each register flavor.

    The platform is deliberately a combination (x86_64 big-endian) that no
    real CPU model uses, so CPU.for_platform() lookups never match this class.
    """

    platform = platforms.Platform(
        platforms.Architecture.X86_64, platforms.Byteorder.BIG
    )

    def __init__(self):
        super().__init__()
        self.base = state.Register("base", 8)
        self.add(self.base)
        self.shadow = _ShadowRegister("shadow", 8)
        self.add(self.shadow)
        self.baselo = state.RegisterAlias("baselo", self.base, 4, 0)
        self.add(self.baselo)
        self.zero = state.FixedRegister("zero", 8, 42)
        self.add(self.zero)


class CPUDeepCopyTests(unittest.TestCase):
    """CPU.__deepcopy__ dropped content of strict Register subclasses."""

    def test_deepcopy_preserves_subclassed_register_content_and_label(self):
        cpu = _DeepCopyTestCPU()
        cpu.shadow.set(0x1234567890ABCDEF)
        cpu.shadow.set_label("shadow-label")
        dup = copy.deepcopy(cpu)
        self.assertEqual(dup.shadow.get(), 0x1234567890ABCDEF)
        self.assertEqual(dup.shadow.get_label(), "shadow-label")

    def test_deepcopy_preserves_plain_register_content_and_label(self):
        cpu = _DeepCopyTestCPU()
        cpu.base.set(0xAABBCCDD)
        cpu.base.set_label("base-label")
        dup = copy.deepcopy(cpu)
        self.assertEqual(dup.base.get(), 0xAABBCCDD)
        self.assertEqual(dup.base.get_label(), "base-label")

    def test_deepcopy_alias_references_copied_parent(self):
        cpu = _DeepCopyTestCPU()
        cpu.base.set(0x1122334455667788)
        dup = copy.deepcopy(cpu)
        self.assertIsNot(dup.base, cpu.base)
        self.assertIs(dup.baselo.reference, dup.base)
        # Mutating the copy through its alias must not touch the original.
        dup.baselo.set(0xDEADBEEF)
        self.assertEqual(dup.base.get(), 0x11223344DEADBEEF)
        self.assertEqual(cpu.base.get(), 0x1122334455667788)

    def test_deepcopy_skips_fixed_registers_without_error(self):
        cpu = _DeepCopyTestCPU()
        dup = copy.deepcopy(cpu)
        self.assertEqual(dup.zero.get(), 42)


class MemoryPointsToHintTests(unittest.TestCase):
    """MemoryPointsToHint extended RegisterPointerHint instead of MemoryPointerHint."""

    def test_extends_memory_pointer_hint(self):
        self.assertTrue(issubclass(MemoryPointsToHint, MemoryPointerHint))
        self.assertFalse(issubclass(MemoryPointsToHint, RegisterPointerHint))

    def test_constructs_with_address_field(self):
        hint = MemoryPointsToHint(message="msg", address=0x1000, type="int")
        self.assertEqual(hint.address, 0x1000)
        self.assertEqual(hint.type, "int")
        self.assertIsInstance(hint, MemoryPointerHint)


class _TypedPointerTestStruct(ctypes.Structure):
    _fields_ = [("field", ctypes.c_int)]


class CreateTypedPointerTests(unittest.TestCase):
    """create_typed_pointer named every class "typePointer" (builtin type)."""

    def test_class_named_after_referenced_struct(self):
        ptr_cls = create_typed_pointer(_TypedPointerTestStruct)
        self.assertEqual(ptr_cls.__name__, "_TypedPointerTestStructPointer")
        self.assertIs(ptr_cls.type, _TypedPointerTestStruct)
        self.assertTrue(issubclass(ptr_cls, TypedPointer))

    def test_class_named_after_referenced_scalar(self):
        ptr_cls = create_typed_pointer(ctypes.c_int)
        self.assertEqual(ptr_cls.__name__, "c_intPointer")
        self.assertIs(ptr_cls.type, ctypes.c_int)

    def test_char_pointer_still_maps_to_c_char_p(self):
        self.assertIs(create_typed_pointer(ctypes.c_char), ctypes.c_char_p)


class SockaddrIn6ReprTests(unittest.TestCase):
    """SockaddrIn6.__repr__ shifted by (8 + next byte) due to precedence bug."""

    def test_repr_formats_sixteen_bit_groups(self):
        sockaddr = SockaddrIn6(addr=bytes(range(16)), port=80)
        self.assertEqual(
            repr(sockaddr),
            "AF_INET6:0001:0203:0405:0607:0809:0a0b:0c0d:0e0f:80",
        )

    def test_repr_of_loopback(self):
        sockaddr = SockaddrIn6(addr=b"\x00" * 15 + b"\x01", port=443)
        self.assertEqual(
            repr(sockaddr),
            "AF_INET6:0000:0000:0000:0000:0000:0000:0000:0001:443",
        )


class EmulatorInterfaceTests(unittest.TestCase):
    """SyscallHookable export and ConstrainedEmulator abstractness."""

    def test_syscall_hookable_exported(self):
        self.assertTrue(hasattr(emulators, "SyscallHookable"))
        self.assertIn("SyscallHookable", emulators.__all__)

    def test_constrained_emulator_is_abstract(self):
        with self.assertRaises(TypeError):
            emulators.ConstrainedEmulator()

    def test_constrained_emulator_trivial_subclass_is_abstract(self):
        class Incomplete(emulators.ConstrainedEmulator):
            pass

        with self.assertRaises(TypeError):
            Incomplete()


class MemoryHookRangeTests(unittest.TestCase):
    """emulators/hookable.py Q*MemoryHookable range bookkeeping.

    Covers registration of empty/inverted ranges (SW-141) and zero-size
    access matching (SW-144), for both the read and write twins.
    """

    @staticmethod
    def _cb(*args):
        return None

    # SW-141: an empty or inverted range must be rejected at registration,
    # not stored as un-matchable dead state.
    def test_hook_read_rejects_empty_and_inverted_ranges(self):
        h = QMemoryReadHookable()
        with self.assertRaises(ValueError):
            h.hook_memory_read(0x1000, 0x1000, self._cb)  # empty
        with self.assertRaises(ValueError):
            h.hook_memory_read(0x2000, 0x1000, self._cb)  # inverted
        self.assertEqual(len(h.memory_read_hooks), 0)

    def test_hook_write_rejects_empty_and_inverted_ranges(self):
        h = QMemoryWriteHookable()
        with self.assertRaises(ValueError):
            h.hook_memory_write(0x1000, 0x1000, self._cb)  # empty
        with self.assertRaises(ValueError):
            h.hook_memory_write(0x2000, 0x1000, self._cb)  # inverted
        self.assertEqual(len(h.memory_write_hooks), 0)

    # SW-144: a zero-size access touches no bytes and must match no hook --
    # in particular it must not false-match via the old `end - 1` boundary.
    def test_read_zero_size_access_matches_no_hook(self):
        h = QMemoryReadHookable()
        h.hook_memory_read(0x10, 0x20, self._cb)
        # end-1 == 0x10 landed inside the hooked range in the old code.
        self.assertIsNone(h.is_memory_read_hooked(0x11, 0))
        self.assertIsNone(h.is_memory_read_hooked(0x10, 0))

    def test_write_zero_size_access_matches_no_hook(self):
        h = QMemoryWriteHookable()
        h.hook_memory_write(0x10, 0x20, self._cb)
        self.assertIsNone(h.is_memory_write_hooked(0x11, 0))
        self.assertIsNone(h.is_memory_write_hooked(0x10, 0))

    # Regression guard: normal (non-empty) accesses still match correctly.
    def test_read_normal_accesses_still_matched(self):
        h = QMemoryReadHookable()
        h.hook_memory_read(0x10, 0x20, self._cb)
        self.assertIs(h.is_memory_read_hooked(0x10, 4), self._cb)  # at start
        self.assertIs(h.is_memory_read_hooked(0x1F, 1), self._cb)  # last byte
        self.assertIs(h.is_memory_read_hooked(0x0E, 4), self._cb)  # straddles start
        self.assertIs(h.is_memory_read_hooked(0x08, 0x20), self._cb)  # contains hook
        self.assertIsNone(h.is_memory_read_hooked(0x20, 4))  # just past end
        self.assertIsNone(h.is_memory_read_hooked(0x00, 4))  # before start

    def test_write_normal_accesses_still_matched(self):
        h = QMemoryWriteHookable()
        h.hook_memory_write(0x10, 0x20, self._cb)
        self.assertIs(h.is_memory_write_hooked(0x10, 4), self._cb)
        self.assertIs(h.is_memory_write_hooked(0x1F, 1), self._cb)
        self.assertIs(h.is_memory_write_hooked(0x0E, 4), self._cb)
        self.assertIsNone(h.is_memory_write_hooked(0x20, 4))
        self.assertIsNone(h.is_memory_write_hooked(0x00, 4))

    # The shared helpers every backend (unicorn/triton/panda mixins, angr,
    # ghidra) now routes through, so the fix cannot drift between them again.
    def test_ranges_overlap_helper_semantics(self):
        self.assertTrue(ranges_overlap(range(2, 10), range(0, 4)))  # partial
        self.assertTrue(ranges_overlap(range(0, 0x20), range(0x10, 0x18)))  # contains
        self.assertFalse(ranges_overlap(range(0x20, 0x24), range(0, 0x10)))  # disjoint
        self.assertFalse(ranges_overlap(range(0x11, 0x11), range(0x10, 0x20)))  # 0-size
        self.assertFalse(
            ranges_overlap(range(0x10, 0x10), range(0x10, 0x20))
        )  # 0 @start

    def test_check_hookable_range_rejects_empty_and_inverted(self):
        with self.assertRaises(ValueError):
            check_hookable_range(0x10, 0x10, "memory read")  # empty
        with self.assertRaises(ValueError):
            check_hookable_range(0x20, 0x10, "memory write")  # inverted
        check_hookable_range(0x10, 0x20, "memory read")  # valid -> no raise


class ArmInstructionPlatformTests(unittest.TestCase):
    """ARMV5TInstruction claimed ARM_V6M."""

    def test_armv5t_instruction_platform(self):
        from smallworld.instructions.arm import ARMV5TInstruction

        self.assertEqual(
            ARMV5TInstruction.platform.architecture, platforms.Architecture.ARM_V5T
        )

    def test_armv6k_instruction_platform(self):
        from smallworld.instructions.arm import ARMV6KInstruction

        self.assertEqual(
            ARMV6KInstruction.platform.architecture, platforms.Architecture.ARM_V6K
        )
        self.assertEqual(ARMV6KInstruction.cs_mode, capstone.CS_MODE_ARM)

    def test_armv8m_instruction_platform(self):
        from smallworld.instructions.arm import ARMV8MInstruction

        self.assertEqual(
            ARMV8MInstruction.platform.architecture, platforms.Architecture.ARM_V8M
        )
        self.assertEqual(
            ARMV8MInstruction.cs_mode,
            capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS | capstone.CS_MODE_V8,
        )

    def test_armv8r_instruction_platform(self):
        from smallworld.instructions.arm import ARMV8RInstruction

        self.assertEqual(
            ARMV8RInstruction.platform.architecture, platforms.Architecture.ARM_V8R
        )
        self.assertEqual(
            ARMV8RInstruction.cs_mode, capstone.CS_MODE_ARM | capstone.CS_MODE_V8
        )

    def test_armv8a_instruction_platform(self):
        from smallworld.instructions.arm import ARMV8AInstruction

        self.assertEqual(
            ARMV8AInstruction.platform.architecture, platforms.Architecture.ARM_V8A
        )
        self.assertEqual(
            ARMV8AInstruction.cs_mode, capstone.CS_MODE_ARM | capstone.CS_MODE_V8
        )

    def test_armv6m_instruction_platform(self):
        from smallworld.instructions.arm import ARMV6MInstruction

        self.assertEqual(
            ARMV6MInstruction.platform.architecture, platforms.Architecture.ARM_V6M
        )
        self.assertEqual(
            ARMV6MInstruction.cs_mode, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS
        )

    def test_unicorn_failure_reports_the_platforms_format(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        # vadd.f64 d0, d0, d1, with the FPU still disabled
        emu.write_memory_content(0x1000, bytes.fromhex("010b30ee"))
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1004)
        with self.assertRaises(exceptions.EmulationExecInvalidFailure) as ctx:
            emu.run()
        self.assertEqual(type(ctx.exception.instruction).__name__, "ARMV7AInstruction")

    def test_thumb_on_a_profile_uses_capstone_use_def(self):
        # The A-profile language decodes A32, so a Thumb instruction there
        # falls back to Capstone rather than reporting nothing.
        cs_insn = _disasm_one(
            b"\x01\x20", 0x1000, capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB
        )  # movs r0, #1
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        insn = Instruction.from_capstone(cs_insn, platform=platform)
        self.assertEqual(type(insn).__name__, "ARMV7AInstruction")
        self.assertIn("r0", {op.name for op in insn.writes})

    def test_from_capstone_with_platform_picks_its_format(self):
        # Every A32 platform shares Capstone's ARM architecture and mode, so
        # only the platform tells their formats apart.
        cs_insn = _disasm_one(
            bytes.fromhex("010050e1"),
            0x1000,
            capstone.CS_ARCH_ARM,
            capstone.CS_MODE_ARM,
        )  # cmp r0, r1
        for arch in (
            platforms.Architecture.ARM_V5T,
            platforms.Architecture.ARM_V6K,
            platforms.Architecture.ARM_V7A,
            platforms.Architecture.ARM_V7R,
            platforms.Architecture.ARM_V8A,
            platforms.Architecture.ARM_V8R,
        ):
            platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
            insn = Instruction.from_capstone(cs_insn, platform=platform)
            self.assertEqual(insn.platform, platform)

    def test_from_bytes_decodes_thumb(self):
        thumb = platforms.Platform(
            platforms.Architecture.ARM_V6M, platforms.Byteorder.LITTLE
        )
        # movs r0, #1 in thumb encoding
        insn = Instruction.from_bytes(b"\x01\x20", 0x1000, thumb)
        self.assertEqual(type(insn).__name__, "ARMV6MInstruction")
        self.assertIn("movs", insn.disasm)


class MProfileDecodeTests(unittest.TestCase):
    """M-profile decodes its special-register moves.

    Without CS_MODE_MCLASS, Capstone doesn't know primask, control and the
    rest, so mrs and msr on them didn't decode at all.
    """

    M_PROFILES = (
        platforms.Architecture.ARM_V6M,
        platforms.Architecture.ARM_V7M,
        platforms.Architecture.ARM_V7EM,
        platforms.Architecture.ARM_V8M,
    )

    SPECIAL = {
        "eff31080": "mrs r0, primask",
        "80f31188": "msr basepri, r0",
        "eff31480": "mrs r0, control",
        "80f30a88": "msr msplim, r0",
    }

    @staticmethod
    def platform(arch):
        return platforms.Platform(arch, platforms.Byteorder.LITTLE)

    def test_platform_capstone_mode_decodes_special_registers(self):
        for arch in self.M_PROFILES:
            pdef = platforms.PlatformDef.for_platform(self.platform(arch))
            for raw, text in self.SPECIAL.items():
                with self.subTest(arch=arch.name, insn=text):
                    insn = _disasm_one(
                        bytes.fromhex(raw),
                        0x1000,
                        pdef.capstone_arch,
                        pdef.capstone_mode,
                    )
                    self.assertEqual(f"{insn.mnemonic} {insn.op_str}", text)

    def test_from_bytes_decodes_special_registers(self):
        for arch in self.M_PROFILES:
            for raw, text in self.SPECIAL.items():
                with self.subTest(arch=arch.name, insn=text):
                    insn = Instruction.from_bytes(
                        bytes.fromhex(raw), 0x1000, self.platform(arch)
                    )
                    self.assertEqual(insn.disasm, f"1000 {text}")

    def test_from_capstone_matches_the_platforms_mode(self):
        # Without a platform, from_capstone matches the instruction's mode
        # exactly, so the format must use the platform's mode.
        pdef = platforms.PlatformDef.for_platform(
            self.platform(platforms.Architecture.ARM_V8M)
        )
        cs_insn = _disasm_one(
            bytes.fromhex("eff31080"), 0x1000, pdef.capstone_arch, pdef.capstone_mode
        )
        insn = Instruction.from_capstone(cs_insn)
        self.assertEqual(type(insn).__name__, "ARMV8MInstruction")

    def test_undecodable_bytes_raise_decode_error(self):
        # The first half of a 32-bit Thumb instruction.
        with self.assertRaises(exceptions.InstructionDecodeError) as ctx:
            Instruction.from_bytes(
                bytes.fromhex("eff3"),
                0x1000,
                self.platform(platforms.Architecture.ARM_V7M),
            )
        self.assertIn("eff3", str(ctx.exception))
        self.assertIn("0x1000", str(ctx.exception))


class UnicornDisassemblerModeTests(unittest.TestCase):
    """Unicorn's disassembler keeps the platform's mode across interworking.

    Switching between ARM and Thumb reset the mode to bare ARM or Thumb,
    dropping V8 and MCLASS, so v8 and M-profile special-register
    instructions stopped decoding as soon as pc was written.
    """

    M_PROFILES = (
        platforms.Architecture.ARM_V6M,
        platforms.Architecture.ARM_V7M,
        platforms.Architecture.ARM_V7EM,
        platforms.Architecture.ARM_V8M,
    )

    def stepped(self, arch, code, pc=0x1000, byteorder=platforms.Byteorder.LITTLE):
        """The instruction after the first, once pc is written and stepped"""
        emu = emulators.UnicornEmulator(platforms.Platform(arch, byteorder))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        for reg in ("r0", "r1", "r2"):
            emu.write_register(reg, 0)
        emu.write_register("pc", pc)
        emu.add_exit_point(0x1100)
        emu.step()
        insn = emu.current_instruction()
        self.assertIsNotNone(insn)
        return f"{insn.mnemonic} {insn.op_str}"

    def test_v8_arm_code_keeps_v8(self):
        # nop; crc32b r0, r1, r2
        for arch in (platforms.Architecture.ARM_V8A, platforms.Architecture.ARM_V8R):
            with self.subTest(arch=arch.name):
                self.assertEqual(
                    self.stepped(arch, bytes.fromhex("00f020e3420001e1")),
                    "crc32b r0, r1, r2",
                )

    def test_v8_thumb_code_keeps_v8(self):
        # nop; crc32b r0, r1, r2, entered through an odd pc
        self.assertEqual(
            self.stepped(
                platforms.Architecture.ARM_V8A,
                bytes.fromhex("00bfc1fa82f0"),
                pc=0x1001,
            ),
            "crc32b r0, r1, r2",
        )

    def test_m_profile_keeps_mclass(self):
        # nop; mrs r0, primask
        for arch in self.M_PROFILES:
            with self.subTest(arch=arch.name):
                self.assertEqual(
                    self.stepped(arch, bytes.fromhex("00bfeff31080")),
                    "mrs r0, primask",
                )

    def test_be32_keeps_big_endian(self):
        # mov r0, r0; add r0, r1, r2, big-endian
        self.assertEqual(
            self.stepped(
                platforms.Architecture.ARM_V5T,
                bytes.fromhex("e1a00000e0810002"),
                byteorder=platforms.Byteorder.BIG,
            ),
            "add r0, r1, r2",
        )


class PPC64InstructionTests(unittest.TestCase):
    """Analyses decode PowerPC64 through PPC64Instruction."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.POWERPC64, platforms.Byteorder.BIG
    )

    def test_from_bytes_selects_ppc64(self):
        # ld r3, 8(r1)
        insn = Instruction.from_bytes(bytes.fromhex("e8610008"), 0x1000, self.PLATFORM)
        self.assertEqual(type(insn).__name__, "PPC64Instruction")
        self.assertIn("ld r3, 8(r1)", insn.disasm)

    def test_load_use_def(self):
        insn = Instruction.from_bytes(bytes.fromhex("e8610008"), 0x1000, self.PLATFORM)
        memory = [r for r in insn.reads if isinstance(r, BSIDMemoryReferenceOperand)]
        self.assertIn(RegisterOperand("r1"), insn.reads)
        self.assertEqual(insn.writes, {RegisterOperand("r3")})
        self.assertEqual(len(memory), 1)
        self.assertEqual(memory[0].offset, 8)
        self.assertEqual(memory[0].size, 8)

    def test_from_angr_name_selects_ppc64(self):
        import archinfo

        # from_angr reads only these fields of angr's instruction and block.
        code = bytes.fromhex("60000000e8610008")  # nop; ld r3, 8(r1)
        block = types.SimpleNamespace(addr=0x1000, bytes=code)
        angr_insn = types.SimpleNamespace(address=0x1004, size=4)
        arch = archinfo.ArchPPC64(archinfo.Endness.BE).name
        insn = Instruction.from_angr(angr_insn, block, arch)
        self.assertEqual(type(insn).__name__, "PPC64Instruction")
        self.assertIn("ld r3, 8(r1)", insn.disasm)
        memory = [r for r in insn.reads if isinstance(r, BSIDMemoryReferenceOperand)]
        self.assertEqual(memory[0].size, 8)


class X86ImmediateOperandTests(unittest.TestCase):
    """x86Instruction.reads hit `assert 1 == 0` on immediate operands."""

    def test_immediate_with_read_access_does_not_assert(self):
        # rcl byte ptr [rax] (rotate by an implicit 1): capstone models the
        # implicit immediate as an operand with read access, which used to
        # trip the `assert 1 == 0` in x86Instruction.reads.
        insn = Instruction.from_bytes(b"\xd0\x10", 0x1000, AMD64_LE_PLATFORM)
        self.assertIn("rcl", insn.disasm)
        reads = insn.reads
        writes = insn.writes
        self.assertIn(RegisterOperand("rax"), reads)
        self.assertGreaterEqual(len(writes), 1)

    def test_add_immediate_reads_and_writes(self):
        # add rax, 5
        insn = Instruction.from_bytes(b"\x48\x83\xc0\x05", 0x1000, AMD64_LE_PLATFORM)
        self.assertIn("add", insn.disasm)
        self.assertIn(RegisterOperand("rax"), insn.reads)
        self.assertIn(RegisterOperand("rax"), insn.writes)


class CapstoneUseDefMemoryTests(unittest.TestCase):
    """The Capstone use/def fallback must report the base/index registers of a
    memory operand as reads (SW-079), and x86 push must record its write at
    sp - word_size (SW-080)."""

    def _capstone_insn(self, hexbytes, arch, byteorder):
        plat = platforms.Platform(arch, byteorder)
        return Instruction.from_bytes(
            bytes.fromhex(hexbytes), 0x1000, plat, use_def_backend="capstone"
        )

    def _read_regs(self, insn):
        return {r.name for r in insn.reads if isinstance(r, RegisterOperand)}

    def test_mips_load_reads_base_register(self):
        # lw $t0, 4($sp): the base register sp is read to form the address,
        # but the base fallback only added it inside the memory reference.
        insn = self._capstone_insn(
            "8fa80004", platforms.Architecture.MIPS32, platforms.Byteorder.BIG
        )
        self.assertIn("sp", self._read_regs(insn))

    def test_aarch64_load_reads_base_and_index(self):
        # ldr x0, [x1, x2]: base x1 and index x2 are both read.
        insn = self._capstone_insn(
            "206862f8", platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
        )
        regs = self._read_regs(insn)
        self.assertIn("x1", regs)
        self.assertIn("x2", regs)

    def test_aarch64_store_reads_base_and_index(self):
        # str x0, [x1, x2]: base/index are read to form the address even
        # though the memory access itself is a write.
        insn = self._capstone_insn(
            "206822f8", platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
        )
        regs = self._read_regs(insn)
        self.assertIn("x1", regs)
        self.assertIn("x2", regs)

    def test_x86_push_writes_below_the_stack_pointer(self):
        # push rax writes to [rsp - 8]: push pre-decrements the stack pointer.
        insn = self._capstone_insn(
            "50", platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        emu = mock.MagicMock()
        emu.read_register.side_effect = lambda name: (
            0x7000 if name in ("rsp", "sp") else 0
        )
        writes = [w for w in insn.writes if isinstance(w, BSIDMemoryReferenceOperand)]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].address(emu), 0x7000 - 8)


class UnicornAmd64FpuRegisterTests(unittest.TestCase):
    """The unicorn amd64 machdef mapped fstat to the FPU control word."""

    def test_fstat_maps_to_fpsw(self):
        machdef = emulators.unicorn.machdefs.UnicornMachineDef.for_platform(
            AMD64_LE_PLATFORM
        )
        self.assertEqual(machdef.uc_reg("fstat"), unicorn.x86_const.UC_X86_REG_FPSW)

    def test_fctrl_still_maps_to_fpcw(self):
        machdef = emulators.unicorn.machdefs.UnicornMachineDef.for_platform(
            AMD64_LE_PLATFORM
        )
        self.assertEqual(machdef.uc_reg("fctrl"), unicorn.x86_const.UC_X86_REG_FPCW)


class AngrMipsRegisterMapTests(unittest.TestCase):
    """The angr MIPS machdef mapped register number 3 to nonexistent "v3"."""

    def run_test(self, byteorder):
        platform = platforms.Platform(platforms.Architecture.MIPS32, byteorder)
        machdef = emulators.angr.machdefs.AngrMachineDef.for_platform(platform)
        self.assertEqual(machdef._registers["3"], "v1")
        # "v3" is not a real MIPS register; angr_reg would raise for it.
        self.assertEqual(machdef.angr_reg("3"), machdef.angr_reg("v1"))

    def test_mips_be_register_3_is_v1(self):
        self.run_test(platforms.Byteorder.BIG)

    def test_mips_le_register_3_is_v1(self):
        self.run_test(platforms.Byteorder.LITTLE)


class AngrPcodeBlockLimitTests(unittest.TestCase):
    """A p-code block is lifted from at most so many bytes - 4096 (see
    PatchedObjectFactory.block), or angr's 400 for an engine that lifts its
    own blocks - and pypcode decodes an instruction cut off there with zeros
    for its missing bytes.  A block ends before such an instruction instead,
    and the next block decodes it whole."""

    def _run(self, arch, byteorder, code_base, nop, store, data, expected):
        # nops up to byte 4094, then a store that crosses byte 4096.
        code = nop * (4094 // len(nop)) + store
        emu = emulators.AngrEmulator(platforms.Platform(arch, byteorder))
        emu.map_memory(code_base, 0x2000)
        emu.map_memory(data, 0x100)
        emu.write_code(code_base, code)
        emu.write_register("pc", code_base)
        emu.add_exit_point(code_base + len(code))
        emu.run()
        self.assertEqual(emu.read_memory(data, len(expected)), expected)

    def test_m68k(self):
        # move.l #0x12345678, (0x2000).l: 10 bytes.
        self._run(
            platforms.Architecture.M68K,
            platforms.Byteorder.BIG,
            0x10000,
            bytes.fromhex("4e71"),
            bytes.fromhex("23fc1234567800002000"),
            0x2000,
            bytes.fromhex("12345678"),
        )

    def test_msp430x(self):
        # mov #0x1234, &0x0200: 6 bytes.
        self._run(
            platforms.Architecture.MSP430X,
            platforms.Byteorder.LITTLE,
            0x4000,
            bytes.fromhex("0343"),
            bytes.fromhex("b24034120002"),
            0x0200,
            bytes.fromhex("3412"),
        )

    def test_mcs51_lifts_its_own_blocks(self):
        # The 8051's engine lifts blocks itself, from at most angr's 400
        # bytes: nops up to byte 399, then `mov 0x30, #0x42` (3 bytes).
        from smallworld.platforms.defs.mcs51 import MCS51_IDATA_BASE

        code = b"\x00" * 399 + bytes.fromhex("753042")
        emu = emulators.AngrEmulator(
            platforms.Platform(platforms.Architecture.MCS51, platforms.Byteorder.BIG)
        )
        emu.map_memory(0, 0x1000)
        emu.write_code(0, code)
        emu.write_register("pc", 0)
        emu.add_exit_point(len(code))
        emu.run()
        self.assertEqual(emu.read_memory(MCS51_IDATA_BASE + 0x30, 1), b"\x42")

    def test_avr8(self):
        # The AVR8's blocks are lifted from at most angr's 400 bytes:
        # `ldi r16, 0x5a`, nops up to byte 398, then `sts 0x0100, r16`
        # (4 bytes).  Cut after its first word, the sts stores to r0.
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        code = bytes.fromhex("0ae5") + b"\x00\x00" * 198 + bytes.fromhex("00930001")
        emu = emulators.AngrEmulator(
            platforms.Platform(platforms.Architecture.AVR8, platforms.Byteorder.LITTLE)
        )
        emu.map_memory(0, 0x1000)
        emu.map_memory(AVR8_DATA_BASE, 0x200)
        emu.write_code(0, code)
        emu.write_memory(AVR8_DATA_BASE + 0x100, b"\x00")
        emu.write_register("r0", 0)
        emu.write_register("pc", 0)
        emu.add_exit_point(len(code))
        emu.run()
        self.assertEqual(emu.read_memory(AVR8_DATA_BASE + 0x100, 1), b"\x5a")
        self.assertEqual(emu.read_register("r0"), 0)


class AngrPcodeSubRegisterTests(unittest.TestCase):
    """angr's p-code engine used a register varnode that starts partway into
    its register as if it started at the beginning: a big-endian low byte
    was read from the high byte, and a little-endian high half from the low
    half. PcodeEngine fixes this by overriding a private angr method, so an
    angr upgrade that stops calling it would bring the bug back silently."""

    def step(self, platform, code, registers):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        machine.add(state.memory.RawMemory.from_bytes(b"\x00" * 0x10, 0x2000))
        cpu.pc.set(0x1000)
        for name, value in registers.items():
            getattr(cpu, name).set(value)
        emu = emulators.AngrEmulator(platform)
        emu.add_exit_point(0x1000 + len(code))
        machine.emulate(emu)
        return emu

    def test_superh_big_endian_low_byte(self):
        platform = platforms.Platform(
            platforms.Architecture.SUPERH_SH2, platforms.Byteorder.BIG
        )
        # extu.b r4,r5 reads r4's last byte.
        emu = self.step(platform, bytes.fromhex("654c"), {"r4": 0x123456AB})
        self.assertEqual(emu.read_register("r5"), 0xAB)
        # mov.b r4,@r2 stores r4's last byte.
        emu = self.step(
            platform, bytes.fromhex("2240"), {"r4": 0x112233CC, "r2": 0x2000}
        )
        self.assertEqual(emu.read_memory(0x2000, 1), b"\xcc")

    def test_tricore_little_endian_high_half(self):
        platform = platforms.Platform(
            platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
        )
        # st.q [a11]-0xe5,d12 stores d12's high half.
        emu = self.step(
            platform,
            bytes.fromhex("89bc1bca"),
            {"d12": 0xBEEF1234, "a11": 0x2000 + 0xE5},
        )
        self.assertEqual(emu.read_memory(0x2000, 2), b"\xef\xbe")


class TriCoreContextSaveAreaTests(unittest.TestCase):
    platform = platforms.Platform(
        platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
    )

    def test_links(self):
        self.assertEqual(state.memory.TriCoreContextSaveArea.link(0xD0008040), 0xD0201)
        self.assertEqual(
            state.memory.TriCoreContextSaveArea.address_of(0xD0201), 0xD0008040
        )
        for address in (0x8020, 0x00400000):
            with self.assertRaises(ValueError):
                state.memory.TriCoreContextSaveArea.link(address)

    def test_free_list(self):
        csa = state.memory.TriCoreContextSaveArea(0x8000, 0x100)
        self.assertEqual(csa.fcx, 0x200)
        # Two blocks follow the one LCX names.
        self.assertEqual(csa.lcx, 0x201)
        words = [
            int.from_bytes(csa.to_bytes()[i : i + 4], "little")
            for i in range(0, 0x100, 0x40)
        ]
        self.assertEqual(words, [0x201, 0x202, 0x203, 0])

    def test_bad_shapes(self):
        for address, size, reserve in (
            (0x8010, 0x100, 2),
            (0x8000, 0x110, 2),
            (0x8000, 0x80, 2),
        ):
            with self.assertRaises(ValueError):
                state.memory.TriCoreContextSaveArea(address, size, reserve)

    def call_and_return(self, emulator_class):
        # mov d8,0x1111; movh.a a12,0x1234; call f; nop; nop
        # f: mov d8,0x2222; movh.a a12,0x5678; sub.a a10,16; ret
        code = bytes.fromhex(
            "3b101181914023c16d00040000000000" "3b202282918067c520100090"
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        machine.add(state.memory.RawMemory.from_bytes(b"\x00" * 0x100, 0x6F00))
        csa = state.memory.TriCoreContextSaveArea(0x8000, 0x1000)
        machine.add(csa)
        csa.set_registers(cpu)
        cpu.pc.set(0x1000)
        cpu.sp.set(0x7000)
        cpu.psw.set(0xB80)
        cpu.icr.set(0)
        emu = emulator_class(self.platform)
        emu.add_exit_point(0x100C)
        machine.emulate(emu)

        # ret restored the caller's upper context and freed the block.
        self.assertEqual(emu.read_register("d8"), 0x1111)
        self.assertEqual(emu.read_register("a12"), 0x12340000)
        self.assertEqual(emu.read_register("sp"), 0x7000)
        self.assertEqual(emu.read_register("fcx"), csa.fcx)
        self.assertEqual(emu.read_register("pcxi"), 0)
        # The saved context is in the first block: d8 is its fifth word.
        self.assertEqual(emu.read_memory(0x8010, 4), (0x1111).to_bytes(4, "little"))

    def test_angr_call_saves_to_csa(self):
        self.call_and_return(emulators.AngrEmulator)

    def test_ghidra_call_saves_to_csa(self):
        self.call_and_return(emulators.GhidraEmulator)

    def model_returns_as_ret(self, emulator_class):
        # mov d2,0; mov d3,0; mov d8,0x1111; call f; nop
        # f: mov d8,0x2222; call m; call m; add d2,1; ret
        code = bytes.fromhex(
            "3b0000203b0000303b1011816d00030000003b2022826d00f5076d00f307c2120090"
        )
        platform = self.platform

        class Counter(state.models.Model):
            name = "counter"
            platform = self.platform
            abi = platforms.ABI.NONE

            def model(self, emulator):
                emulator.write_register("d3", emulator.read_register("d3") + 1)

        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        machine.add(Counter(0x2000))
        csa = state.memory.TriCoreContextSaveArea(0x8000, 0x1000)
        machine.add(csa)
        csa.set_registers(cpu)
        cpu.pc.set(0x1000)
        cpu.sp.set(0x7000)
        cpu.psw.set(0xB80)
        cpu.icr.set(0)
        emu = emulator_class(platform)
        emu.add_exit_point(0x1010)
        machine.emulate(emu)

        # Both modeled calls returned to the next instruction, and f's tail
        # and ret ran once each.
        self.assertEqual(emu.read_register("d3"), 2)
        self.assertEqual(emu.read_register("d2"), 1)
        self.assertEqual(emu.read_register("d8"), 0x1111)
        self.assertEqual(emu.read_register("sp"), 0x7000)
        self.assertEqual(emu.read_register("fcx"), csa.fcx)
        self.assertEqual(emu.read_register("pcxi"), 0)

    def test_angr_model_returns_as_ret(self):
        self.model_returns_as_ret(emulators.AngrEmulator)

    def test_ghidra_model_returns_as_ret(self):
        self.model_returns_as_ret(emulators.GhidraEmulator)

    def test_unicorn_model_returns_as_ret(self):
        self.model_returns_as_ret(emulators.UnicornEmulator)

    def test_angr_call_without_csa(self):
        # call; the free list is empty.
        code = bytes.fromhex("6d000200" "0000")
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        cpu.pc.set(0x1000)
        cpu.fcx.set(0)
        emu = emulators.AngrEmulator(self.platform)
        emu.add_exit_point(0x1006)
        with self.assertRaises(exceptions.EmulationExecExceptionFailure):
            machine.emulate(emu)


class TriCoreUnicornPswTests(unittest.TestCase):
    # QEMU keeps PSW's status flags apart from PSW; reading and writing psw
    # must reach them.
    platform = platforms.Platform(
        platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
    )

    def run_code(self, code, **registers):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        cpu.pc.set(0x1000)
        for name, value in registers.items():
            getattr(cpu, name).set(value)
        emu = emulators.UnicornEmulator(self.platform)
        emu.add_exit_point(0x1000 + len(code))
        machine.emulate(emu)
        return emu

    def test_written_carry_reaches_addc(self):
        # addc d1,d2,d3
        emu = self.run_code(bytes.fromhex("0b325010"), d2=0, d3=0, psw=0x80000B80)
        self.assertEqual(emu.read_register("d1"), 1)

    def test_read_sees_flags_set(self):
        # add d1,d2,d3 overflows, setting V, SV, AV and SAV but not C.
        emu = self.run_code(bytes.fromhex("0b320010"), d2=0x7FFFFFFF, d3=1, psw=0xB80)
        self.assertEqual(emu.read_register("psw"), 0x78000B80)

    def test_round_trip(self):
        # nop
        emu = self.run_code(bytes.fromhex("0000"), psw=0xA8000B80)
        self.assertEqual(emu.read_register("psw"), 0xA8000B80)


class TriCoreSleighSemanticsTests(unittest.TestCase):
    # Ghidra's TriCore sleigh, which angr runs through pypcode's copy, gets
    # these wrong; Unicorn (QEMU) gets them right. Each expected failure is a
    # sleigh bug to fix upstream in Ghidra's tricore.sinc.
    platform = platforms.Platform(
        platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
    )

    PSW_C = 1 << 31
    PSW_V = 1 << 30

    def run_code(self, emulator_class, code, **registers):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(
            state.memory.code.Executable.from_bytes(bytes.fromhex(code), address=0x4000)
        )
        cpu.pc.set(0x4000)
        cpu.psw.set(0xB80)
        for name, value in registers.items():
            getattr(cpu, name).set(value)
        emu = emulator_class(self.platform)
        emu.add_exit_point(0x4000 + len(code) // 2)
        machine.emulate(emu)
        return emu

    def adds_saturates(self, emulator_class):
        # adds d2,d0,d1
        emu = self.run_code(emulator_class, "0b102020", d0=0x7FFFFFFF, d1=1)
        self.assertEqual(emu.read_register("d2"), 0x7FFFFFFF)

    def sub_overflow(self, emulator_class):
        # sub d2,d0,d1: 1 - 0x7fffffff doesn't overflow, though the result's
        # sign bit is set. The sleigh takes V from the sign bit.
        emu = self.run_code(emulator_class, "0b108020", d0=1, d1=0x7FFFFFFF)
        self.assertEqual(emu.read_register("psw") & self.PSW_V, 0)

    def subx_subc(self, emulator_class):
        # subx d2,d0,d1; subc d3,d4,d5: 0x1_00000000 - 1. pypcode's subx sets
        # C as a borrow, but its subc takes C as a carry.
        emu = self.run_code(emulator_class, "0b10c0200b54d030", d0=0, d1=1, d4=1, d5=0)
        self.assertEqual(emu.read_register("d2"), 0xFFFFFFFF)
        self.assertEqual(emu.read_register("d3"), 0)

    def subc_without_carry(self, emulator_class):
        # subc d3,d4,d5 with C clear: 5 - 7 + 0 - 1. Ghidra's subc takes C as
        # a borrow.
        emu = self.run_code(emulator_class, "0b54d030", d4=5, d5=7)
        self.assertEqual(emu.read_register("d3"), 0xFFFFFFFD)

    def sub_b(self, emulator_class):
        # sub.b d2,d0,d1. The sleigh keeps only byte 0.
        emu = self.run_code(emulator_class, "0b108024", d0=1, d1=0x7FFFFFFF)
        self.assertEqual(emu.read_register("d2"), 0x81010102)

    def parity(self, emulator_class):
        # parity d2,d0. The sleigh keeps only byte 0's parity.
        emu = self.run_code(emulator_class, "4b002020", d0=0x7FFFFFFF)
        self.assertEqual(emu.read_register("d2"), 0x01000000)

    def mul_u(self, emulator_class):
        # mul.u e2,d0,d1. The sleigh multiplies in 32 bits.
        emu = self.run_code(emulator_class, "73106820", d0=0x7FFFFFFF, d1=0xFFFFFFFF)
        self.assertEqual(emu.read_register("d2"), 0x80000001)
        self.assertEqual(emu.read_register("d3"), 0x7FFFFFFE)

    def sha_carry(self, emulator_class):
        # sha d2,d0,d1: 7 << 30 shifts a 1 out, which sets C.
        emu = self.run_code(emulator_class, "0f101020", d0=7, d1=30)
        self.assertEqual(emu.read_register("psw") & self.PSW_C, self.PSW_C)

    @unittest.expectedFailure
    def test_angr_adds_saturates(self):
        self.adds_saturates(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_adds_saturates(self):
        self.adds_saturates(emulators.GhidraEmulator)

    def test_unicorn_adds_saturates(self):
        self.adds_saturates(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_sub_overflow(self):
        self.sub_overflow(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_sub_overflow(self):
        self.sub_overflow(emulators.GhidraEmulator)

    def test_unicorn_sub_overflow(self):
        self.sub_overflow(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_subx_subc(self):
        self.subx_subc(emulators.AngrEmulator)

    def test_ghidra_subx_subc(self):
        self.subx_subc(emulators.GhidraEmulator)

    def test_unicorn_subx_subc(self):
        self.subx_subc(emulators.UnicornEmulator)

    def test_angr_subc_without_carry(self):
        self.subc_without_carry(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_subc_without_carry(self):
        self.subc_without_carry(emulators.GhidraEmulator)

    def test_unicorn_subc_without_carry(self):
        self.subc_without_carry(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_sub_b(self):
        self.sub_b(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_sub_b(self):
        self.sub_b(emulators.GhidraEmulator)

    def test_unicorn_sub_b(self):
        self.sub_b(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_parity(self):
        self.parity(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_parity(self):
        self.parity(emulators.GhidraEmulator)

    def test_unicorn_parity(self):
        self.parity(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_mul_u(self):
        self.mul_u(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_mul_u(self):
        self.mul_u(emulators.GhidraEmulator)

    def test_unicorn_mul_u(self):
        self.mul_u(emulators.UnicornEmulator)

    @unittest.expectedFailure
    def test_angr_sha_carry(self):
        self.sha_carry(emulators.AngrEmulator)

    @unittest.expectedFailure
    def test_ghidra_sha_carry(self):
        self.sha_carry(emulators.GhidraEmulator)

    def test_unicorn_sha_carry(self):
        self.sha_carry(emulators.UnicornEmulator)


class TriCoreUseropTests(unittest.TestCase):
    """The sleigh leaves these instructions to user ops, which SmallWorld runs
    on angr and Ghidra. Unicorn (QEMU) runs them itself, and checks the
    expected values."""

    platform = platforms.Platform(
        platforms.Architecture.TRICORE, platforms.Byteorder.LITTLE
    )
    EMULATORS = (
        emulators.AngrEmulator,
        emulators.GhidraEmulator,
        emulators.UnicornEmulator,
    )
    PSW_V = 1 << 30
    RAM = 0x6000

    def run_code(self, emulator_class, code, ram=b"", **registers):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(
            state.memory.code.Executable.from_bytes(bytes.fromhex(code), address=0x4000)
        )
        machine.add(
            state.memory.RawMemory.from_bytes(ram.ljust(0x100, b"\0"), self.RAM)
        )
        cpu.pc.set(0x4000)
        cpu.psw.set(0xB80)
        for name, value in registers.items():
            getattr(cpu, name).set(value)
        emu = emulator_class(self.platform)
        emu.add_exit_point(0x4000 + len(code) // 2)
        machine.emulate(emu)
        return emu

    def each_emulator(self, emulator_classes=EMULATORS):
        for emulator_class in emulator_classes:
            with self.subTest(emulator=emulator_class.__name__):
                yield emulator_class

    def test_synchronization_does_nothing(self):
        # isync; dsync
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, "0d00c0040d008004", d2=7)
            self.assertEqual(emu.read_register("d2"), 7)

    def test_cache_maintenance_keeps_its_addressing(self):
        # cachea.i [a2+]4
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, "89208403", a2=self.RAM)
            self.assertEqual(emu.read_register("a2"), self.RAM + 4)

    def test_crc32(self):
        # crc32 d2,d1,d0
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class, "4b103020", d0=0x12345678, d1=0x0F0F0F0F
            )
            self.assertEqual(
                emu.read_register("d2"),
                zlib.crc32(bytes.fromhex("12345678"), 0x0F0F0F0F),
            )

    def test_bmerge(self):
        # bmerge d2,d0,d1
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class, "4b101020", d0=0x12345678, d1=0x0F0F0F0F
            )
            self.assertEqual(emu.read_register("d2"), 0x227D2AD5)

    def test_bsplit(self):
        # bsplit e2,d0
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, "4b009020", d0=0x12345678)
            self.assertEqual(emu.read_register("d2"), 0x46EC)
            self.assertEqual(emu.read_register("d3"), 0x1416)

    def context_values(self, context):
        return {name: 0x100 + i for i, name in enumerate(context) if name != "psw"}

    def check_store(self, code, context):
        registers = self.context_values(context)
        registers["a2"] = self.RAM
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, code, **registers)
            words = emu.read_memory(self.RAM, 4 * len(context))
            for i, name in enumerate(context):
                expected = 0xB80 if name == "psw" else registers[name]
                self.assertEqual(
                    int.from_bytes(words[4 * i : 4 * i + 4], "little"), expected, name
                )

    def check_load(self, code, context):
        ram = b"".join((0x200 + i).to_bytes(4, "little") for i in range(len(context)))
        registers = self.context_values(context)
        registers["a2"] = self.RAM
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, code, ram=ram, **registers)
            for i, name in enumerate(context):
                if i >= 2:
                    expected = 0x200 + i
                elif name == "psw":
                    expected = 0xB80
                else:
                    expected = registers[name]
                self.assertEqual(emu.read_register(name), expected, name)

    def test_stlcx(self):
        # stlcx [a2]0
        self.check_store("49208009", platforms.defs.tricore.TRICORE_LOWER_CONTEXT)

    def test_stucx(self):
        # stucx [a2]0
        self.check_store("4920c009", platforms.defs.tricore.TRICORE_UPPER_CONTEXT)

    def test_ldlcx(self):
        # ldlcx [a2]0, which doesn't load PCXI or A11
        self.check_load("49200009", platforms.defs.tricore.TRICORE_LOWER_CONTEXT)

    def test_lducx(self):
        # lducx [a2]0, which doesn't load PCXI or PSW
        self.check_load("49204009", platforms.defs.tricore.TRICORE_UPPER_CONTEXT)

    def test_angr_syscall_is_hookable(self):
        # syscall 0x105; mov d3,1
        numbers = []
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(
            state.memory.code.Executable.from_bytes(
                bytes.fromhex("ad509000" "82130000"), address=0x4000
            )
        )
        cpu.pc.set(0x4000)
        emu = emulators.AngrEmulator(self.platform)
        emu.hook_syscalls(lambda emu, number: numbers.append(number))
        emu.add_exit_point(0x4006)
        machine.emulate(emu)
        self.assertEqual(numbers, [0x105])
        self.assertEqual(emu.read_register("d3"), 1)

    def test_ghidra_syscall_raises(self):
        with self.assertRaisesRegex(
            exceptions.EmulationExecExceptionFailure, "syscall 261"
        ):
            self.run_code(emulators.GhidraEmulator, "ad509000")

    def test_debug_without_debug_mode_does_nothing(self):
        for emulator_class in self.each_emulator():
            emu = self.run_code(emulator_class, "0d000001", d2=7)
            self.assertEqual(emu.read_register("d2"), 7)

    def test_trapv_without_overflow_does_nothing(self):
        # Unicorn hangs on this, so it's left out.
        for emulator_class in self.each_emulator(
            (emulators.AngrEmulator, emulators.GhidraEmulator)
        ):
            emu = self.run_code(emulator_class, "0d000005", d2=7)
            self.assertEqual(emu.read_register("d2"), 7)

    def test_traps_raise(self):
        # trapv with V set; wait
        for code, psw in (("0d000005", 0xB80 | self.PSW_V), ("0d008005", 0xB80)):
            for emulator_class in self.each_emulator(
                (emulators.AngrEmulator, emulators.GhidraEmulator)
            ):
                with self.assertRaises(exceptions.EmulationExecExceptionFailure):
                    self.run_code(emulator_class, code, psw=psw)


class TriCoreLanguagePatchTests(unittest.TestCase):
    """The instructions SmallWorld's TriCore language patch fills in, which
    Ghidra's sleigh leaves empty or gets wrong; see
    nix/patches/make-tricore-patches.py. Unicorn (QEMU) checks the expected
    values where it has the instruction, and doesn't trap into a hang."""

    platform = TriCoreUseropTests.platform
    EMULATORS = TriCoreUseropTests.EMULATORS
    SLEIGH = (emulators.AngrEmulator, emulators.GhidraEmulator)
    RAM = TriCoreUseropTests.RAM
    run_code = TriCoreUseropTests.run_code
    each_emulator = TriCoreUseropTests.each_emulator

    # The context save area: four 64-byte blocks in RAM, the first named by
    # the link 0x180 and linked to the second.
    CSA = 0x180
    ICR = 0x8005  # IE set, CCPN 5

    def check_conversion(self, code, cases, emulator_classes=EMULATORS):
        for emulator_class in self.each_emulator(emulator_classes):
            for d1, d0, expected in cases:
                emu = self.run_code(emulator_class, code, d1=d1, d0=d0)
                self.assertEqual(
                    emu.read_register("d2"), expected, f"d1={d1:#x} d0={d0:#x}"
                )

    def test_ftoi(self):
        # ftoi d2,d1: to nearest, ties to even, saturating; a NaN gives 0.
        self.check_conversion(
            "4b010121",
            (
                (_f32(2.5), 0, 2),
                (_f32(3.5), 0, 4),
                (_f32(-2.5), 0, 0xFFFFFFFE),
                (_f32(1e10), 0, 0x7FFFFFFF),
                (_f32(-1e10), 0, 0x80000000),
                (0x7FC00000, 0, 0),
            ),
        )

    def test_ftoiz(self):
        # ftoiz d2,d1: toward zero, saturating.
        self.check_conversion(
            "4b013121",
            (
                (_f32(2.75), 0, 2),
                (_f32(-2.75), 0, 0xFFFFFFFE),
                (_f32(1e10), 0, 0x7FFFFFFF),
                (0x7FC00000, 0, 0),
            ),
        )

    def test_ftou(self):
        # ftou d2,d1: to nearest, ties to even; a negative value gives 0.
        # Unicorn's QEMU predates ftou, and traps on it.
        self.check_conversion(
            "4b012121",
            (
                (_f32(2.5), 0, 2),
                (_f32(3.5), 0, 4),
                (_f32(3e9), 0, 3000000000),
                (_f32(5e9), 0, 0xFFFFFFFF),
                (_f32(-1.0), 0, 0),
                (0x7FC00000, 0, 0),
            ),
            self.SLEIGH,
        )

    def test_ftouz(self):
        # ftouz d2,d1: toward zero.
        self.check_conversion(
            "4b017121",
            ((_f32(3.875), 0, 3), (_f32(5e9), 0, 0xFFFFFFFF), (_f32(-0.5), 0, 0)),
        )

    def test_utof(self):
        # utof d2,d1: to nearest.
        self.check_conversion(
            "4b016121",
            (
                (7, 0, _f32(7.0)),
                (0xFFFFFFFF, 0, _f32(4294967296.0)),
                (0x80000001, 0, _f32(2147483648.0)),
            ),
        )

    # QEMU doesn't have the Q31 conversions; the values follow the manual.

    def test_ftoq31(self):
        # ftoq31 d2,d1,d0: d1 / 2 ** d0[8:0], as a Q31 fraction, to nearest.
        self.check_conversion(
            "4b011121",
            (
                (_f32(0.5), 0, 0x40000000),
                (_f32(3.0), 2, 0x60000000),
                (_f32(0.25), 0x1FF, 0x40000000),
                (_f32(1.5 * 2**-31), 0, 2),
                (_f32(1.0), 0, 0x7FFFFFFF),
                (_f32(-1.0), 0, 0x80000000),
                (_f32(-4.0), 0, 0x80000000),
                (0x00000001, 0x100, 0),  # a subnormal counts as zero
                (0x7FC00000, 0, 0),
            ),
            self.SLEIGH,
        )

    def test_ftoq31z(self):
        # ftoq31z d2,d1,d0: toward zero.
        self.check_conversion(
            "4b018121",
            ((_f32(1.5 * 2**-31), 0, 1), (_f32(-0.75), 1, 0xD0000000)),
            self.SLEIGH,
        )

    def test_q31tof(self):
        # q31tof d2,d1,d0: d1 as a Q31 fraction, times 2 ** d0[8:0].
        self.check_conversion(
            "4b015121",
            (
                (0x40000000, 0, _f32(0.5)),
                (0x80000000, 0, _f32(-1.0)),
                (0x40000000, 2, _f32(2.0)),
                (0x40000000, 0x1FF, _f32(0.25)),
                (0x00000001, 0x138, 0),  # 2 ** -231 flushes to zero
                (0xFFFFFFFF, 0x138, 0x80000000),
            ),
            self.SLEIGH,
        )

    def test_unpack(self):
        # unpack e2,d1: d3 gets the exponent and d2 the 2.30 mantissa.
        cases = (
            (_f32(3.0), 1, 0x60000000),
            (_f32(-3.0), 1, 0x60000000),
            (0, 0xFFFFFF81, 0),
            (1, 0xFFFFFF82, 0x80),
            (0x7F800000, 255, 0),
        )
        for emulator_class in self.each_emulator():
            for d1, exponent, mantissa in cases:
                emu = self.run_code(emulator_class, "4b018020", d1=d1)
                self.assertEqual(emu.read_register("d3"), exponent, hex(d1))
                self.assertEqual(emu.read_register("d2"), mantissa, hex(d1))

    def test_pack(self):
        # pack d4,e2,d1: d3 holds the exponent, d2 the mantissa, d1's top bit
        # the sign.
        cases = (
            (0, 0xC0000000, 0, _f32(3.0)),
            (0, 0xC0000000, 0x80000000, _f32(-3.0)),
            (0, 0xC0000180, 0, 0x40400002),  # rounds up
            (0, 0xC0000080, 0, 0x40400000),  # a tie rounds to even
            (255, 0x00400000, 0, 0x7F804000),  # a NaN keeps its payload
            (127, 0x80000000, 0, 0x7F800000),  # overflows to infinity
            (0xFFFFFF80, 0x80000000, 0, 0),  # underflows to zero
            (5, 0, 0, 0),
        )
        for emulator_class in self.each_emulator():
            for d3, d2, d1, expected in cases:
                emu = self.run_code(emulator_class, "6b010042", d3=d3, d2=d2, d1=d1)
                self.assertEqual(emu.read_register("d4"), expected, (d3, d2, d1))

    def csa(self, words):
        return b"".join(word.to_bytes(4, "little") for word in words)

    def lower_context_values(self):
        return {
            name: 0x100 + i
            for i, name in enumerate(platforms.defs.tricore.TRICORE_LOWER_CONTEXT)
            if name != "pcxi"
        }

    def check_lower_save(self, code, icr):
        registers = self.lower_context_values()
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class,
                code,
                ram=self.csa([self.CSA + 1]),
                pcxi=0x123,
                fcx=self.CSA,
                lcx=self.CSA + 3,
                icr=self.ICR,
                **registers,
            )
            words = emu.read_memory(self.RAM, 64)
            for i, name in enumerate(platforms.defs.tricore.TRICORE_LOWER_CONTEXT):
                expected = 0x123 if name == "pcxi" else registers[name]
                self.assertEqual(
                    int.from_bytes(words[4 * i : 4 * i + 4], "little"), expected, name
                )
            self.assertEqual(emu.read_register("fcx"), self.CSA + 1)
            # PCXI links the block as a lower context, with ICR's CCPN and
            # IE, in TriCore 1.6.1's layout.
            self.assertEqual(
                emu.read_register("pcxi"), (5 << 22) | (1 << 21) | self.CSA
            )
            self.assertEqual(emu.read_register("icr"), icr)

    def test_svlcx(self):
        self.check_lower_save("0d000002", self.ICR)

    def test_bisr(self):
        # bisr 9 (RC) and bisr 9 (SRC): also set ICR.IE and ICR.CCPN.
        for code in ("ad900000", "e009"):
            self.check_lower_save(code, 0x8009)

    def test_rslcx(self):
        values = [0x200 + i for i in range(16)]
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class,
                "0d004002",
                ram=self.csa(values),
                pcxi=self.CSA,
                fcx=self.CSA + 2,
            )
            for i, name in enumerate(platforms.defs.tricore.TRICORE_LOWER_CONTEXT):
                if name != "pcxi":
                    self.assertEqual(emu.read_register(name), values[i], name)
            self.assertEqual(emu.read_register("pcxi"), values[0])
            self.assertEqual(emu.read_register("fcx"), self.CSA)
            # The block goes back on the free list.
            self.assertEqual(emu.read_memory(self.RAM, 4), self.csa([self.CSA + 2]))

    def test_svlcx_and_rslcx_round_trip(self):
        # svlcx; mov d2,1; rslcx
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class,
                "0d000002" "8212" "0d004002",
                ram=self.csa([self.CSA + 1]),
                pcxi=0,
                fcx=self.CSA,
                lcx=self.CSA + 3,
                icr=0,
                d2=7,
            )
            self.assertEqual(emu.read_register("d2"), 7)
            self.assertEqual(emu.read_register("fcx"), self.CSA)
            self.assertEqual(emu.read_register("pcxi"), 0)

    def test_context_traps_raise(self):
        # Unicorn takes the traps through BTV, which this doesn't set up.
        ram = self.csa([self.CSA + 1])
        for code, registers, message in (
            ("0d000002", {"fcx": 0}, "FCX is zero"),
            ("0d000002", {"fcx": self.CSA, "lcx": self.CSA}, "FCX reached LCX"),
            ("ad900000", {"fcx": 0}, "FCX is zero"),
            ("0d004002", {"pcxi": 0}, "PCXI is zero"),
            ("0d004002", {"pcxi": self.CSA | 1 << 20}, "upper context"),
        ):
            for emulator_class in self.each_emulator(self.SLEIGH):
                with self.assertRaisesRegex(
                    exceptions.EmulationExecExceptionFailure, message
                ):
                    self.run_code(emulator_class, code, ram=ram, **registers)

    def test_angr_patched_language_is_quiet(self):
        from smallworld.emulators.angr.machdefs import tricore

        tricore._check_language.cache_clear()
        try:
            with self.assertNoLogs(tricore.logger, "WARNING"):
                tricore._check_language("tricore:LE:32:default")
        finally:
            tricore._check_language.cache_clear()

    def test_angr_unpatched_language_warns(self):
        import pypcode

        from smallworld.emulators.angr.machdefs import tricore

        # The stock language lifts svlcx to its instruction mark alone.
        mark = types.SimpleNamespace(opcode=pypcode.OpCode.IMARK)
        context = mock.Mock()
        context.translate.return_value.ops = [mark]
        tricore._check_language.cache_clear()
        try:
            with mock.patch.object(tricore.pypcode, "Context", return_value=context):
                with self.assertLogs(tricore.logger, "WARNING") as logs:
                    tricore._check_language("tricore:LE:32:default")
        finally:
            tricore._check_language.cache_clear()
        self.assertIn("unpatched", logs.output[0])


class TriCoreCallContextTests(unittest.TestCase):
    """`call` and `ret` save and restore the upper context as the manual
    says, with PCXI's fields where TriCore 1.6.1 has them: on Ghidra through
    SmallWorld's own `saveCallerState` and `restoreCallerState`, which
    replace Ghidra's, on Unicorn with
    nix/patches/unicorn-tricore-161-context-fields.patch, and on PANDA with
    nix/patches/panda-qemu-tricore-161-field-setter.patch."""

    run_code = TriCoreUseropTests.run_code
    each_emulator = TriCoreUseropTests.each_emulator
    platform = TriCoreUseropTests.platform
    EMULATORS = TriCoreUseropTests.EMULATORS
    SLEIGH = TriCoreLanguagePatchTests.SLEIGH
    RAM = TriCoreUseropTests.RAM
    CSA = TriCoreLanguagePatchTests.CSA
    csa = TriCoreLanguagePatchTests.csa

    def test_call(self):
        # call +4; nop; nop
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class,
                "5c02" "0000" "0000",
                ram=self.csa([self.CSA + 1]),
                pcxi=0x123,
                fcx=self.CSA,
                lcx=self.CSA + 3,
                icr=0x8005,
                d8=0x88,
            )
            # CCPN in bits 29:22, PIE in 21 and UL in 20
            self.assertEqual(emu.read_register("pcxi"), 0x01700180)
            self.assertEqual(emu.read_register("fcx"), self.CSA + 1)
            # The block holds the old PCXI, and D8 in its fifth word.
            self.assertEqual(emu.read_memory(self.RAM, 4), self.csa([0x123]))
            self.assertEqual(emu.read_memory(self.RAM + 16, 4), self.csa([0x88]))

    PANDA_CALL_SCRIPT = """
import unit
from smallworld import emulators

tests = unit.TriCoreCallContextTests()
emu = tests.run_code(
    emulators.PandaEmulator,
    "5c02" "0000" "0000",
    ram=tests.csa([tests.CSA + 1]),
    pcxi=0x123,
    fcx=tests.CSA,
    lcx=tests.CSA + 3,
    icr=0x8005,
)
print(hex(emu.read_register("pcxi")), flush=True)
"""

    def test_call_on_panda(self):
        # PANDA's QEMU also wrote TriCore 1.3's fields over PCPN, without
        # nix/patches/panda-qemu-tricore-161-field-setter.patch. A separate
        # process, since one process can't run two PANDAs.
        cwd = os.path.abspath(os.path.dirname(__file__))
        result = subprocess.run(
            wrap_python_command(["python3", "-c", self.PANDA_CALL_SCRIPT]),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=300,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout.split()[-1], b"0x1700180")

    def test_ret(self):
        # ret, from the upper context that PCXI names, with call depth
        # counting off so that it doesn't underflow. PSW bits 25:24 stay.
        saved = [0x456, 0xB00, 0x7000, 0x4002] + [0] * 12
        for emulator_class in self.each_emulator():
            emu = self.run_code(
                emulator_class,
                "0090",
                ram=self.csa(saved),
                pcxi=(1 << 20) | self.CSA,
                fcx=self.CSA + 1,
                a11=0x4002,
                psw=0x03000B00,
            )
            self.assertEqual(emu.read_register("pcxi"), 0x456)
            self.assertEqual(emu.read_register("fcx"), self.CSA)
            self.assertEqual(emu.read_register("a10"), 0x7000)
            self.assertEqual(emu.read_register("psw"), 0x03000B00)
            self.assertEqual(emu.read_memory(self.RAM, 4), self.csa([self.CSA + 1]))

    def test_context_traps_raise(self):
        # Unicorn takes the traps through BTV, which this doesn't set up.
        ram = self.csa([self.CSA + 1])
        for code, registers, message in (
            ("5c02" "0000" "0000", {"fcx": 0}, "FCX is zero"),
            (
                "5c02" "0000" "0000",
                {"fcx": self.CSA, "lcx": self.CSA},
                "FCX reached LCX",
            ),
            ("0090", {"pcxi": 0, "psw": 0xB00}, "PCXI is zero"),
            ("0090", {"pcxi": self.CSA, "psw": 0xB00}, "lower context"),
        ):
            for emulator_class in self.each_emulator(self.SLEIGH):
                with self.assertRaisesRegex(
                    exceptions.EmulationExecExceptionFailure, message
                ):
                    self.run_code(emulator_class, code, ram=ram, **registers)


class TriCoreUnicornContextFieldTests(unittest.TestCase):
    """Unicorn's enable and disable use ICR.IE where TriCore 1.6.1 has it,
    with nix/patches/unicorn-tricore-161-context-fields.patch; its QEMU kept
    TriCore 1.3's position."""

    run_code = TriCoreUseropTests.run_code
    platform = TriCoreUseropTests.platform
    RAM = TriCoreUseropTests.RAM

    def test_enable_and_disable_use_bit_15(self):
        for code, icr, expected in (
            ("0d000003", 0x0005, 0x8005),  # enable
            ("0d004003", 0x8005, 0x0005),  # disable
        ):
            emu = self.run_code(emulators.UnicornEmulator, code, icr=icr)
            self.assertEqual(emu.read_register("icr"), expected, code)


class UnicornPPC64InitTests(unittest.TestCase):
    """PPC64MachineDef.__init__ used `super(...)` without calling __init__."""

    LOGGER = "smallworld.emulators.unicorn.machdefs.ppc"

    def test_ppc64_machdef_calls_base_init(self):
        calls = []

        def record_init(self, *args, **kwargs):
            calls.append((args, kwargs))

        with mock.patch.object(PPCMachineDef, "__init__", record_init):
            PPC64MachineDef()
        self.assertEqual(calls, [((), {})])

    def test_ppc64_machdef_instantiates_with_registers(self):
        machdef = PPC64MachineDef()
        self.assertEqual(machdef.uc_reg("r0"), unicorn.ppc_const.UC_PPC_REG_0)

    def test_ppc64_machdef_warns_on_unpatched_unicorn(self):
        with mock.patch.object(ppc_machdefs, "unicorn_runs_ppc64", return_value=False):
            with self.assertLogs(self.LOGGER, level="WARNING"):
                PPC64MachineDef()

    def test_ppc64_machdef_is_quiet_on_patched_unicorn(self):
        with mock.patch.object(ppc_machdefs, "unicorn_runs_ppc64", return_value=True):
            with self.assertNoLogs(self.LOGGER, level="WARNING"):
                PPC64MachineDef()


class SysVFloatArgRegisterTests(unittest.TestCase):
    """Calling conventions were missing trailing FP argument registers."""

    def test_amd64_fp_arg_regs_include_xmm6_xmm7(self):
        expected = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"]
        self.assertEqual(AMD64SysVCallingContext._float_arg_regs, expected)
        self.assertEqual(AMD64SysVCallingContext._double_arg_regs, expected)

    def test_aarch64_fp_arg_regs_are_s0_to_s7_and_d0_to_d7(self):
        self.assertEqual(
            AArch64SysVCallingContext._float_arg_regs,
            ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7"],
        )
        self.assertEqual(
            AArch64SysVCallingContext._double_arg_regs,
            ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"],
        )

    def test_riscv64_fp_arg_regs_are_fa0_to_fa7(self):
        expected = ["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"]
        self.assertEqual(RiscV64SysVCallingContext._float_arg_regs, expected)
        self.assertEqual(RiscV64SysVCallingContext._double_arg_regs, expected)

    def test_riscv32_fp_arg_regs_are_fa0_to_fa7(self):
        expected = ["fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7"]
        self.assertEqual(RiscV32SysVCallingContext._float_arg_regs, expected)
        self.assertEqual(RiscV32SysVCallingContext._double_arg_regs, expected)

    def test_mips64_fp_arg_regs_are_f12_to_f19(self):
        # n64 passes FP arguments in $f12-$f19 (fa0-fa7). The list previously
        # started at f13 and stopped at f18 -- missing the first (f12) and last
        # (f19) -- which the c99 fabs integration test now catches end to end.
        expected = ["f12", "f13", "f14", "f15", "f16", "f17", "f18", "f19"]
        self.assertEqual(MIPS64SysVCallingContext._float_arg_regs, expected)
        self.assertEqual(MIPS64SysVCallingContext._double_arg_regs, expected)
        # The two endiannesses must agree.
        self.assertEqual(
            MIPS64ELSysVCallingContext._float_arg_regs,
            MIPS64SysVCallingContext._float_arg_regs,
        )
        self.assertEqual(
            MIPS64ELSysVCallingContext._double_arg_regs,
            MIPS64SysVCallingContext._double_arg_regs,
        )

    def test_armv7a_fp_arg_regs_are_s0_to_s15_and_d0_to_d7(self):
        # AAPCS-VFP passes floats in s0-s15 (16) and doubles in d0-d7 (8); the
        # lists were truncated to 7 each.
        self.assertEqual(
            ArmV7ASysVCallingContext._float_arg_regs, [f"s{i}" for i in range(16)]
        )
        self.assertEqual(
            ArmV7ASysVCallingContext._double_arg_regs, [f"d{i}" for i in range(8)]
        )


class EightByteRegisterPairTests(unittest.TestCase):
    """Where an 8-byte integer lands on ABIs that pass it in a register pair."""

    ULL = ArgumentType.ULONGLONG
    UINT = ArgumentType.UINT

    @staticmethod
    def _offsets(ctx, types):
        for i, t in enumerate(types):
            ctx.add_argument(i, t)
        return [
            "stack" if on_stack else offset
            for on_stack, offset in zip(ctx._on_stack, ctx._arg_offset)
        ]

    def test_riscv32_fixed_pairs_are_not_aligned(self):
        # foo(ull, uint, ull, uint, ull) from tests/sysv: a0:a1, a2, a3:a4, a5, a6:a7
        types = [self.ULL, self.UINT, self.ULL, self.UINT, self.ULL]
        self.assertEqual(
            self._offsets(RiscV32SysVCallingContext(), types), [0, 2, 3, 5, 6]
        )

    def test_riscv32_variadic_pairs_are_aligned(self):
        ctx = RiscV32SysVCallingContext()
        ctx.add_argument(0, self.UINT)
        varargs = VariadicContext(ctx)
        CStdCallingContext.add_argument(varargs, 1, self.ULL)
        # a1 is skipped; the pair starts at a2.
        self.assertEqual(varargs._arg_offset[1], 2)

    def test_riscv32_variadic_pair_on_the_stack_is_padded(self):
        # v(1, 2, ..., 8, 9, 0x1122334455667788LL, 10), as
        # riscv64-linux-gnu-gcc -march=rv32gc -mabi=ilp32d passes it: 9 at
        # sp+0, the long long at sp+8 (sp+4 is padding), and 10 at sp+16.
        ctx = RiscV32SysVCallingContext()
        ctx.set_argument_types([self.UINT])
        emu = _RegMemEmulator()
        emu.regs["sp"] = 0x1000
        for i in range(8):
            emu.regs[f"a{i}"] = i + 1
        emu.write_memory(0x1000, (9).to_bytes(4, "little"))
        emu.write_memory(0x1004, b"\xff" * 4)
        emu.write_memory(0x1008, (0x1122334455667788).to_bytes(8, "little"))
        emu.write_memory(0x1010, (10).to_bytes(4, "little"))
        varargs = VariadicContext(ctx)
        values = [varargs.get_next_argument(self.UINT, emu) for _ in range(8)]
        values.append(varargs.get_next_argument(self.ULL, emu))
        values.append(varargs.get_next_argument(self.UINT, emu))
        self.assertEqual(values, [2, 3, 4, 5, 6, 7, 8, 9, 0x1122334455667788, 10])

    def test_riscv32_pair_with_one_register_left_is_split(self):
        # Seven uints leave only a7: the ull's low word goes in a7 and its
        # high word at sp+0, and the next argument at sp+4, as
        # riscv64-linux-gnu-gcc -march=rv32gc -mabi=ilp32d passes
        # s(1, ..., 7, 0x1122334455667788LL, 99).
        types = [self.UINT] * 7 + [self.ULL, self.UINT]
        ctx = RiscV32SysVCallingContext()
        ctx.set_argument_types(types)
        emu = _RegMemEmulator()
        emu.regs["sp"] = 0x1000
        ctx.set_argument(7, emu, 0x1122334455667788)
        ctx.set_argument(8, emu, 99)
        self.assertEqual(emu.regs["a7"], 0x55667788)
        self.assertEqual(emu.read_memory(0x1000, 8), bytes.fromhex("4433221163000000"))
        self.assertEqual(ctx.get_argument(7, self.ULL, emu), 0x1122334455667788)
        self.assertEqual(ctx.get_argument(8, self.UINT, emu), 99)

    def test_armv7a_pairs_are_still_aligned(self):
        self.assertEqual(
            self._offsets(ArmV7ASysVCallingContext(), [self.UINT, self.ULL]), [0, 2]
        )


class _RegisterDictEmulator:
    """Just enough of an emulator to satisfy calling-context register I/O."""

    def __init__(self, regs=None):
        self.regs = dict(regs or {})

    def read_register(self, name):
        return self.regs[name]

    def write_register(self, name, value):
        self.regs[name] = value


class PowerPC64SysVCallingContextTests(unittest.TestCase):
    """ELFv2: each argument owns a doubleword slot backed by r3-r10, and a
    floating-point argument in f1-f13 still uses up its slot."""

    A = ArgumentType

    def _place(self, types, varargs=()):
        ctx = PowerPC64SysVCallingContext()
        for i, t in enumerate(types):
            ctx.add_argument(i, t)
        if varargs:
            ctx = VariadicContext(ctx)
            for i, t in enumerate(varargs, start=len(types)):
                CStdCallingContext.add_argument(ctx, i, t)
        placed = []
        for i, t in enumerate(list(types) + list(varargs)):
            if ctx._on_stack[i]:
                placed.append(f"sp+{ctx._arg_offset[i]}")
            elif t in (self.A.FLOAT, self.A.DOUBLE) and not varargs:
                placed.append(ctx._double_arg_regs[ctx._arg_offset[i]])
            else:
                placed.append(ctx._eight_byte_arg_regs[ctx._arg_offset[i]])
        return placed

    def test_fp_arguments_use_up_their_gpr_slots(self):
        # bar() from tests/sysv: the second uint is the fourth slot, so r6.
        A = self.A
        types = [A.UINT, A.FLOAT, A.DOUBLE, A.UINT, A.DOUBLE, A.DOUBLE]
        self.assertEqual(self._place(types), ["r3", "f1", "f2", "r6", "f3", "f4"])

    def test_stack_arguments_follow_the_register_slots(self):
        # The parameter save area starts 32 bytes up; its first 8 slots
        # back r3-r10.
        self.assertEqual(self._place([self.A.INT] * 9)[-1], "sp+96")

    def test_fp_argument_past_the_gprs_still_takes_a_stack_slot(self):
        A = self.A
        placed = self._place([A.DOUBLE] * 9 + [A.INT])
        self.assertEqual(placed[-2:], ["f9", "sp+104"])

    def test_varargs_continue_in_gprs_then_the_stack(self):
        # foo() from tests/sysv.
        A = self.A
        placed = self._place(
            [A.ULONGLONG, A.UINT, A.ULONGLONG, A.UINT, A.ULONGLONG],
            varargs=[A.ULONGLONG, A.UINT, A.UINT, A.ULONGLONG],
        )
        self.assertEqual(
            placed, ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "sp+96"]
        )

    def test_int_return_is_sign_extended_and_uint_zero_extended(self):
        ctx = PowerPC64SysVCallingContext()
        emu = _RegisterDictEmulator()
        ctx.return_type = self.A.INT
        ctx._return_4_byte(emu, 0xFFFFFFFF)
        self.assertEqual(emu.regs["r3"], 0xFFFFFFFFFFFFFFFF)
        ctx.return_type = self.A.UINT
        ctx._return_4_byte(emu, 0xFFFFFFFF)
        self.assertEqual(emu.regs["r3"], 0xFFFFFFFF)

    SP = 0x7000

    def _set(self, types, values):
        ctx = PowerPC64SysVCallingContext()
        ctx.set_argument_types(types)
        emu = _RegMemEmulator()
        emu.write_register(ctx.platdef.sp_register, self.SP)
        for i, v in enumerate(values):
            ctx.set_argument(i, emu, v)
        return ctx, emu

    def test_int_arguments_are_extended_by_signedness(self):
        # As GCC and clang callers do: a 64-bit `li 4,-1` for an int in a
        # register, and an `std` of the whole doubleword (-9 at sp+96) for
        # one on the stack.  A callee like `long f(int x)` returns r3 as is.
        A = self.A
        ctx, emu = self._set(
            [A.INT, A.UINT] + [A.INT] * 6 + [A.INT, A.UINT],
            [-1, 0xFFFFFFFF, 2, 3, 4, 5, 6, 7, -9, 0xFFFFFFF7],
        )
        self.assertEqual(emu.regs["r3"], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(emu.regs["r4"], 0xFFFFFFFF)
        self.assertEqual(emu.read_memory(self.SP + 96, 8), b"\xff" * 7 + b"\xf7")
        self.assertEqual(
            emu.read_memory(self.SP + 104, 8), bytes(4) + b"\xff" * 3 + b"\xf7"
        )
        self.assertEqual(ctx.get_argument(0, A.INT, emu), -1)
        self.assertEqual(ctx.get_argument(8, A.INT, emu), -9)

    def test_stack_floats_are_singles_in_the_second_word(self):
        # GCC and clang callers both `stfs` the 14th and 15th arguments to
        # sp+140 and sp+148, and callees `lfs` them from there; the int
        # after them is a doubleword at sp+152.
        A = self.A
        types = [A.DOUBLE] * 13 + [A.FLOAT, A.FLOAT, A.INT]
        ctx, emu = self._set(types, [float(i) for i in range(13)] + [1.5, 2.5, -7])
        self.assertEqual(
            emu.read_memory(self.SP + 136, 8), bytes(4) + struct.pack(">f", 1.5)
        )
        self.assertEqual(
            emu.read_memory(self.SP + 144, 8), bytes(4) + struct.pack(">f", 2.5)
        )
        self.assertEqual(
            emu.read_memory(self.SP + 152, 8), (-7).to_bytes(8, "big", signed=True)
        )
        self.assertEqual(ctx.get_argument(13, A.FLOAT, emu), 1.5)
        self.assertEqual(ctx.get_argument(14, A.FLOAT, emu), 2.5)

    def test_float_argument_is_rounded_to_single_precision(self):
        # PowerPC's stfs truncates a value that isn't single-precision,
        # so the double written to f1 must already be rounded.
        ctx = PowerPC64SysVCallingContext()
        ctx.set_argument_types([self.A.FLOAT])
        emu = _RegisterDictEmulator()
        ctx.set_argument(0, emu, math.pi)
        (f1,) = struct.unpack(">d", emu.regs["f1"].to_bytes(8, "big"))
        (single,) = struct.unpack(">f", struct.pack(">f", math.pi))
        self.assertEqual(f1, single)

    def test_begin_call_sets_r12(self):
        # An ELFv2 global entry point computes r2 from r12.
        emu = _RegisterDictEmulator()
        context = PowerPC64SysVCallingContext()
        context.set_argument_types([ArgumentType.INT])
        context.begin_call(emu, 0x401000, [7], 0x500000)
        self.assertEqual(
            emu.regs, {"r12": 0x401000, "pc": 0x401000, "r3": 7, "lr": 0x500000}
        )


class UnicornPowerPCFacilityTests(unittest.TestCase):
    """Unicorn starts PowerPC CPUs with the FPU off; SmallWorld turns it on."""

    def test_fp_facility_is_enabled(self):
        for arch in (
            platforms.Architecture.POWERPC32,
            platforms.Architecture.POWERPC64,
        ):
            with self.subTest(arch=arch):
                emu = emulators.UnicornEmulator(
                    platforms.Platform(arch, platforms.Byteorder.BIG)
                )
                msr = emu.engine.reg_read(unicorn.ppc_const.UC_PPC_REG_MSR)
                self.assertTrue(msr & ppc_machdefs.MSR_FP)


class PandaPowerPCFacilityTests(unittest.TestCase):
    """QEMU's system-mode reset leaves the PowerPC FPU off; SmallWorld turns
    it on, as for Unicorn.  PANDA isn't needed: pandare2's arch is faked."""

    class _Panda:
        """pandare2's Panda, as far as configure_cpu uses it."""

        def __init__(self, msr):
            self.env = types.SimpleNamespace(msr=msr)
            self.arch = types.SimpleNamespace(cpu_env=lambda cpu: self.env)
            self.libpanda = types.SimpleNamespace(ppc_store_msr=self._store)

        def _store(self, env, value):
            assert env is self.env
            env.msr = value

    def test_fp_facility_is_enabled(self):
        for arch in (
            platforms.Architecture.POWERPC32,
            platforms.Architecture.POWERPC64,
        ):
            with self.subTest(arch=arch):
                machdef = emulators.panda.machdefs.PandaMachineDef.for_platform(
                    platforms.Platform(arch, platforms.Byteorder.BIG)
                )
                panda = self._Panda(1 << 60)
                machdef.configure_cpu(panda, None)
                # HV (bit 60) kept; FP, VSX and VEC (bits 13, 23, 25) set.
                self.assertEqual(
                    panda.env.msr, (1 << 60) | (1 << 13) | (1 << 23) | (1 << 25)
                )

    def test_other_architectures_are_left_alone(self):
        machdef = emulators.panda.machdefs.PandaMachineDef.for_platform(
            platforms.Platform(
                platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
            )
        )
        machdef.configure_cpu(object(), None)


class MipsReturnDoubleTests(unittest.TestCase):
    """MIPS o32 _read_return_double read f0 as the high word and f1 as low."""

    def test_read_return_double_word_order(self):
        ctx = MIPSSysVCallingContext()
        # 1.0 is 0x3FF0000000000000: f0 (low word) = 0, f1 (high) = 0x3FF00000.
        emu = _RegisterDictEmulator({"f0": 0x00000000, "f1": 0x3FF00000})
        self.assertEqual(ctx._read_return_double(emu), 1.0)

    def test_return_double_roundtrip(self):
        ctx = MIPSSysVCallingContext()
        emu = _RegisterDictEmulator()
        ctx._return_double(emu, -1234.5678)
        self.assertEqual(ctx._read_return_double(emu), -1234.5678)

    def test_read_return_float_masks_wide_f0(self):
        # f0 is 64 bits wide; a single-precision return leaves the value in the
        # low 32 bits. Unmasked, int.to_bytes(..., 4) raised OverflowError.
        ctx = MIPSELSysVCallingContext()
        emu = _RegisterDictEmulator({"f0": 0xDEADBEEF_3FC00000})  # 1.5 low, junk high
        self.assertEqual(ctx._read_return_float(emu), 1.5)

    def test_read_return_double_masks_wide_words(self):
        # o32 reassembles the double from two 32-bit halves; junk in the high
        # bits of f0/f1 would overflow the reassembled 64-bit value.
        ctx = MIPSSysVCallingContext()
        emu = _RegisterDictEmulator(
            {"f0": 0xAAAAAAAA_00000000, "f1": 0xBBBBBBBB_3FF00000}
        )
        self.assertEqual(ctx._read_return_double(emu), 1.0)

    def test_mips64_read_return_double_reads_full_width(self):
        # n64 returns a double in the full 64-bit f0. Reading only 4 bytes
        # raised struct.error (and OverflowError when the high bits were set).
        ctx = MIPS64SysVCallingContext()
        emu = _RegisterDictEmulator()
        ctx._return_double(emu, -1234.5678)
        self.assertEqual(ctx._read_return_double(emu), -1234.5678)


class SysVFloatArgPlacementTests(unittest.TestCase):
    """FP/stack argument placement in the SysV calling-convention model."""

    def test_powerpc_seventh_eighth_fp_args_use_registers(self):
        # PowerPC SysV passes FP arguments in f1-f8; the 7th and 8th must land
        # in registers, not spill to the stack.
        ctx = PowerPCSysVCallingContext()
        for i in range(8):
            ctx.add_argument(i, ArgumentType.DOUBLE)
        self.assertEqual(ctx._on_stack, [False] * 8)

    def test_aarch64_stack_four_byte_int_keeps_next_arg_eight_aligned(self):
        # A 4-byte int spilled to the AArch64 stack occupies a full 8-byte
        # slot, so a following 8-byte argument stays 8-aligned.
        ctx = AArch64SysVCallingContext()
        for i in range(8):
            ctx.add_argument(i, ArgumentType.INT)  # fill x0-x7
        ctx.add_argument(8, ArgumentType.INT)  # 4-byte int spills to the stack
        ctx.add_argument(9, ArgumentType.LONG)  # 8-byte value spills after it
        rel = ctx._arg_offset[9] - ctx._init_stack_offset
        self.assertEqual(rel % 8, 0)
        self.assertEqual(rel, 8)

    def test_powerpc_stack_float_reserves_eight_bytes(self):
        # PowerPC promotes a float to a double, so a stack-passed float occupies
        # an 8-byte slot -- set_argument writes 8 bytes there.
        ctx = PowerPCSysVCallingContext()
        for i in range(8):
            ctx.add_argument(i, ArgumentType.FLOAT)  # fill f1-f8
        ctx.add_argument(8, ArgumentType.FLOAT)  # stack slot A
        ctx.add_argument(9, ArgumentType.FLOAT)  # stack slot B
        self.assertEqual(ctx._arg_offset[9] - ctx._arg_offset[8], 8)

    def test_lp64_stack_floats_reserve_eight_bytes(self):
        # NEW-009 / NEW-011: every SysV model with 8-byte stack slots passes a
        # spilled float in a full 8-byte slot (verified against the
        # loongarch64-linux-gnu / mips64[el]-linux-gnuabi64 / riscv64-linux-gnu /
        # aarch64-linux-gnu / x86_64-linux-gnu toolchains). Eight float args fill
        # the FP registers; the 9th and 10th spill and must be 8 bytes apart,
        # not 4.  (RiscV passes them in a0 and a1 instead; see
        # RiscVFPArgFallbackTests.)
        for cls in (
            LoongArch64SysVCallingContext,
            MIPS64SysVCallingContext,
            MIPS64ELSysVCallingContext,
            AArch64SysVCallingContext,
            AMD64SysVCallingContext,
        ):
            ctx = cls()
            for i in range(10):
                ctx.add_argument(i, ArgumentType.FLOAT)
            self.assertTrue(ctx._on_stack[8] and ctx._on_stack[9], msg=cls.__name__)
            self.assertEqual(
                ctx._arg_offset[9] - ctx._arg_offset[8], 8, msg=cls.__name__
            )


class GhidraUserOpTests(unittest.TestCase):
    """Ghidra machine definitions name their userops as the languages do."""

    @classmethod
    def setUpClass(cls):
        # Importing the Ghidra machine definitions needs the JVM up, started
        # with the SymZ3 extension for the symbolic emulator.
        _ensure_pyghidra_started()

    def test_userops_are_the_languages_names(self):
        from smallworld.emulators.ghidra.machdefs import GhidraMachineDef

        for arch, byteorder in (
            (platforms.Architecture.MCS51, platforms.Byteorder.BIG),
            (platforms.Architecture.RISCV32, platforms.Byteorder.LITTLE),
            (platforms.Architecture.RISCV64, platforms.Byteorder.LITTLE),
        ):
            with self.subTest(arch=arch.name):
                machdef = GhidraMachineDef.for_platform(
                    platforms.Platform(arch, byteorder)
                )
                language = machdef.language
                names = {
                    language.getUserDefinedOpName(i)
                    for i in range(language.getNumberOfUserDefinedOpNames())
                }
                self.assertTrue(machdef.nop_userops | set(machdef.userops))
                self.assertLessEqual(machdef.nop_userops | set(machdef.userops), names)

    def test_angr_mcs51_table_matches_by_the_same_names(self):
        from smallworld.emulators.angr.machdefs.mcs51 import (
            MCS51UserOp as AngrMCS51UserOp,
        )
        from smallworld.emulators.ghidra.machdefs.mcs51 import MCS51MachineDef

        machdef = MCS51MachineDef()
        self.assertEqual(
            {member.short_name for member in AngrMCS51UserOp},
            machdef.nop_userops | set(machdef.userops),
        )
        for member in AngrMCS51UserOp:
            self.assertIs(AngrMCS51UserOp.named(member.short_name), member)
        self.assertIsNone(AngrMCS51UserOp.named("no such op"))

    def test_symbolic_emulator_takes_nop_userops(self):
        emulators.GhidraSymbolicEmulator(
            platforms.Platform(
                platforms.Architecture.RISCV64, platforms.Byteorder.LITTLE
            )
        )
        with self.assertRaises(exceptions.ConfigurationError):
            emulators.GhidraSymbolicEmulator(
                platforms.Platform(
                    platforms.Architecture.MCS51, platforms.Byteorder.BIG
                )
            )


class RiscVInstructionTests(unittest.TestCase):
    """RiscV instructions that need more than plain p-code or semantics:
    compressed decoding, branch aliases, traps and fences, on each backend
    that runs both widths."""

    ADDI = struct.pack("<I", 0x00150513)  # addi a0,a0,1
    FENCES = {
        "fence": struct.pack("<I", 0x0FF0000F),
        "fence.i": struct.pack("<I", 0x0000100F),
        "pause": struct.pack("<I", 0x0100000F),
    }
    EBREAKS = {
        "ebreak": struct.pack("<I", 0x00100073),
        "c.ebreak": struct.pack("<H", 0x9002),
    }
    ARCHS = (platforms.Architecture.RISCV32, platforms.Architecture.RISCV64)

    def run_code(self, emulator_class, arch, insn, setup=None):
        # addi; insn; addi, to the exit point after it.
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        code = self.ADDI + insn + self.ADDI
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        cpu.pc.set(0x1000)
        cpu.a0.set(0)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        emulator = emulator_class(platform)
        emulator.add_exit_point(0x1000 + len(code))
        machine.apply(emulator)
        if setup is not None:
            setup(emulator)
        try:
            emulator.run()
        except exceptions.EmulationExitpoint:
            pass
        return emulator

    def test_compressed_code_disassembles(self):
        # c.li t0,0; lb a0,0(a0); c.addi t0,1
        code = (
            bytes.fromhex("8142")
            + struct.pack("<I", 0x00050503)
            + bytes.fromhex("8502")
        )
        for arch in self.ARCHS:
            with self.subTest(arch=arch.name):
                platdef = platforms.PlatformDef.for_platform(
                    platforms.Platform(arch, platforms.Byteorder.LITTLE)
                )
                md = capstone.Cs(platdef.capstone_arch, platdef.capstone_mode)
                self.assertEqual(
                    [i.mnemonic for i in md.disasm(code, 0)], ["c.li", "lb", "c.addi"]
                )

    def test_branch_aliases_are_conditional_branches(self):
        # bgez a1; blez a1; c.beqz a0; c.bnez a0, as capstone names them
        code = struct.pack("<II", 0x0005D063, 0x00B05063) + bytes.fromhex("01c101e1")
        for arch in self.ARCHS:
            with self.subTest(arch=arch.name):
                platdef = platforms.PlatformDef.for_platform(
                    platforms.Platform(arch, platforms.Byteorder.LITTLE)
                )
                md = capstone.Cs(platdef.capstone_arch, platdef.capstone_mode)
                mnemonics = [i.mnemonic for i in md.disasm(code, 0)]
                self.assertEqual(len(mnemonics), 4)
                for mnemonic in mnemonics:
                    self.assertIn(mnemonic, platdef.conditional_branch_mnemonics)

    def test_fences_are_no_ops(self):
        for emulator_class in (
            emulators.GhidraEmulator,
            emulators.TritonEmulator,
            emulators.AngrEmulator,
        ):
            for arch in self.ARCHS:
                if emulator_class is emulators.AngrEmulator and arch != self.ARCHS[0]:
                    continue  # angr runs riscv64 through VEX, not p-code
                for name, insn in self.FENCES.items():
                    with self.subTest(
                        emulator=emulator_class.__name__, arch=arch.name, insn=name
                    ):
                        emulator = self.run_code(emulator_class, arch, insn)
                        self.assertEqual(emulator.read_register("a0"), 2)

    def test_triton_ebreak_raises_an_interrupt(self):
        for arch in self.ARCHS:
            for name, insn in self.EBREAKS.items():
                with self.subTest(arch=arch.name, insn=name):
                    interrupts: typing.List[int] = []
                    emulator = self.run_code(
                        emulators.TritonEmulator,
                        arch,
                        insn,
                        lambda emu: emu.hook_interrupts(
                            lambda emu, n: interrupts.append(n)
                        ),
                    )
                    self.assertEqual(interrupts, [0])
                    self.assertEqual(emulator.read_register("a0"), 2)

    def test_triton_rv32_refuses_a_double_in_an_fp_register(self):
        # Triton keeps 32 bits of RV32's 64-bit FP registers.
        emulator = emulators.TritonEmulator(
            platforms.Platform(self.ARCHS[0], platforms.Byteorder.LITTLE)
        )
        emulator.write_register("fa0", 0x3FC00000)
        emulator.write_register("ft11", 0xFFFFFFFF3FC00000)  # a NaN-boxed single
        self.assertEqual(emulator.read_register("fa0"), 0x3FC00000)
        with self.assertRaises(exceptions.ConfigurationError):
            emulator.write_register("fa0", 0x400921FB54442D18)

    def test_angr_rv32_ebreak_is_a_trap(self):
        for name, insn in self.EBREAKS.items():
            with self.subTest(insn=name):
                with self.assertRaisesRegex(
                    exceptions.EmulationExecExceptionFailure, "SigTRAP"
                ) as raised:
                    self.run_code(emulators.AngrEmulator, self.ARCHS[0], insn)
                self.assertEqual(raised.exception.pc, 0x1000 + len(self.ADDI))


class AngrSignalTests(unittest.TestCase):
    """angr fails as an instruction signals, with the exception class and pc
    the other emulators give, even when an exit point follows it directly.
    A syscall whose number is symbolic fails with a SmallWorld exception."""

    CODE = 0x1000

    def _run(self, arch, before, instruction, setup=None):
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(self.CODE, 0x1000)
        emu.write_code(self.CODE, before + instruction)
        emu.write_register("pc", self.CODE)
        if setup is not None:
            setup(emu)
        emu.add_exit_point(self.CODE + len(before) + len(instruction))
        emu.run()

    def test_signals(self):
        nop = bytes.fromhex("90")
        aarch64_nop = bytes.fromhex("1f2003d5")
        for name, arch, before, instruction, expected in (
            (
                "int3",
                platforms.Architecture.X86_64,
                nop,
                bytes.fromhex("cc"),
                exceptions.EmulationExecExceptionFailure,
            ),
            (
                "brk",
                platforms.Architecture.AARCH64,
                aarch64_nop,
                bytes.fromhex("000020d4"),
                exceptions.EmulationExecExceptionFailure,
            ),
            (
                "udf",
                platforms.Architecture.AARCH64,
                aarch64_nop,
                bytes.fromhex("00000000"),
                exceptions.EmulationExecInvalidFailure,
            ),
        ):
            with self.subTest(name):
                with self.assertRaises(exceptions.EmulationError) as raised:
                    self._run(arch, before, instruction)
                self.assertIs(type(raised.exception), expected)
                self.assertEqual(raised.exception.pc, self.CODE + len(before))

    def test_symbolic_syscall_number(self):
        def label_rax(emu):
            emu.write_register_label("rax", "number")

        with self.assertRaises(exceptions.SymbolicValueError):
            self._run(
                platforms.Architecture.X86_64,
                bytes.fromhex("90"),
                # syscall; nop. angr stops at an exit point directly after a
                # syscall without running it.
                bytes.fromhex("0f05" "90"),
                label_rax,
            )


class AngrPcodeSignedDivideTests(unittest.TestCase):
    """angr's p-code engine divides signed instructions signed: angr's own
    INT_SDIV and INT_SREM are unsigned."""

    # (dividend, divisor, quotient, remainder): C's truncating division.
    CASES = (
        (-7, 2, -3, -1),
        (7, -2, -3, 1),
        (-7, -2, 3, -1),
        (7, 2, 3, 1),
        (-(1 << 31), -1, -(1 << 31), 0),
    )
    M = 0xFFFFFFFF

    # div a0,a1,a2; rem a3,a1,a2
    RISCV = struct.pack("<2I", 0x02C5C533, 0x02C5E6B3), "a0", "a3"
    # div.w $a0,$a1,$a2; mod.w $a3,$a1,$a2
    LOONGARCH = struct.pack("<2I", 0x002018A4, 0x002098A7), "a0", "a3"

    def _emulator(self, arch, code):
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(code))
        return emu

    def _run(self, emu):
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass

    def test_concrete(self):
        for arch, (code, quotient, remainder) in (
            (platforms.Architecture.RISCV32, self.RISCV),
            (platforms.Architecture.LOONGARCH32, self.LOONGARCH),
        ):
            for a, b, q, r in self.CASES:
                with self.subTest(arch=arch.name, a=a, b=b):
                    emu = self._emulator(arch, code)
                    emu.write_register("a1", a & self.M)
                    emu.write_register("a2", b & self.M)
                    self._run(emu)
                    self.assertEqual(emu.read_register(quotient), q & self.M)
                    self.assertEqual(emu.read_register(remainder), r & self.M)

    def test_symbolic(self):
        import claripy

        code, quotient, remainder = self.RISCV
        emu = self._emulator(platforms.Architecture.RISCV32, code)
        emu.write_register("a1", -7 & self.M)
        emu.write_register_label("a1", "dividend")
        emu.write_register("a2", 2)
        self._run(emu)
        dividend = emu.read_register_symbolic("a1")
        solver = claripy.Solver()
        constraint = [dividend == -7 & self.M]
        for name, expected in ((quotient, -3), (remainder, -1)):
            value = emu.read_register_symbolic(name)
            self.assertTrue(value.symbolic)
            self.assertEqual(
                solver.eval(value, 2, extra_constraints=constraint),
                (expected & self.M,),
            )


class AngrMidBlockPcTests(unittest.TestCase):
    """angr's p-code engine runs a block at a time and moves its pc register
    only at the block's end, so a hook that read pc partway through a block
    got the block's first address, as did an unmapped access's failure.
    M68K's language doesn't write the pc itself; V850's does, which hid it
    there."""

    # nop; nop; move.l (0x2000).l, d0
    CODE = bytes.fromhex("4e714e71" "203900002000")

    def _emulator(self):
        emu = emulators.AngrEmulator(
            platforms.Platform(platforms.Architecture.M68K, platforms.Byteorder.BIG)
        )
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, self.CODE)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(self.CODE))
        return emu

    def test_instruction_hooks_see_their_own_address(self):
        emu = self._emulator()
        emu.map_memory(0x2000, 0x100)
        emu.write_memory(0x2000, b"\x11\x22\x33\x44")
        every = []
        emu.hook_instructions(lambda e: every.append(e.read_register("pc")))
        one = []
        emu.hook_instruction(0x1002, lambda e: one.append(e.read_register("pc")))
        emu.run()
        self.assertEqual(every, [0x1000, 0x1002, 0x1004])
        self.assertEqual(one, [0x1002])

    def test_memory_hook_sees_the_instruction_reading(self):
        emu = self._emulator()
        emu.map_memory(0x2000, 0x100)
        emu.write_memory(0x2000, b"\x11\x22\x33\x44")
        seen = []
        emu.hook_memory_read(
            0x2000, 0x2004, lambda e, a, s, d: seen.append(e.read_register("pc"))
        )
        emu.run()
        self.assertEqual(seen, [0x1004])

    def test_delay_slot_reports_its_branch(self):
        # A delay slot is folded into its branch, which angr records as the
        # instruction running, as Ghidra treats it: a hook on the delay slot
        # and a memory hook on its store both see the branch's address.
        # nop; bra 0x1006; mov.l r0, @r1 (the delay slot); nop
        code = bytes.fromhex("0009" "a000" "2102" "0009")
        emu = emulators.AngrEmulator(
            platforms.Platform(
                platforms.Architecture.SUPERH_SH2A_FPU, platforms.Byteorder.BIG
            )
        )
        emu.map_memory(0x1000, 0x1000)
        emu.map_memory(0x2000, 0x100)
        emu.write_code(0x1000, code)
        emu.write_memory(0x2000, bytes(4))
        emu.write_register("r0", 0x11223344)
        emu.write_register("r1", 0x2000)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(code))
        slot = []
        emu.hook_instruction(0x1004, lambda e: slot.append(e.read_register("pc")))
        stores = []
        emu.hook_memory_write(
            0x2000, 0x2004, lambda e, a, s, d: stores.append(e.read_register("pc"))
        )
        emu.run()
        self.assertEqual(slot, [0x1002])
        self.assertEqual(stores, [0x1002])
        self.assertEqual(emu.read_memory(0x2000, 4), bytes.fromhex("11223344"))

    def test_unmapped_read_reports_the_instruction(self):
        emu = self._emulator()
        emu.error_on_unmapped = True
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure) as raised:
            emu.run()
        self.assertEqual(raised.exception.args[1], 0x1004)


class AngrHarnessReadTests(unittest.TestCase):
    """The harness reading memory on angr doesn't run the program's memory
    hooks, as on the other emulators; the program's reads still do."""

    # mov eax, [0x2000]; nop
    CODE = b"\x8b\x04\x25\x00\x20\x00\x00\x90"

    def _emulator(self):
        platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x2000)
        emu.write_code(0x1000, self.CODE)
        emu.write_memory_content(0x2000, b"\x11\x22\x33\x44")
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(self.CODE))
        self.reads = []
        self.writes = []

        def read(emu, address, size, data):
            self.reads.append((address, size))
            return b"\xff" * size

        emu.hook_memory_read(0x2000, 0x2004, read)
        emu.hook_memory_write(
            0x2000, 0x2004, lambda emu, a, s, d: self.writes.append((a, s))
        )
        return emu

    def _run(self, emu):
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass

    def test_harness_reads_skip_hooks(self):
        emu = self._emulator()
        self._run(emu)
        # The program's read runs the hook, which supplies its data.
        self.assertEqual(self.reads, [(0x2000, 4)])
        self.assertEqual(emu.read_register("eax"), 0xFFFFFFFF)

        self.assertEqual(emu.read_memory(0x2000, 4), b"\x11\x22\x33\x44")
        self.assertEqual(emu.read_memory_symbolic(0x2000, 4).concrete_value, 0x11223344)
        self.assertIsNone(emu.read_memory_label(0x2000, 4))
        emu.write_memory_label(0x2000, 4, "label")
        self.assertEqual(emu.read_memory_label(0x2000, 4), "label")
        self.assertEqual(self.reads, [(0x2000, 4)])
        self.assertEqual(self.writes, [])

    def test_a_hook_reading_memory_skips_hooks(self):
        # A hook's own reads, through the emulator it is given, are the
        # harness's, not the program's.
        emu = self._emulator()
        seen = []

        def read(emu, address, size, data):
            seen.append(emu.read_memory(0x2000, 4))
            return None

        emu.unhook_memory_read(0x2000, 0x2004)
        emu.hook_memory_read(0x2000, 0x2004, read)
        self._run(emu)
        self.assertEqual(seen, [b"\x11\x22\x33\x44"])
        self.assertEqual(emu.read_register("eax"), 0x44332211)

    def test_harness_read_of_unmapped_memory_is_refused(self):
        emu = self._emulator()
        emu.error_on_unmapped = True
        self._run(emu)
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
            emu.read_memory(0x8000, 4)
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
            emu.read_memory_symbolic(0x2FFE, 4)


class RiscVFPArgFallbackTests(unittest.TestCase):
    """A RiscV floating-point argument with no FP register left goes in
    integer registers while any are free, as riscv64-linux-gnu-gcc passes
    them under -mabi=lp64d and -mabi=ilp32d."""

    F = ArgumentType.FLOAT
    D = ArgumentType.DOUBLE
    INT = ArgumentType.INT

    def roundtrip(self, ctx, types, values):
        ctx.set_argument_types(types)
        emu = _RegMemEmulator()
        emu.regs["sp"] = 0x1000
        for i, value in values.items():
            ctx.set_argument(i, emu, value)
        for i, value in values.items():
            self.assertEqual(ctx.get_argument(i, types[i], emu), value)
        return emu

    def test_floats_past_fa7_go_in_a0_and_a1(self):
        for cls in (RiscV32SysVCallingContext, RiscV64SysVCallingContext):
            with self.subTest(cls=cls.__name__):
                emu = self.roundtrip(cls(), [self.F] * 10, {8: 9.5, 9: 10.5})
                self.assertEqual(emu.regs["a0"], 0x41180000)
                self.assertEqual(emu.regs["a1"], 0x41280000)
                self.assertEqual(emu.mem, {})

    def test_a_double_past_fa7_takes_integer_registers(self):
        # d9i(1.0, ..., 8.0, 9.5, 42): rv32 passes 9.5 in a0:a1 and 42 in a2;
        # rv64 passes 9.5 in a0 and 42 in a1.
        types = [self.D] * 9 + [self.INT]
        emu = self.roundtrip(RiscV32SysVCallingContext(), types, {8: 9.5, 9: 42})
        self.assertEqual((emu.regs["a0"], emu.regs["a1"]), (0, 0x40230000))
        self.assertEqual(emu.regs["a2"], 42)
        emu = self.roundtrip(RiscV64SysVCallingContext(), types, {8: 9.5, 9: 42})
        self.assertEqual(emu.regs["a0"], 0x4023000000000000)
        self.assertEqual(emu.regs["a1"], 42)

    def test_rv32_double_with_only_a7_left_is_split(self):
        # d7i(1, ..., 7, 1.0, ..., 8.0, 9.25): the ninth double's low word
        # goes in a7, its high word at sp+0.
        types = [self.INT] * 7 + [self.D] * 9
        emu = self.roundtrip(RiscV32SysVCallingContext(), types, {15: 9.25})
        self.assertEqual(emu.regs["a7"], 0)
        self.assertEqual(emu.read_memory(0x1000, 4), bytes.fromhex("00802240"))

    def test_other_hard_float_abis_still_spill_to_the_stack(self):
        for cls in (AArch64SysVCallingContext, AMD64SysVCallingContext):
            with self.subTest(cls=cls.__name__):
                ctx = cls()
                ctx.set_argument_types([self.D] * 9 + [self.INT])
                self.assertTrue(ctx._on_stack[8])
                self.assertFalse(ctx._on_stack[9])
                self.assertEqual(ctx._arg_offset[9], 0)


class _RegMemEmulator:
    """Minimal register+memory mock for set_argument/get_argument tests.

    Unwritten memory reads back as zeroes, so a set/get round-trip only
    succeeds when both sides agree on the byte position within a stack slot.
    """

    def __init__(self):
        self.regs: typing.Dict[str, int] = {}
        self.mem: typing.Dict[int, int] = {}

    def read_register(self, name):
        return self.regs.get(name, 0)

    def write_register(self, name, value):
        self.regs[name] = value

    def read_memory(self, addr, size):
        return bytes(self.mem.get(addr + i, 0) for i in range(size))

    def write_memory(self, addr, data):
        for i, b in enumerate(data):
            self.mem[addr + i] = b


class SysVBigEndianStackIntTests(unittest.TestCase):
    """NEW-010: a 4-byte int spilled to a big-endian n64 stack is the low word
    of its 8-byte slot, so set_argument must place it at the high-addressed end
    -- where get_argument (whole-slot read then mask) and the guest read it."""

    SP = 0x7000

    def _roundtrip(self, cls, value):
        ctx = cls()
        ctx.set_argument_types([ArgumentType.INT] * 10)
        emu = _RegMemEmulator()
        emu.write_register(ctx.platdef.sp_register, self.SP)
        # arg 8 is the first stack int (eight ints fill a0-a7).
        self.assertTrue(ctx._on_stack[8], msg=cls.__name__)
        ctx.set_argument(8, emu, value)
        return ctx.get_argument(8, ArgumentType.INT, emu)

    def test_mips64_big_endian_stack_int_roundtrips(self):
        # Discriminating: before the fix set_argument writes the value to the
        # low-addressed half of the slot while get_argument and the guest read
        # the high-addressed low word, so the value is silently lost.
        self.assertEqual(
            self._roundtrip(MIPS64SysVCallingContext, 0x12345678), 0x12345678
        )

    def test_mips64el_little_endian_stack_int_roundtrips(self):
        # Little-endian is unaffected (the value already sits at slot+0).
        self.assertEqual(
            self._roundtrip(MIPS64ELSysVCallingContext, 0x12345678), 0x12345678
        )


class SPARC32SysVCallingContextTests(unittest.TestCase):
    """SPARC passes arguments as a flat sequence of words: %o0-%o5, then the
    stack from %sp + 92. An eight-byte value takes the next two words with no
    alignment, so it can start in an odd register, or be split between %o5
    and the first stack word."""

    SP = 0x7000

    def _ctx(self, types):
        ctx = SPARC32SysVCallingContext()
        ctx.set_argument_types(types)
        emu = _RegMemEmulator()
        emu.write_register("sp", self.SP)
        return ctx, emu

    def _stack_word(self, emu, offset):
        return int.from_bytes(emu.read_memory(self.SP + offset, 4), "big")

    def test_long_long_takes_the_next_two_registers_unaligned(self):
        ctx, emu = self._ctx([ArgumentType.INT, ArgumentType.LONGLONG])
        self.assertEqual(ctx._on_stack, [False, False])
        self.assertEqual(ctx._arg_offset, [0, 1])
        ctx.set_argument(1, emu, 0x1122334455667788)
        # Big-endian: the high word comes first.
        self.assertEqual(emu.regs["o1"], 0x11223344)
        self.assertEqual(emu.regs["o2"], 0x55667788)
        self.assertEqual(
            ctx.get_argument(1, ArgumentType.LONGLONG, emu), 0x1122334455667788
        )

    def test_long_long_splits_between_o5_and_the_stack(self):
        ctx, emu = self._ctx([ArgumentType.INT] * 5 + [ArgumentType.LONGLONG] * 2)
        ctx.set_argument(5, emu, -2)
        self.assertEqual(emu.regs["o5"], 0xFFFFFFFF)
        self.assertEqual(self._stack_word(emu, 92), 0xFFFFFFFE)
        self.assertEqual(ctx.get_argument(5, ArgumentType.LONGLONG, emu), -2)
        # The next argument starts right after the split one's stack word.
        self.assertTrue(ctx._on_stack[6])
        self.assertEqual(ctx._arg_offset[6], 96)

    def test_long_long_on_the_stack_is_word_aligned(self):
        ctx, emu = self._ctx([ArgumentType.INT] * 6 + [ArgumentType.LONGLONG] * 2)
        self.assertEqual(ctx._arg_offset[6], 92)
        self.assertEqual(ctx._arg_offset[7], 100)
        ctx.set_argument(7, emu, 0x0102030405060708)
        self.assertEqual(
            ctx.get_argument(7, ArgumentType.LONGLONG, emu), 0x0102030405060708
        )

    def test_double_travels_in_integer_words_and_splits_too(self):
        ctx, emu = self._ctx([ArgumentType.INT] * 5 + [ArgumentType.DOUBLE])
        ctx.set_argument(5, emu, 1.5)
        # 1.5 is 0x3ff8000000000000.
        self.assertEqual(emu.regs["o5"], 0x3FF80000)
        self.assertEqual(self._stack_word(emu, 92), 0)
        self.assertEqual(ctx.get_argument(5, ArgumentType.DOUBLE, emu), 1.5)

    def test_variadic_long_long_splits_like_a_fixed_one(self):
        ctx, emu = self._ctx([ArgumentType.POINTER])
        emu.write_register("o1", 1)
        emu.write_register("o2", 2)
        emu.write_register("o3", 3)
        emu.write_register("o4", 4)
        emu.write_register("o5", 0x11223344)
        emu.write_memory(self.SP + 92, (0x55667788).to_bytes(4, "big"))
        emu.write_memory(self.SP + 96, (7).to_bytes(4, "big"))
        varargs = ctx.get_varargs()
        for expected in (1, 2, 3, 4):
            self.assertEqual(varargs.get_next_argument(ArgumentType.INT, emu), expected)
        self.assertEqual(
            varargs.get_next_argument(ArgumentType.LONGLONG, emu), 0x1122334455667788
        )
        self.assertEqual(varargs.get_next_argument(ArgumentType.INT, emu), 7)

    def test_returns(self):
        ctx, emu = self._ctx([])
        ctx.return_type = ArgumentType.LONGLONG
        ctx.set_return_value(emu, 0x1122334455667788)
        self.assertEqual((emu.regs["o0"], emu.regs["o1"]), (0x11223344, 0x55667788))
        self.assertEqual(ctx.get_return_value(emu), 0x1122334455667788)

        ctx.return_type = ArgumentType.INT
        ctx.set_return_value(emu, -1)
        self.assertEqual(emu.regs["o0"], 0xFFFFFFFF)
        self.assertEqual(ctx.get_return_value(emu), -1)

        # %f0 is not modeled.
        ctx.return_type = ArgumentType.DOUBLE
        with self.assertRaises(NotImplementedError):
            ctx.set_return_value(emu, 1.0)


class SysVStackFloatSlotTests(unittest.TestCase):
    """Where a float passed on the stack sits in its 8-byte slot.

    The offsets are what the compilers' callees load from (zig cc, the ninth
    float argument): AArch64 puts the float where a register store would, at
    the end of the slot on big-endian; n64 puts it at the start on both byte
    orders. A set/get round-trip can't tell a wrong offset from a right one,
    so these check the bytes.
    """

    SP = 0x7000

    def _context(self, cls):
        ctx = cls()
        ctx.set_argument_types([ArgumentType.FLOAT] * 10)
        # arg 8 is the first stack float (eight floats fill the FP registers).
        self.assertTrue(ctx._on_stack[8], msg=cls.__name__)
        emu = _RegMemEmulator()
        emu.write_register(ctx.platdef.sp_register, self.SP)
        return ctx, emu, self.SP + ctx._arg_offset[8]

    def _check(self, cls, offset, byteorder):
        fmt = ">f" if byteorder == "big" else "<f"
        ctx, emu, slot = self._context(cls)
        ctx.set_argument(8, emu, 1.5)
        self.assertEqual(
            emu.read_memory(slot, 8),
            struct.pack(fmt, 1.5).rjust(offset + 4, b"\0").ljust(8, b"\0"),
            msg=cls.__name__,
        )

        ctx, emu, slot = self._context(cls)
        emu.write_memory(slot + offset, struct.pack(fmt, -2.25))
        self.assertEqual(
            ctx.get_argument(8, ArgumentType.FLOAT, emu), -2.25, msg=cls.__name__
        )

    def test_aarch64_big_endian_float_is_at_the_end_of_the_slot(self):
        for cls in (AArch64BESysVCallingContext, AArch64V85ABESysVCallingContext):
            self._check(cls, 4, "big")

    def test_aarch64_little_endian_float_is_at_the_start_of_the_slot(self):
        self._check(AArch64SysVCallingContext, 0, "little")

    def test_mips64_float_is_at_the_start_of_the_slot(self):
        self._check(MIPS64SysVCallingContext, 0, "big")
        self._check(MIPS64ELSysVCallingContext, 0, "little")


class ArmV7AVfpBackfillTests(unittest.TestCase):
    """AAPCS-VFP back-fill allocation for ARMv7-A hard-float FP args (SW-093).

    ARM's d(k) register aliases the s-pair s(2k):s(2k+1). A double takes the
    lowest free even pair; a float takes the lowest free single register,
    back-filling any hole an aligned double left -- until an argument spills,
    after which no VFP register may be back-filled.
    """

    @staticmethod
    def _place(types):
        ctx = ArmV7ASysVCallingContext()
        for i, t in enumerate(types):
            ctx.add_argument(i, t)
        placed = []
        for i, t in enumerate(types):
            if ctx._on_stack[i]:
                placed.append("stack")
            elif t == ArgumentType.FLOAT:
                placed.append(ctx._float_arg_regs[ctx._arg_offset[i]])
            else:
                placed.append(ctx._double_arg_regs[ctx._arg_offset[i]])
        return placed

    def test_float_double_float_backfills_the_alignment_hole(self):
        # The double takes d1 (s2:s3), leaving s1 free; the trailing float must
        # back-fill s1, not collide with d1's low half at s2.
        self.assertEqual(
            self._place([ArgumentType.FLOAT, ArgumentType.DOUBLE, ArgumentType.FLOAT]),
            ["s0", "d1", "s1"],
        )

    def test_double_then_float_skips_the_aliased_pair(self):
        # d0 occupies s0:s1, so the float takes the next free single, s2.
        self.assertEqual(
            self._place([ArgumentType.DOUBLE, ArgumentType.FLOAT]),
            ["d0", "s2"],
        )

    def test_run_of_floats_then_double_takes_next_even_pair(self):
        self.assertEqual(
            self._place([ArgumentType.FLOAT] * 4 + [ArgumentType.DOUBLE]),
            ["s0", "s1", "s2", "s3", "d2"],
        )

    def test_seventeenth_float_spills(self):
        placed = self._place([ArgumentType.FLOAT] * 17)
        self.assertEqual(placed[:16], [f"s{i}" for i in range(16)])
        self.assertEqual(placed[16], "stack")

    def test_no_backfill_past_a_stacked_argument(self):
        # 15 floats fill s0-s14; the double finds no free even pair (only s15
        # is free) and spills, which marks every remaining VFP register
        # unavailable -- so the trailing float cannot back-fill s15.
        placed = self._place(
            [ArgumentType.FLOAT] * 15 + [ArgumentType.DOUBLE, ArgumentType.FLOAT]
        )
        self.assertEqual(placed[15], "stack")  # the double
        self.assertEqual(placed[16], "stack")  # float cannot back-fill s15


class SysVReturnValueConversionTests(unittest.TestCase):
    """Return-value *read* paths (get_return_value / _read_return_*).

    These are reached only when a model reads another function's return value
    (function-pointer callbacks, qsort/bsearch comparators), so the
    library-model integration tests never exercise them. Verify them directly.
    """

    def test_amd64_read_return_float_masks_dirty_xmm0(self):
        # Scalar SSE leaves xmm0's upper lanes dirty; an unmasked read overflows
        # int.to_bytes(..., 4, ...).
        ctx = AMD64SysVCallingContext()
        dirty = int.from_bytes(struct.pack("<f", 2.5), "little") | (0xCAFE << 32)
        emu = _RegisterDictEmulator({"xmm0": dirty})
        self.assertEqual(ctx._read_return_float(emu), 2.5)

    def test_amd64_read_return_double_masks_dirty_xmm0(self):
        ctx = AMD64SysVCallingContext()
        dirty = int.from_bytes(struct.pack("<d", 1.5), "little") | (0xDEADBEEF << 64)
        emu = _RegisterDictEmulator({"xmm0": dirty})
        self.assertEqual(ctx._read_return_double(emu), 1.5)

    def test_mips64_read_return_double_uses_8_bytes(self):
        # Previously used _float_stack_size (4), overflowing on any real double.
        for cls in (MIPS64SysVCallingContext, MIPS64ELSysVCallingContext):
            ctx = cls()
            emu = _RegisterDictEmulator(
                {"f0": int.from_bytes(struct.pack("<d", 42.0), "little")}
            )
            self.assertEqual(ctx._read_return_double(emu), 42.0, msg=cls.__name__)

    def test_lp64_int_stack_args_use_8_byte_slots(self):
        # SW-197 / NEW-008: LoongArch64 LP64D and MIPS64 n64 pass on-stack
        # integer arguments in 8-byte slots (verified against
        # loongarch64-linux-gnu / mips64-linux-gnuabi64 compiler output: the
        # 9th..11th int args land at sp+0, sp+8, sp+16). A _four_byte_stack_size
        # of 4 would place them at sp+0, sp+4, sp+8 and misalign every stack int
        # after the first. Eight ints fill a0-a7; the rest spill.
        for cls in (
            LoongArch64SysVCallingContext,
            MIPS64SysVCallingContext,
            MIPS64ELSysVCallingContext,
        ):
            ctx = cls()
            types = [ArgumentType.INT] * 11
            for i, t in enumerate(types):
                ctx.add_argument(i, t)
            # a0-a7 in registers, not on the stack.
            for i in range(8):
                self.assertFalse(ctx._on_stack[i], msg=f"{cls.__name__} arg{i}")
            # The three spilled ints occupy consecutive 8-byte slots.
            spilled_offsets = [ctx._arg_offset[i] for i in range(8, 11)]
            self.assertTrue(all(ctx._on_stack[i] for i in range(8, 11)))
            self.assertEqual(spilled_offsets, [0, 8, 16], msg=cls.__name__)

    def test_m68k_pointer_return_uses_a0_symmetrically(self):
        # m68k SysV returns pointers in a0; set_return_value wrote a0 but
        # get_return_value read d0 (POINTER fell through to the 4-byte path).
        ctx = M68KSysVCallingContext()
        ctx.return_type = ArgumentType.POINTER
        emu = _RegisterDictEmulator({"a0": 0, "d0": 0})
        ctx.set_return_value(emu, 0xCAFEBABE)
        self.assertEqual(emu.regs["a0"], 0xCAFEBABE)
        self.assertEqual(ctx.get_return_value(emu), 0xCAFEBABE)


MODELS_AMD64 = platforms.Platform(
    platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
)
MODELS_AARCH64 = platforms.Platform(
    platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
)
MODELS_SYSV = platforms.ABI.SYSTEMV

# Address at which models are nominally hooked; never executed.
MODELS_HOOK_ADDR = 0x40000


class ModelsMockUnmappedError(Exception):
    """Raised by ModelTestEmulator on access to unmapped memory."""


class ModelTestEmulator(emulators.Emulator):
    """Minimal concrete emulator backed by plain dicts.

    Registers are a name -> int dict (32-bit x86 register names alias
    their 64-bit base register; reads through a 32-bit name are masked,
    writes store the raw value so tests can observe exactly what a model
    wrote).  Memory is a dict of independently mapped segments; any read
    or write that is not contained in a single segment raises
    ModelsMockUnmappedError.
    """

    name = "model-test-emulator"
    description = "mock emulator for unit-testing function models"
    version = "0.0"

    _REG_ALIASES = {
        "eax": "rax",
        "edi": "rdi",
        "esi": "rsi",
        "edx": "rdx",
        "ecx": "rcx",
        "r8d": "r8",
        "r9d": "r9",
    }

    def __init__(self, platform: typing.Optional[platforms.Platform] = None):
        super().__init__(platform if platform is not None else MODELS_AMD64)
        self.registers: typing.Dict[str, int] = {}
        self.segments: typing.Dict[int, bytearray] = {}
        self.map_calls: typing.List[typing.Tuple[int, int]] = []

    # *** Registers ***

    def read_register_content(self, name: str) -> int:
        base = self._REG_ALIASES.get(name, name)
        if base not in self.registers:
            raise KeyError(f"register {name} was never written")
        value = self.registers[base]
        if name in self._REG_ALIASES:
            value &= 0xFFFFFFFF
        return value

    def write_register_content(self, name: str, content) -> None:
        base = self._REG_ALIASES.get(name, name)
        if content is None:
            content = 0
        if not isinstance(content, int):
            raise TypeError(f"mock emulator cannot store {type(content)}")
        self.registers[base] = content

    # *** Memory ***

    def _segment_for(self, address: int, size: int):
        for start, buf in self.segments.items():
            if start <= address and address + size <= start + len(buf):
                return start, buf
        raise ModelsMockUnmappedError(
            f"[{address:#x}, {address + size:#x}) is not mapped "
            "within a single segment"
        )

    def read_memory_content(self, address: int, size: int) -> bytes:
        start, buf = self._segment_for(address, size)
        offset = address - start
        return bytes(buf[offset : offset + size])

    def write_memory_content(self, address: int, content) -> None:
        if not isinstance(content, (bytes, bytearray)):
            raise TypeError(f"mock emulator cannot store {type(content)}")
        data = bytes(content)
        if len(data) == 0:
            # Faithful to the unicorn/panda backends, which reject empty writes.
            raise ValueError("memory write cannot be empty")
        start, buf = self._segment_for(address, len(data))
        offset = address - start
        buf[offset : offset + len(data)] = data

    def map_memory(self, address: int, size: int) -> None:
        self.map_calls.append((address, size))
        try:
            self._segment_for(address, size)
            return
        except ModelsMockUnmappedError:
            pass
        self.segments[address] = bytearray(size)

    def get_memory_map(self) -> typing.List[typing.Tuple[int, int]]:
        return [(s, s + len(buf)) for s, buf in sorted(self.segments.items())]

    # *** Execution (unsupported) ***

    def step_instruction(self) -> None:
        raise NotImplementedError("mock emulator cannot execute")

    def step_block(self) -> None:
        raise NotImplementedError("mock emulator cannot execute")

    def run(self) -> None:
        raise NotImplementedError("mock emulator cannot execute")

    def __repr__(self) -> str:
        return "ModelTestEmulator"


def _models_bytes_file(
    name: str, data: bytes, readable: bool = True, writable: bool = False
) -> SWBytesIO:
    """A seekable BytesIO-backed file stream for the fd manager."""
    return SWBytesIO(name, readable, writable, True, True, False, data=io.BytesIO(data))


class ModelTestCase(unittest.TestCase):
    """Common scaffolding for model tests.

    Provides a fresh mock emulator and resets the FileDescriptorManager
    and ProcInfoManager quasi-singletons so file descriptors and process
    state never leak between tests.
    """

    def setUp(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        self.emu = ModelTestEmulator()
        logging.disable(logging.ERROR)

    def tearDown(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        logging.disable(logging.NOTSET)

    @staticmethod
    def lookup(name: str, platform: platforms.Platform = MODELS_AMD64):
        return Model.lookup(name, platform, MODELS_SYSV, MODELS_HOOK_ADDR)

    def map_bytes(self, address: int, data: bytes, size: typing.Optional[int] = None):
        if size is None:
            size = len(data)
        self.emu.map_memory(address, size)
        self.emu.write_memory(address, data)

    def call(self, model, *int_args):
        """Assign the SysV amd64 argument registers and run the model."""
        regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
        for reg, value in zip(regs, int_args):
            self.emu.write_register(reg, value)
        model.model(self.emu)
        return model.get_return_value(self.emu)


class Dup2ModelTests(ModelTestCase):
    """posix/unistd.py Dup2: takes two int args and reads the second."""

    def test_dup2_signature_has_two_ints(self):
        dup2 = self.lookup("dup2")
        self.assertEqual(dup2.argument_types, [ArgumentType.INT, ArgumentType.INT])

    def test_dup2_duplicates_onto_requested_fd(self):
        dup2 = self.lookup("dup2")
        fdmgr = dup2._fdmgr

        ret = self.call(dup2, 1, 7)
        self.assertEqual(ret, 7)

        # fd 7 must now exist and reference a duplicate of fd 1's stream
        self.assertIn(7, fdmgr._fds)
        self.assertEqual(fdmgr.get_fd(7).name, fdmgr.get_fd(1).name)
        self.assertTrue(fdmgr.get_fd(7).writable())


MODELS_ARMV7M = platforms.Platform(
    platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE
)


class ModelHookAddressTests(ModelTestCase):
    """model.py Model: where a model hooks, given a function's address."""

    def lookup(self, platform, address):
        return state.models.Model.lookup("time", platform, MODELS_SYSV, address)

    def test_arm32_clears_the_thumb_bit(self):
        # A Thumb function's symbol value has bit 0 set, but the core executes
        # at the even address; a hook on the odd one would never fire.
        for arch in (
            platforms.Architecture.ARM_V5T,
            platforms.Architecture.ARM_V7A,
            platforms.Architecture.ARM_V7M,
        ):
            with self.subTest(arch=arch):
                platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
                self.assertEqual(self.lookup(platform, 0x10001)._address, 0x10000)

    def test_arm32_keeps_an_even_address(self):
        self.assertEqual(self.lookup(MODELS_ARMV7M, 0x10000)._address, 0x10000)

    def test_other_architectures_keep_an_odd_address(self):
        # x86 code can start at any address.
        self.assertEqual(self.lookup(MODELS_AMD64, 0x10001)._address, 0x10001)


class ModelLookupTests(ModelTestCase):
    """model.py Model.lookup: its index of models by name, platform and ABI."""

    NAME = "smallworld_unit_test_late_model"

    def test_a_model_defined_after_a_miss_is_found(self):
        # A harness may define a model after a library has looked its name
        # up and found nothing.
        with self.assertRaises(ValueError):
            self.lookup(self.NAME)

        class LateModel(Model):
            name = self.NAME
            platform = MODELS_AMD64
            abi = MODELS_SYSV

            def model(self, emulator):
                pass

        self.assertIsInstance(self.lookup(self.NAME), LateModel)

    def test_a_missing_model_names_what_was_asked_for(self):
        with self.assertRaisesRegex(ValueError, "no model for 'no_such_model'"):
            self.lookup("no_such_model")


class Time64ModelTests(ModelTestCase):
    """c99/time.py __*64: the 64-bit time_t functions on a 32-bit ABI."""

    # Past 2**32, so a 32-bit time_t would lose the high word.
    BIG = 0x1_0000_0005

    def setUp(self):
        super().setUp()
        self.emu = ModelTestEmulator(MODELS_ARMV7M)

    def lookup(self, name):
        return state.models.Model.lookup(name, MODELS_ARMV7M, MODELS_SYSV, 0x10000)

    def test_time64_writes_and_returns_64_bits(self):
        self.emu.map_memory(0x2000, 8)
        self.emu.write_register("r0", 0x2000)
        with mock.patch("time.time", return_value=float(self.BIG)):
            self.lookup("__time64").model(self.emu)
        self.assertEqual(
            self.emu.read_memory(0x2000, 8), self.BIG.to_bytes(8, "little")
        )
        self.assertEqual(self.emu.read_register("r0"), self.BIG & 0xFFFFFFFF)
        self.assertEqual(self.emu.read_register("r1"), self.BIG >> 32)

    def test_difftime64_takes_64_bit_arguments(self):
        # time1 in r0:r1, time0 in r2:r3; soft-float double back in r0:r1.
        time0 = self.BIG - 3
        for i, reg in enumerate(("r0", "r1")):
            self.emu.write_register(reg, (self.BIG >> (32 * i)) & 0xFFFFFFFF)
        for i, reg in enumerate(("r2", "r3")):
            self.emu.write_register(reg, (time0 >> (32 * i)) & 0xFFFFFFFF)
        self.lookup("__difftime64").model(self.emu)
        bits = self.emu.read_register("r0") | self.emu.read_register("r1") << 32
        self.assertEqual(struct.unpack("<d", bits.to_bytes(8, "little"))[0], 3.0)

    def test_gmtime64_reads_a_64_bit_time_t(self):
        model = self.lookup("__gmtime64")
        model.static_buffer_address = 0x3000
        self.emu.map_memory(0x3000, model.static_space_required)
        self.emu.map_memory(0x2000, 8)
        self.emu.write_memory(0x2000, self.BIG.to_bytes(8, "little"))
        self.emu.write_register("r0", 0x2000)
        model.model(self.emu)
        # 2106-02-07 06:28:21 UTC
        year = int.from_bytes(self.emu.read_memory(0x3000 + 0x14, 4), "little")
        self.assertEqual(year + 1900, 2106)

    def test_glibc_abi_platforms_have_no_time64_models(self):
        armv5t = platforms.Platform(
            platforms.Architecture.ARM_V5T, platforms.Byteorder.LITTLE
        )
        with self.assertRaises(ValueError):
            state.models.Model.lookup("__time64", armv5t, MODELS_SYSV, 0x10000)


class BE8Tests(unittest.TestCase):
    """Big-endian ARMv6 and later: little-endian code, big-endian data."""

    def test_angr_makes_memory_big_endian(self):
        import archinfo
        import pyvex

        from smallworld.emulators.angr.be8 import make_big_endian

        # ldr r0, [r1]; str r0, [r2]; vldr s0, [r0]
        code = bytes.fromhex("000091e5000082e5000a90ed")
        irsb = pyvex.lift(code, 0x1000, archinfo.ArchARMEL())
        make_big_endian(irsb)
        make_big_endian(irsb)
        ends = [s.end for s in irsb.statements if isinstance(s, pyvex.stmt.Store)]
        ends += [e.end for e in irsb.expressions if isinstance(e, pyvex.expr.Load)]
        self.assertEqual(len(ends), 3)
        self.assertEqual(set(ends), {archinfo.Endness.BE})

    def run_exclusive_doubleword(self, emulator, code, pc):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        memory = state.memory.Memory(0x2000, 0x10)
        memory[0] = state.BytesValue(bytes.fromhex("0000000100000002"), None)
        machine.add(memory)
        cpu.pc.set(pc)
        cpu.r4.set(0x2000)
        cpu.r8.set(0xAA)
        cpu.r9.set(0xBB)
        emulator.add_exit_point(0x1000 + len(code))
        cpu = machine.emulate(emulator).get_cpu()
        # The first register is the word at the lower address.
        self.assertEqual((cpu.r0.get(), cpu.r1.get()), (1, 2))
        self.assertEqual(cpu.r2.get(), 0)
        self.assertEqual((cpu.r5.get(), cpu.r6.get()), (0xAA, 0xBB))

    def test_angr_exclusive_doubleword_word_order(self):
        # ldrexd r0, r1, [r4]; strexd r2, r8, r9, [r4];
        # ldr r5, [r4]; ldr r6, [r4, #4]
        code = bytes.fromhex("9f0fb4e1982fa4e1005094e5046094e5")
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        self.run_exclusive_doubleword(emulators.AngrEmulator(platform), code, 0x1000)

    def test_angr_thumb_exclusive_doubleword_word_order(self):
        # The same in Thumb
        code = bytes.fromhex("d4e87f01c4e8728925686668")
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        self.run_exclusive_doubleword(emulators.AngrEmulator(platform), code, 0x1001)

    def test_unicorn_holds_cpsr_e(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        emu = emulators.UnicornEmulator(platform)
        self.assertTrue(emu.read_register("cpsr") & (1 << 9))
        # A harness writing CPSR mustn't make data little-endian.
        emu.write_register("cpsr", 0x1D3)
        self.assertEqual(emu.read_register("cpsr") & (1 << 9), 1 << 9)

    def test_ghidra_q_registers_hold_d_registers_in_order(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        emu = emulators.GhidraEmulator(platform)
        # d0 is q0's low half, as on hardware, not Ghidra's high half.
        emu.write_register_content("q0", 0x1111111122222222_3333333344444444)
        self.assertEqual(emu.read_register_content("d0"), 0x3333333344444444)
        self.assertEqual(emu.read_register_content("d1"), 0x1111111122222222)
        emu.write_register_content("d1", 0x5555555566666666)
        self.assertEqual(
            emu.read_register_content("q0"), 0x5555555566666666_3333333344444444
        )

    def test_ghidra_symbolic_q_register_halves(self):
        import claripy

        from smallworld.emulators.ghidra.machdefs import GhidraMachineDef

        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG
        )
        machdef = GhidraMachineDef.for_platform(platform)
        bv = claripy.BVV(0x1111111122222222_3333333344444444, 128)
        swapped = machdef.fix_register_bv("q0", bv)
        self.assertEqual(swapped.concrete_value, 0x3333333344444444_1111111122222222)
        self.assertIs(machdef.fix_register_bv("d0", bv), bv)

    def test_unicorn_little_endian_leaves_cpsr_e_clear(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(platform)
        emu.write_register("cpsr", 0x1D3)
        self.assertEqual(emu.read_register("cpsr") & (1 << 9), 0)


class AArch64BETests(unittest.TestCase):
    """Big-endian aarch64: little-endian code, big-endian data."""

    platform = platforms.Platform(
        platforms.Architecture.AARCH64, platforms.Byteorder.BIG
    )

    # mov x0, #0x1122; movk x0, #0x3344, lsl #16; str x0, [x1];
    # ldr w2, [x1]; fmov s0, w0; str s0, [x1, #8]
    code = bytes.fromhex("402482d28068a6f2200000f9220040b90000271e200800bd")

    def run_code(self, emulator):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(self.code, address=0x1000))
        machine.add(state.memory.Memory(0x2000, 0x100))
        cpu.pc.set(0x1000)
        cpu.x1.set(0x2000)
        emulator.add_exit_point(0x1000 + len(self.code))
        final = machine.emulate(emulator)
        return final.get_cpu(), emulator.read_memory(0x2000, 12)

    def check(self, emulator):
        cpu, data = self.run_code(emulator)
        self.assertEqual(data, bytes.fromhex("000000003344112233441122"))
        # The 32-bit load reads x0's high half, which comes first.
        self.assertEqual(cpu.w2.get(), 0)

    def test_unicorn_stores_big_endian(self):
        self.check(emulators.UnicornEmulator(self.platform))

    def test_angr_stores_big_endian(self):
        self.check(emulators.AngrEmulator(self.platform))

    def test_ghidra_stores_big_endian(self):
        self.check(emulators.GhidraEmulator(self.platform))

    def test_relocator_keeps_instructions_little_endian(self):
        from smallworld.state.memory.elf.rela import AArch64BEElfRelocator

        relocator = AArch64BEElfRelocator()
        self.assertEqual(relocator._pack_insn(0x94000001), bytes.fromhex("01000094"))
        self.assertEqual(relocator._pack(0x1122, 4), bytes.fromhex("00001122"))

    def test_models_resolve(self):
        model = state.models.Model.lookup("strlen", self.platform, MODELS_SYSV, 0x10000)
        self.assertEqual(type(model).__module__.split(".")[3], "aarch64be")


class AArch64V85ATests(unittest.TestCase):
    """aarch64-v8.5a: the ARMv8.1-ARMv8.5 instructions, apart from aarch64."""

    v85a = platforms.Platform(
        platforms.Architecture.AARCH64_V8_5A, platforms.Byteorder.LITTLE
    )
    v80a = platforms.Platform(
        platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
    )

    # ldadd x2, x0, [x1] (ARMv8.1 LSE)
    code = bytes.fromhex("200022f8")

    def run_ldadd(self, platform):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(self.code, address=0x1000))
        memory = state.memory.Memory(0x2000, 0x100)
        memory[0] = state.IntegerValue(5, 8, None, platform.byteorder, False)
        machine.add(memory)
        cpu.pc.set(0x1000)
        cpu.x1.set(0x2000)
        cpu.x2.set(3)
        emulator = emulators.UnicornEmulator(platform)
        emulator.add_exit_point(0x1000 + len(self.code))
        final = machine.emulate(emulator)
        return final.get_cpu().x0.get(), emulator.read_memory(0x2000, 8)

    def test_unicorn_runs_lse_on_v85a(self):
        old, new = self.run_ldadd(self.v85a)
        self.assertEqual(old, 5)
        self.assertEqual(int.from_bytes(new, "little"), 8)

    def test_unicorn_rejects_lse_on_v80a(self):
        with self.assertRaises(exceptions.EmulationError):
            self.run_ldadd(self.v80a)

    def elf(self, **kwargs):
        path = pathlib.Path(__file__).parent / "sysv" / "sysv.aarch64.elf"
        with open(path, "rb") as f:
            return state.memory.code.Executable.from_elf(f, address=0x400000, **kwargs)

    def test_elf_defaults_to_v80a(self):
        self.assertEqual(self.elf().platform, self.v80a)

    def test_elf_takes_a_requested_v85a(self):
        self.assertEqual(self.elf(platform=self.v85a).platform, self.v85a)

    def test_models_resolve(self):
        model = state.models.Model.lookup("strlen", self.v85a, MODELS_SYSV, 0x10000)
        self.assertEqual(type(model).__module__.split(".")[3], "aarch64v85a")


class AArch64V85ABETests(AArch64V85ATests):
    """aarch64-v8.5a, big-endian: the same, with big-endian data."""

    v85a = platforms.Platform(
        platforms.Architecture.AARCH64_V8_5A, platforms.Byteorder.BIG
    )
    v80a = platforms.Platform(platforms.Architecture.AARCH64, platforms.Byteorder.BIG)

    def test_unicorn_runs_lse_on_v85a(self):
        old, new = self.run_ldadd(self.v85a)
        self.assertEqual(old, 5)
        self.assertEqual(int.from_bytes(new, "big"), 8)

    def elf(self, **kwargs):
        path = pathlib.Path(__file__).parent / "sysv" / "sysv.aarch64be.elf"
        with open(path, "rb") as f:
            return state.memory.code.Executable.from_elf(f, address=0x400000, **kwargs)

    def test_models_resolve(self):
        model = state.models.Model.lookup("strlen", self.v85a, MODELS_SYSV, 0x10000)
        self.assertEqual(type(model).__module__.split(".")[3], "aarch64v85abe")


class ArmDoubleWordReturnTests(ModelTestCase):
    """armv5t/armv5tbe: a double word returns in r0:r1 as ldm would load it."""

    def make(self, byteorder):
        platform = platforms.Platform(platforms.Architecture.ARM_V5T, byteorder)
        self.emu = ModelTestEmulator(platform)
        return state.models.Model.lookup("time", platform, MODELS_SYSV, 0x10000)

    def test_big_endian_puts_the_high_word_in_r0(self):
        model = self.make(platforms.Byteorder.BIG)
        model._return_8_byte(self.emu, 0x1122334455667788)
        self.assertEqual(self.emu.read_register("r0"), 0x11223344)
        self.assertEqual(self.emu.read_register("r1"), 0x55667788)
        self.assertEqual(model._read_return_8_byte(self.emu), 0x1122334455667788)

    def test_big_endian_double(self):
        model = self.make(platforms.Byteorder.BIG)
        model._return_double(self.emu, 1.0)
        self.assertEqual(self.emu.read_register("r0"), 0x3FF00000)
        self.assertEqual(self.emu.read_register("r1"), 0)
        self.assertEqual(model._read_return_double(self.emu), 1.0)

    def test_little_endian_puts_the_low_word_in_r0(self):
        model = self.make(platforms.Byteorder.LITTLE)
        model._return_8_byte(self.emu, 0x1122334455667788)
        self.assertEqual(self.emu.read_register("r0"), 0x55667788)
        self.assertEqual(self.emu.read_register("r1"), 0x11223344)


class LibraryStaticBufferTests(unittest.TestCase):
    """library.py ElfModelLibrary: static buffer layout."""

    def test_static_buffers_are_aligned_and_inside_the_library(self):
        # ctime and asctime reserve 26 bytes each; packed, the buffers after
        # them start misaligned, which faults on ARMv6-M.
        armv6m = platforms.Platform(
            platforms.Architecture.ARM_V6M, platforms.Byteorder.LITTLE
        )
        libc = state.models.posix.libc.POSIXLibc(0x900000, armv6m, MODELS_SYSV)
        end = libc.address + libc.get_capacity()
        buffers = [m for m in libc.models.values() if m.static_space_required > 0]
        self.assertGreater(len(buffers), 2)
        for model in buffers:
            with self.subTest(model=model.name):
                self.assertEqual(model.static_buffer_address % 8, 0)
                self.assertLessEqual(
                    model.static_buffer_address + model.static_space_required, end
                )


class LibraryThumbOnlyLinkTests(unittest.TestCase):
    """library.py ElfModelLibrary.link on a Thumb-only CPU."""

    def test_tls_descriptor_resolver_carries_the_thumb_bit(self):
        # Code reaches the resolver with blx, so an even address would switch
        # to ARM state, which M-profile faults on. Only amd64 models the
        # resolver so far, so stand one in.
        armv7m = platforms.Platform(
            platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE
        )
        libc = state.models.posix.libc.POSIXLibc(0x900000, armv7m, MODELS_SYSV)
        resolver = types.SimpleNamespace(_address=0x900100)
        libc.models["__tlsdesc_resolve"] = resolver
        bound = []
        relocator = types.SimpleNamespace(
            tls_descriptors=[0x4000],
            bind_tls_descriptor_resolver=lambda elf, address: bound.append(address),
        )
        elf = types.SimpleNamespace(
            _dynamic_relas=[],
            _static_relas=[],
            tls_image=b"",
            relocator=relocator,
        )
        libc.link(elf)
        self.assertEqual(bound, [0x900101])


class ReturnConstantModelTests(ModelTestCase):
    """returnconstant.py ReturnConstant: parametric default model."""

    def make(self, value=0, return_type=ArgumentType.POINTER, platform=MODELS_AMD64):
        return ReturnConstant(
            MODELS_HOOK_ADDR,
            platform,
            MODELS_SYSV,
            value=value,
            return_type=return_type,
        )

    def test_pointer_constant_written_to_rax(self):
        model = self.make(value=0xDEADBEEF)
        model.model(self.emu)
        # amd64 SysV returns pointer/8-byte values in rax.
        self.assertEqual(self.emu.read_register("rax"), 0xDEADBEEF)

    def test_default_value_is_zero(self):
        model = self.make()
        model.model(self.emu)
        self.assertEqual(self.emu.read_register("rax"), 0)

    def test_int_return_two_complements_negative(self):
        model = self.make(value=-1, return_type=ArgumentType.INT)
        model.model(self.emu)
        # int returns land in eax (low 32 bits of rax).
        self.assertEqual(self.emu.read_register("eax"), 0xFFFFFFFF)

    def test_void_writes_no_register(self):
        # Pre-seed the return register with a sentinel; a void model must
        # consume the call without touching it.
        self.emu.write_register("rax", 0x1111111111111111)
        model = self.make(return_type=ArgumentType.VOID)
        model.model(self.emu)
        self.assertEqual(self.emu.read_register("rax"), 0x1111111111111111)

    def test_argument_registers_are_left_untouched(self):
        # The model returns a constant regardless of arguments, and must not
        # clobber the argument registers it never reads.
        args = {"rdi": 0xA, "rsi": 0xB, "rdx": 0xC, "rcx": 0xD, "r8": 0xE, "r9": 0xF}
        for reg, value in args.items():
            self.emu.write_register(reg, value)
        model = self.make(value=7)
        model.model(self.emu)
        self.assertEqual(self.emu.read_register("rax"), 7)
        for reg, value in args.items():
            self.assertEqual(self.emu.read_register(reg), value)

    def test_resolves_calling_context_per_platform(self):
        # No per-ABI subclass exists: the model borrows the pure calling
        # context for the requested platform/ABI (not a function model).
        self.assertIsInstance(
            self.make(platform=MODELS_AMD64)._context, AMD64SysVCallingContext
        )
        self.assertIsInstance(
            self.make(platform=MODELS_AARCH64)._context, AArch64SysVCallingContext
        )

    def test_unknown_abi_raises(self):
        with self.assertRaises(ValueError):
            ReturnConstant(MODELS_HOOK_ADDR, MODELS_AMD64, platforms.ABI.NONE)


class SocketRecvModelTests(ModelTestCase):
    """recv/recvfrom over BytesSocketIO connections and error handling.

    SW-046: BytesSocketIO must bridge recv() to its byte backing.
    SW-048/049: Recv/Recvfrom must catch FDIOError (closed / non-readable
    socket) and return -1 instead of letting it escape the model.
    """

    DOMAIN, TYPE, PROTO = 2, 1, 0  # AF_INET, SOCK_STREAM
    BUF = 0x100000
    ADDR = 0x101000
    ADDRLEN = 0x102000

    def _install(self, model_name, sock):
        model = self.lookup(model_name)
        fd = model._fdmgr._get_free_fd()
        model._fdmgr._fds[fd] = sock
        return model, fd

    def _bytes_socket(self, data=b"Hello, world!"):
        sock = BytesSocketIO(
            "Socket", self.DOMAIN, self.TYPE, self.PROTO, True, data=io.BytesIO(data)
        )
        sock.peername = SockaddrIn()
        return sock

    def _unreadable_socket(self):
        # A live (get_fd succeeds) but non-readable socket -- e.g. after
        # shutdown(SHUT_RD). Its recv() raises FDIOUnsupported, exercising the
        # model's recv() error handling rather than the get_fd guard.
        return SocketIO("Socket", self.DOMAIN, self.TYPE, self.PROTO, False)

    def test_recv_reads_backing_of_bytes_socket(self):
        # SW-046: without the on_recv override this raised FDIOUnsupported.
        recv, fd = self._install("recv", self._bytes_socket())
        self.emu.map_memory(self.BUF, 64)
        n = self.call(recv, fd, self.BUF, 64, 0)
        self.assertEqual(n, len(b"Hello, world!"))
        self.assertEqual(self.emu.read_memory(self.BUF, n), b"Hello, world!")

    def test_recv_peek_leaves_data_queued(self):
        # SW-203: MSG_PEEK (peek=True) must not consume; a following recv sees
        # the same bytes.
        sock = self._bytes_socket(b"payload")
        peeked, _ = sock.recv(True)
        consumed, _ = sock.recv(False)
        self.assertEqual(peeked, b"payload")
        self.assertEqual(consumed, b"payload")

    def test_recv_without_peek_consumes(self):
        # Regression: a normal recv consumes, so a second recv sees nothing.
        sock = self._bytes_socket(b"payload")
        self.assertEqual(sock.recv(False)[0], b"payload")
        self.assertEqual(sock.recv(False)[0], b"")

    def test_recv_on_unreadable_socket_returns_minus_one(self):
        # SW-048: recv() raises FDIOUnsupported; the model must report -1.
        recv, fd = self._install("recv", self._unreadable_socket())
        self.emu.map_memory(self.BUF, 64)
        self.assertEqual(self.call(recv, fd, self.BUF, 64, 0), -1)

    def test_recvfrom_on_unreadable_socket_returns_minus_one(self):
        # SW-049: same defensive handling for recvfrom.
        recvfrom, fd = self._install("recvfrom", self._unreadable_socket())
        self.emu.map_memory(self.BUF, 64)
        self.emu.map_memory(self.ADDR, 64)
        self.emu.map_memory(self.ADDRLEN, 8)
        ret = self.call(recvfrom, fd, self.BUF, 64, 0, self.ADDR, self.ADDRLEN)
        self.assertEqual(ret, -1)


class NullMemoryMappedModelTests(unittest.TestCase):
    """defaultmmio.py NullMemoryMappedModel: reads zero, writes vanish."""

    def test_read_reports_zeroes(self):
        null = NullMemoryMappedModel(0x1000, 8)
        self.assertEqual(null.on_read(None, 0x1000, 4, b"\xaa" * 4), b"\x00" * 4)

    def test_write_is_a_noop(self):
        null = NullMemoryMappedModel(0x1000, 8)
        self.assertIsNone(null.on_write(None, 0x1000, 4, b"\xaa" * 4))

    def test_straddle_end_preserves_neighbor_bytes(self):
        # Access starts inside the region and runs past its end; only the
        # in-region bytes (the first two of the access) are zeroed.
        null = NullMemoryMappedModel(0x1000, 8)
        out = null.on_read(None, 0x1006, 4, bytes([0xDE, 0xAD, 0xBE, 0xEF]))
        self.assertEqual(out, bytes([0x00, 0x00, 0xBE, 0xEF]))

    def test_straddle_start_preserves_neighbor_bytes(self):
        # Access starts before the region; only the last two bytes are ours.
        null = NullMemoryMappedModel(0x1000, 8)
        out = null.on_read(None, 0x0FFE, 4, bytes([0x11, 0x22, 0x33, 0x44]))
        self.assertEqual(out, bytes([0x11, 0x22, 0x00, 0x00]))

    def test_access_outside_region_is_ignored(self):
        null = NullMemoryMappedModel(0x1000, 8)
        self.assertIsNone(null.on_read(None, 0x2000, 4, b"\x77" * 4))


class RAMMemoryMappedModelTests(unittest.TestCase):
    """defaultmmio.py RAMMemoryMappedModel: written bytes read back."""

    def test_write_then_read_roundtrip(self):
        ram = RAMMemoryMappedModel(0x1000, 8)
        ram.on_write(None, 0x1000, 4, bytes([1, 2, 3, 4]))
        self.assertEqual(ram.data[0:4], bytes([1, 2, 3, 4]))
        self.assertEqual(ram.on_read(None, 0x1000, 4, b"\x00" * 4), bytes([1, 2, 3, 4]))

    def test_straddle_write_records_only_overlap(self):
        ram = RAMMemoryMappedModel(0x1000, 8)
        # Write starts before the region; only its last two bytes land in it.
        ram.on_write(None, 0x0FFE, 4, bytes([0xA, 0xB, 0xC, 0xD]))
        self.assertEqual(ram.data[0:2], bytes([0xC, 0xD]))
        self.assertEqual(ram.data[2:], bytes(6))

    def test_straddle_read_preserves_neighbor_bytes(self):
        ram = RAMMemoryMappedModel(0x1000, 8)
        ram.data[6:8] = bytes([0x01, 0x02])
        out = ram.on_read(None, 0x1006, 4, bytes([0xDE, 0xAD, 0xBE, 0xEF]))
        self.assertEqual(out, bytes([0x01, 0x02, 0xBE, 0xEF]))

    def test_access_outside_region_is_ignored(self):
        ram = RAMMemoryMappedModel(0x1000, 8)
        self.assertIsNone(ram.on_read(None, 0x2000, 4, b"\x77" * 4))


class SparseMemoryMappedModelTests(unittest.TestCase):
    """defaultmmio.py SparseMemoryMappedModel: routes to sub-registers."""

    def setUp(self):
        # Region [0x1000, 0x1100) with two 4-byte RAM registers and a gap.
        self.sparse = SparseMemoryMappedModel(0x1000, 0x100, slack="null")
        self.reg1 = self.sparse.add_register(RAMMemoryMappedModel(0x1010, 4))
        self.reg2 = self.sparse.add_register(RAMMemoryMappedModel(0x1020, 4))
        self.reg1.data[:] = bytes([0xDE, 0xAD, 0xBE, 0xEF])
        self.reg2.data[:] = bytes([0x11, 0x22, 0x33, 0x44])

    def test_read_whole_child_register(self):
        out = self.sparse.on_read(None, 0x1010, 4, b"\x00" * 4)
        self.assertEqual(out, bytes([0xDE, 0xAD, 0xBE, 0xEF]))

    def test_read_subsection_of_child(self):
        # A single byte in the middle of reg1.
        self.assertEqual(self.sparse.on_read(None, 0x1012, 1, b"\x00"), bytes([0xBE]))
        # Two bytes spanning the middle of reg1.
        self.assertEqual(
            self.sparse.on_read(None, 0x1011, 2, b"\x00" * 2), bytes([0xAD, 0xBE])
        )

    def test_write_subsection_of_child(self):
        self.sparse.on_write(None, 0x1012, 2, bytes([0xAA, 0xBB]))
        self.assertEqual(self.reg1.data, bytes([0xDE, 0xAD, 0xAA, 0xBB]))
        # The rest of the region is undisturbed.
        self.assertEqual(self.reg2.data, bytes([0x11, 0x22, 0x33, 0x44]))

    def test_read_slack_reports_zeroes(self):
        # 0x1000 is in the gap before reg1; null slack reports zeroes.
        self.assertEqual(self.sparse.on_read(None, 0x1000, 4, b"\xff" * 4), b"\x00" * 4)

    def test_read_straddling_slack_and_child_boundary(self):
        # [0x100e, 0x1012): two slack bytes then the first two of reg1.
        out = self.sparse.on_read(None, 0x100E, 4, b"\x00" * 4)
        self.assertEqual(out, bytes([0x00, 0x00, 0xDE, 0xAD]))

    def test_read_spanning_two_children_and_gap(self):
        # reg1 (4) + slack gap (12) + reg2 (4) in a single 20-byte read.
        out = self.sparse.on_read(None, 0x1010, 0x14, b"\x00" * 0x14)
        expected = (
            bytes([0xDE, 0xAD, 0xBE, 0xEF])
            + bytes(12)
            + bytes([0x11, 0x22, 0x33, 0x44])
        )
        self.assertEqual(out, expected)

    def test_null_slack_write_is_discarded(self):
        self.sparse.on_write(None, 0x1000, 4, bytes([1, 2, 3, 4]))
        self.assertEqual(self.sparse.on_read(None, 0x1000, 4, b"\x00" * 4), b"\x00" * 4)

    def test_ram_slack_roundtrip_and_boundary_write(self):
        sparse = SparseMemoryMappedModel(0x1000, 0x100, slack="ram")
        reg = sparse.add_register(RAMMemoryMappedModel(0x1010, 4))
        # Write straddles the slack/register boundary at 0x1010.
        sparse.on_write(None, 0x100E, 4, bytes([0xA, 0xB, 0xC, 0xD]))
        # First two bytes go to the RAM slack, last two into the register.
        self.assertEqual(sparse.slack.data[0x0E:0x10], bytes([0xA, 0xB]))
        self.assertEqual(reg.data[0:2], bytes([0xC, 0xD]))
        # And it reads back intact across the same boundary.
        out = sparse.on_read(None, 0x100E, 4, b"\x00" * 4)
        self.assertEqual(out, bytes([0xA, 0xB, 0xC, 0xD]))

    def test_composite_straddle_passes_through_outside_bytes(self):
        # Access begins before the whole region; those bytes are preserved.
        out = self.sparse.on_read(None, 0x0FFE, 4, bytes([0x11, 0x22, 0x33, 0x44]))
        self.assertEqual(out, bytes([0x11, 0x22, 0x00, 0x00]))

    def test_access_entirely_outside_region_is_ignored(self):
        self.assertIsNone(self.sparse.on_read(None, 0x2000, 4, b"\x77" * 4))
        # A write fully outside must not raise.
        self.sparse.on_write(None, 0x2000, 4, b"\x77" * 4)

    def test_add_register_out_of_bounds_raises(self):
        with self.assertRaises(ValueError):
            self.sparse.add_register(RAMMemoryMappedModel(0x2000, 4))

    def test_add_register_partially_out_of_bounds_raises(self):
        # Ends one byte past the region.
        with self.assertRaises(ValueError):
            self.sparse.add_register(RAMMemoryMappedModel(0x10FE, 4))

    def test_add_register_overlap_raises(self):
        with self.assertRaises(ValueError):
            self.sparse.add_register(RAMMemoryMappedModel(0x1012, 4))

    def test_bad_slack_policy_raises(self):
        with self.assertRaises(ValueError):
            SparseMemoryMappedModel(0x1000, 0x100, slack="bogus")

    def test_unmapped_slack_faults_on_gap_but_not_registers(self):
        sparse = SparseMemoryMappedModel(0x1000, 0x100, slack="unmapped")
        reg = sparse.add_register(RAMMemoryMappedModel(0x1010, 4))
        reg.data[:] = bytes([1, 2, 3, 4])
        emu = SimpleNamespace(read_register=lambda name: 0x400000)

        # A registered sub-region still works normally...
        self.assertEqual(
            sparse.on_read(emu, 0x1010, 4, b"\x00" * 4), bytes([1, 2, 3, 4])
        )
        # ...but the gap between registers faults like unmapped memory.
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
            sparse.on_read(emu, 0x1000, 4, b"\x00" * 4)
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            sparse.on_write(emu, 0x1000, 4, b"\x00" * 4)


class UnmappedMemoryMappedModelTests(unittest.TestCase):
    """defaultmmio.py UnmappedMemoryMappedModel: any access faults."""

    def setUp(self):
        self.emu = SimpleNamespace(read_register=lambda name: 0x400000)
        self.model = UnmappedMemoryMappedModel(0x1000, 8)

    def test_read_raises_unmapped(self):
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure) as ctx:
            self.model.on_read(self.emu, 0x1000, 4, b"\x00" * 4)
        self.assertEqual(ctx.exception.address, 0x1000)

    def test_write_raises_unmapped(self):
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure) as ctx:
            self.model.on_write(self.emu, 0x1004, 4, b"\x00" * 4)
        self.assertEqual(ctx.exception.address, 0x1004)


class LogAccessModelTests(unittest.TestCase):
    """defaultmmio.py LogAccessModel: logs accesses, delegates to inner."""

    def setUp(self):
        self.log = logging.getLogger("test.logaccessmodel")
        self.inner = RAMMemoryMappedModel(0x1000, 8)

    def test_inherits_inner_address_and_size(self):
        model = LogAccessModel(self.inner, self.log)
        self.assertEqual(model.address, self.inner.address)
        self.assertEqual(model.size, self.inner.size)

    def test_name_defaults_to_inner_class_name(self):
        model = LogAccessModel(self.inner, self.log)
        self.assertEqual(model.name, "RAMMemoryMappedModel")

    def test_explicit_name_is_used(self):
        model = LogAccessModel(self.inner, self.log, name="uart0")
        self.assertEqual(model.name, "uart0")

    def test_read_delegates_to_inner(self):
        self.inner.data[0:4] = bytes([0xDE, 0xAD, 0xBE, 0xEF])
        model = LogAccessModel(self.inner, self.log)
        out = model.on_read(None, 0x1000, 4, b"\x00" * 4)
        self.assertEqual(out, bytes([0xDE, 0xAD, 0xBE, 0xEF]))

    def test_write_delegates_to_inner(self):
        model = LogAccessModel(self.inner, self.log)
        model.on_write(None, 0x1000, 4, bytes([1, 2, 3, 4]))
        self.assertEqual(self.inner.data[0:4], bytes([1, 2, 3, 4]))

    def test_read_emits_expected_log_message(self):
        model = LogAccessModel(self.inner, self.log, name="uart0")
        with self.assertLogs(self.log, level=logging.DEBUG) as ctx:
            model.on_read(None, 0x1004, 2, b"\x00" * 2)
        self.assertEqual(
            ctx.output, ["DEBUG:test.logaccessmodel:uart0 read addr=0x1004 size=2"]
        )

    def test_write_emits_expected_log_message(self):
        model = LogAccessModel(self.inner, self.log, name="uart0")
        with self.assertLogs(self.log, level=logging.DEBUG) as ctx:
            model.on_write(None, 0x1004, 2, bytes([0xAA, 0xBB]))
        self.assertEqual(
            ctx.output, ["DEBUG:test.logaccessmodel:uart0 write addr=0x1004 size=2"]
        )

    def test_default_name_appears_in_log_message(self):
        model = LogAccessModel(self.inner, self.log)
        with self.assertLogs(self.log, level=logging.DEBUG) as ctx:
            model.on_read(None, 0x1000, 4, b"\x00" * 4)
        self.assertEqual(
            ctx.output,
            ["DEBUG:test.logaccessmodel:RAMMemoryMappedModel read addr=0x1000 size=4"],
        )


class NiceModelTests(ModelTestCase):
    """posix/unistd.py Nice: out-of-range increment fails cleanly."""

    def test_nice_out_of_range_returns_minus_one_and_keeps_value(self):
        nice = self.lookup("nice")
        nice._procmgr.nice = 39

        ret = self.call(nice, 10)
        self.assertEqual(ret, -1)
        self.assertEqual(nice._procmgr.nice, 39)

    def test_nice_in_range_updates_value(self):
        nice = self.lookup("nice")
        nice._procmgr.nice = 10

        ret = self.call(nice, 5)
        self.assertEqual(ret, -5)  # (10 + 5) - 20
        self.assertEqual(nice._procmgr.nice, 15)


class SbrkModelTests(ModelTestCase):
    """posix/unistd.py Sbrk: returns the previous program break."""

    def test_sbrk_returns_previous_break(self):
        sbrk = self.lookup("sbrk")
        sbrk._procmgr.brk = 0x100000

        ret = self.call(sbrk, 0x2000)
        self.assertEqual(ret, 0x100000)
        self.assertEqual(sbrk._procmgr.brk, 0x102000)
        self.assertIn((0x100000, 0x2000), self.emu.map_calls)


class SigismemberModelTests(ModelTestCase):
    """posix/signal.py Sigismember: actually computes membership."""

    SIGSET = 0x4000

    def setUp(self):
        super().setUp()
        # Signal 10 set: signals are 1-indexed, so bit 9 of word 0.
        word0 = 1 << 9
        self.map_bytes(self.SIGSET, word0.to_bytes(8, "little") + b"\0" * 8)
        self.model = self.lookup("sigismember")

    def test_member_signal_returns_one(self):
        self.assertEqual(self.call(self.model, self.SIGSET, 10), 1)

    def test_non_member_signal_returns_zero(self):
        self.assertEqual(self.call(self.model, self.SIGSET, 11), 0)

    def test_out_of_range_signals_return_minus_one(self):
        self.assertEqual(self.call(self.model, self.SIGSET, 0), -1)
        self.assertEqual(self.call(self.model, self.SIGSET, 65), -1)


class TtynameModelTests(ModelTestCase):
    """posix/unistd.py Ttyname/TtynameR: fd guard is 0 <= fd <= 2."""

    STATIC_BUF = 0x5000
    OUT_BUF = 0x5200

    def test_ttyname_stdout_returns_static_buffer_with_name(self):
        model = self.lookup("ttyname")
        model.allow_imprecise = True
        model.static_buffer_address = self.STATIC_BUF
        self.emu.map_memory(self.STATIC_BUF, 16)

        ret = self.call(model, 1)
        self.assertEqual(ret, self.STATIC_BUF)
        data = self.emu.read_memory(self.STATIC_BUF, 11)
        self.assertEqual(data, b"/dev/pty/0\0")

    def test_ttyname_non_tty_fd_returns_null(self):
        model = self.lookup("ttyname")
        model.allow_imprecise = True
        model.static_buffer_address = self.STATIC_BUF
        self.emu.map_memory(self.STATIC_BUF, 16)

        ret = self.call(model, 5)
        self.assertEqual(ret, 0)

    def test_ttyname_r_stdout_writes_buffer(self):
        model = self.lookup("ttyname_r")
        model.allow_imprecise = True
        self.emu.map_memory(self.OUT_BUF, 32)

        ret = self.call(model, 1, self.OUT_BUF, 32)
        self.assertEqual(ret, 0)
        self.assertEqual(self.emu.read_memory(self.OUT_BUF, 11), b"/dev/pty/0\0")

    def test_ttyname_r_non_tty_fd_fails(self):
        model = self.lookup("ttyname_r")
        model.allow_imprecise = True
        self.emu.map_memory(self.OUT_BUF, 32)

        ret = self.call(model, 5, self.OUT_BUF, 32)
        self.assertEqual(ret, -1)


class FDMgrAccessModelTests(ModelTestCase):
    """posix/unistd.py Write/Lseek: use fdmgr.get_fd (not nonexistent .get)."""

    def test_write_to_stdout_fd(self):
        model = self.lookup("write")
        backing = io.BytesIO()
        model._fdmgr._fds[1] = SWBytesIO(
            "stdout", False, True, True, True, False, data=backing
        )
        self.map_bytes(0x2000, b"hello")

        ret = self.call(model, 1, 0x2000, 5)
        self.assertEqual(ret, 5)
        self.assertEqual(backing.getvalue(), b"hello")

    def test_lseek_on_seekable_fd(self):
        model = self.lookup("lseek")
        fdmgr = model._fdmgr
        fdmgr.add_file("f.txt", b"abcdef")
        fd = fdmgr.open("f.txt", True, False, False, False, False)

        ret = self.call(model, fd, 4, 0)
        self.assertEqual(ret, 4)
        self.assertEqual(fdmgr.get_fd(fd).tell(), 4)


class ReadModelTests(ModelTestCase):
    """posix/unistd.py Read: a zero-byte (EOF) read returns 0 without writing.

    Regression for the crash where an EOF read handed empty bytes to
    write_memory, which the unicorn/panda backends reject.
    """

    def test_read_at_eof_returns_zero_and_leaves_buffer_untouched(self):
        model = self.lookup("read")
        fdmgr = model._fdmgr
        fdmgr.add_file("empty.txt", b"")
        fd = fdmgr.open("empty.txt", True, False, False, False, False)
        self.map_bytes(0x3000, b"\xff\xff\xff\xff")

        ret = self.call(model, fd, 0x3000, 4)

        self.assertEqual(ret, 0)
        # No empty write and no partial clobber: the buffer is untouched.
        self.assertEqual(self.emu.read_memory(0x3000, 4), b"\xff\xff\xff\xff")

    def test_read_returns_data_and_count(self):
        model = self.lookup("read")
        fdmgr = model._fdmgr
        fdmgr.add_file("data.txt", b"abcdef")
        fd = fdmgr.open("data.txt", True, False, False, False, False)
        self.map_bytes(0x3000, b"\x00" * 8)

        ret = self.call(model, fd, 0x3000, 4)

        self.assertEqual(ret, 4)
        self.assertEqual(self.emu.read_memory(0x3000, 4), b"abcd")


class GetwdModelTests(ModelTestCase):
    """posix/unistd.py Getwd: writes a NUL-terminated pathname (like getcwd)."""

    def test_getwd_nul_terminates_the_path(self):
        model = self.lookup("getwd")
        model._procmgr.cwd = b"/root"
        self.map_bytes(0x4000, b"\xff" * 8)

        ret = self.call(model, 0x4000)

        self.assertEqual(ret, 0x4000)
        self.assertEqual(self.emu.read_memory(0x4000, 6), b"/root\x00")


class ConfstrModelTests(ModelTestCase):
    """posix/unistd.py Confstr: reports the required length even when truncated."""

    def test_truncated_call_returns_full_required_length(self):
        model = self.lookup("confstr")
        # 8-byte value needs 9 bytes (with NUL); the buffer only holds 4.
        model._procmgr.confstr[1] = b"/usr/bin"
        self.map_bytes(0x5000, b"\xff" * 8)

        ret = self.call(model, 1, 0x5000, 4)

        # POSIX: return the bytes required for the full value, not the 4 written.
        self.assertEqual(ret, 9)
        self.assertEqual(self.emu.read_memory(0x5000, 4), b"/us\x00")

    def test_size_zero_returns_required_length_without_writing(self):
        model = self.lookup("confstr")
        model._procmgr.confstr[1] = b"/usr/bin"

        ret = self.call(model, 1, 0, 0)

        self.assertEqual(ret, 9)


class FdmgrDup2CloseTests(ModelTestCase):
    """filedesc/fdmgr.py dup(): dup2 onto an open fd closes it first."""

    def _fdmgr(self):
        return self.lookup("dup2")._fdmgr

    def test_dup2_onto_open_fd_closes_the_replaced_stream(self):
        fdmgr = self._fdmgr()
        fdmgr.add_file("old.txt", b"abc")
        fdmgr.add_file("victim.txt", b"xyz")
        old = fdmgr.open("old.txt", True, False, False, False, False)
        victim = fdmgr.open("victim.txt", True, False, False, False, False)
        victim_stream = fdmgr.get_fd(victim)

        fdmgr.dup(old, victim)

        # The displaced stream must have been closed (its teardown ran)...
        self.assertTrue(victim_stream.closed)
        # ...and the fd now aliases old's file.
        self.assertEqual(fdmgr.get_fd(victim).name, "old.txt")

    def test_dup2_onto_same_fd_keeps_it_open(self):
        fdmgr = self._fdmgr()
        fdmgr.add_file("self.txt", b"abc")
        fd = fdmgr.open("self.txt", True, False, False, False, False)

        fdmgr.dup(fd, fd)

        # get_fd raises if the descriptor was closed; it must remain usable.
        self.assertFalse(fdmgr.get_fd(fd).closed)


class BytesIOReadAllEofTests(unittest.TestCase):
    """filedesc/io.py BasicIO.read: a read-all (n < 0) latches the EOF flag."""

    @staticmethod
    def _f(data):
        return SWBytesIO("f", True, False, True, True, False, data=io.BytesIO(data))

    def test_read_all_of_empty_stream_sets_eof(self):
        f = self._f(b"")
        self.assertEqual(f.read(-1), b"")
        self.assertTrue(f.eof)

    def test_read_all_of_nonempty_stream_sets_eof(self):
        f = self._f(b"abc")
        self.assertEqual(f.read(-1), b"abc")
        self.assertTrue(f.eof)

    def test_short_positive_read_still_sets_eof(self):
        f = self._f(b"ab")
        self.assertEqual(f.read(4), b"ab")
        self.assertTrue(f.eof)


class CallocModelTests(ModelTestCase):
    """c99/stdlib.py Calloc: size_t overflow returns NULL."""

    HEAP_ADDR = 0x60000

    def _calloc(self):
        model = self.lookup("calloc")
        model.heap = BumpAllocator(self.HEAP_ADDR, 0x1000)
        self.emu.map_memory(self.HEAP_ADDR, 0x1000)
        return model

    def test_calloc_normal_allocation(self):
        model = self._calloc()
        ret = self.call(model, 4, 8)
        self.assertEqual(ret, self.HEAP_ADDR)
        self.assertEqual(self.emu.read_memory(ret, 32), b"\0" * 32)

    def test_calloc_size_t_overflow_returns_null(self):
        model = self._calloc()
        ret = self.call(model, 1 << 32, 1 << 32)
        self.assertEqual(ret, 0)


class HeapRoomCheckTests(ModelTestCase):
    """c99/stdlib.py allocator models return NULL when the heap cannot fit the
    request, and decide that before building the buffer.

    ``b"\\0" * size`` is an argument expression, so it is charged to host RAM
    before ``allocate()`` can reject it.  A garbage size therefore took the
    process out rather than failing the allocation.
    """

    HEAP_ADDR = 0x60000
    HEAP_SIZE = 0x1000
    OVERSIZE = 0x10000  # > HEAP_SIZE, but cheap to materialize if we regress
    HUGE = 1 << 29

    def _model(self, name: str):
        model = self.lookup(name)
        model.heap = BumpAllocator(self.HEAP_ADDR, self.HEAP_SIZE)
        self.emu.map_memory(self.HEAP_ADDR, self.HEAP_SIZE)
        return model

    def _assert_null_without_allocating(self, name: str, *args) -> None:
        """NULL, without ever reaching allocate_bytes -- whose argument is the
        buffer we are trying not to build."""
        model = self._model(name)
        reached: typing.List[tuple] = []

        def spy(*args, **kwargs) -> int:
            reached.append(args)
            return 0

        model.heap.allocate_bytes = spy
        self.assertEqual(self.call(model, *args), 0)
        self.assertEqual(reached, [], "allocate_bytes reached; buffer already built")

    def test_malloc_returns_null(self):
        self._assert_null_without_allocating("malloc", self.OVERSIZE)

    def test_calloc_returns_null(self):
        self._assert_null_without_allocating("calloc", 2, self.OVERSIZE // 2)

    def test_realloc_of_null_returns_null(self):
        self._assert_null_without_allocating("realloc", 0, self.OVERSIZE)

    def test_allocators_still_succeed_when_there_is_room(self):
        """The NULL path must not swallow allocations that do fit."""
        model = self._model("malloc")
        self.assertEqual(self.call(model, 0x10), self.HEAP_ADDR)

    def test_oversized_malloc_does_not_materialize_the_buffer(self):
        model = self._model("malloc")
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            self.assertEqual(self.call(model, self.HUGE), 0)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 1 << 20, f"allocated {peak} bytes to refuse {self.HUGE}")

    def test_failed_realloc_keeps_the_old_block(self):
        """C leaves the original allocation untouched when realloc fails."""
        model = self._model("realloc")
        ptr = model.heap.allocate_bytes(b"ABCD", "old")
        self.emu.write_memory(ptr, b"ABCD")
        self.assertEqual(self.call(model, ptr, self.OVERSIZE), 0)
        self.assertIn(ptr - model.heap.address, model.heap)
        self.assertEqual(self.emu.read_memory(ptr, 4), b"ABCD")

    def test_heap_itself_still_raises_when_full(self):
        """Only the models return NULL; allocate() keeps its contract for the
        stack and every other Memory user."""
        heap = BumpAllocator(self.HEAP_ADDR, self.HEAP_SIZE)
        with self.assertRaisesRegex(ValueError, "Memory is full"):
            heap.allocate_bytes(b"\0" * self.OVERSIZE, None)

    def test_has_room_agrees_with_allocate(self):
        """has_room must refuse exactly what allocate() would have."""
        cases = [(BumpAllocator, ()), (state.memory.heap.CheckedBumpAllocator, (16,))]
        for cls, extra in cases:
            for used in (0, 0x100, 0xF00):
                for size in (0, 1, 0xFF, 0x100, 0xF00, 0xFFF, 0x1000, 0x1001, 0x10000):

                    def fresh():
                        h = cls(self.HEAP_ADDR, self.HEAP_SIZE, *extra)
                        if used:
                            h.allocate_bytes(b"\0" * used, None)
                        return h

                    with self.subTest(cls=cls.__name__, used=used, size=size):
                        predicted = fresh().has_room(size)
                        try:
                            fresh().allocate_bytes(b"\0" * size, None)
                            actual = True
                        except ValueError:
                            actual = False
                        self.assertEqual(predicted, actual)


class SnprintfModelTests(ModelTestCase):
    """c99/stdio.py Snprintf: honors the size limit."""

    BUF = 0x2000
    FMT = 0x2100

    def setUp(self):
        super().setUp()
        self.map_bytes(self.BUF, b"\xaa" * 16)
        self.map_bytes(self.FMT, b"hello world!\0")
        self.model = self.lookup("snprintf")

    def test_snprintf_truncates_to_size(self):
        ret = self.call(self.model, self.BUF, 5, self.FMT)
        # Return value is the untruncated length
        self.assertEqual(ret, 12)
        data = self.emu.read_memory(self.BUF, 16)
        self.assertEqual(data[:5], b"hell\0")
        # Bytes past the size limit must be untouched
        self.assertEqual(data[5:], b"\xaa" * 11)

    def test_snprintf_size_zero_writes_nothing(self):
        ret = self.call(self.model, self.BUF, 0, self.FMT)
        self.assertEqual(ret, 12)
        self.assertEqual(self.emu.read_memory(self.BUF, 16), b"\xaa" * 16)


class GetcEOFModelTests(ModelTestCase):
    """c99/stdio.py Fgetc/Getc/Getchar: EOF returns -1, not IndexError."""

    def _set_stdin(self, data: bytes) -> None:
        fdmgr = FileDescriptorManager.for_platform(MODELS_AMD64, MODELS_SYSV)
        fdmgr._fds[0] = _models_bytes_file("stdin", data)

    def test_getchar_returns_data_then_eof(self):
        self._set_stdin(b"A")
        model = self.lookup("getchar")
        model.model(self.emu)
        self.assertEqual(model.get_return_value(self.emu), ord("A"))
        model.model(self.emu)
        self.assertEqual(model.get_return_value(self.emu), -1)

    def test_fgetc_at_eof_returns_minus_one(self):
        self._set_stdin(b"")
        model = self.lookup("fgetc")
        ret = self.call(model, model._fdmgr.stdin_filestar)
        self.assertEqual(ret, -1)

    def test_getc_at_eof_returns_minus_one(self):
        self._set_stdin(b"")
        model = self.lookup("getc")
        ret = self.call(model, model._fdmgr.stdin_filestar)
        self.assertEqual(ret, -1)


class FreopenSignatureTests(unittest.TestCase):
    """c99/stdio.py Freopen: takes three pointer arguments."""

    def test_freopen_argument_types(self):
        self.assertEqual(
            Freopen.argument_types,
            [ArgumentType.POINTER, ArgumentType.POINTER, ArgumentType.POINTER],
        )


class VsscanfNameTests(ModelTestCase):
    """c99/stdio.py Vsscanf: named vsscanf, not colliding with Vsprintf."""

    def test_vsscanf_class_name(self):
        self.assertEqual(Vsscanf.name, "vsscanf")

    def test_vsprintf_lookup_resolves_to_vsprintf(self):
        model = self.lookup("vsprintf")
        self.assertIsInstance(model, Vsprintf)
        self.assertNotIsInstance(model, Vsscanf)

    def test_vsscanf_lookup_resolves_to_vsscanf(self):
        model = self.lookup("vsscanf")
        self.assertIsInstance(model, Vsscanf)


class EmuStrnlenTests(ModelTestCase):
    """c99/utils.py _emu_strnlen: never reads past the n-byte window."""

    def test_strnlen_does_not_read_past_limit(self):
        # Exactly 16 non-NUL bytes; the byte at addr + 16 is unmapped, so
        # reading past the window raises in the mock emulator.
        self.map_bytes(0x7000, b"A" * 16)
        self.assertEqual(_emu_strnlen(self.emu, 0x7000, 16), 16)

    def test_strnlen_stops_at_nul(self):
        self.map_bytes(0x7000, b"AB\0" + b"C" * 13)
        self.assertEqual(_emu_strnlen(self.emu, 0x7000, 16), 2)


class EmuMemcmpStrncmpTests(ModelTestCase):
    """c99/utils.py _emu_memcmp/_emu_strncmp: bulk path plus fallback."""

    def setUp(self):
        super().setUp()
        self.map_bytes(0x9000, b"abcdefgh" + b"\0" * 8)
        self.map_bytes(0x9100, b"abcdefgh" + b"\0" * 8)
        self.map_bytes(0x9200, b"abcdefgz" + b"\0" * 8)
        self.map_bytes(0x9300, b"abc\0defg" + b"\0" * 8)
        self.map_bytes(0x9400, b"abc\0xyzw" + b"\0" * 8)

    def test_memcmp_equal_and_differing(self):
        self.assertEqual(_emu_memcmp(self.emu, 0x9000, 0x9100, 8), 0)
        self.assertLess(_emu_memcmp(self.emu, 0x9000, 0x9200, 8), 0)
        self.assertGreater(_emu_memcmp(self.emu, 0x9200, 0x9000, 8), 0)

    def test_strncmp_equal_differing_and_nul_stop(self):
        self.assertEqual(_emu_strncmp(self.emu, 0x9000, 0x9100, 8), 0)
        self.assertLess(_emu_strncmp(self.emu, 0x9000, 0x9200, 8), 0)
        # Both strings end at index 3; bytes beyond the NUL must not matter
        self.assertEqual(_emu_strncmp(self.emu, 0x9300, 0x9400, 8), 0)

    def _map_straddling(self, data: bytes) -> int:
        """Write 8 bytes across two adjacent-but-separate segments.

        Bulk reads of the full range fail in the mock emulator while
        single-byte reads succeed, forcing the byte-wise fallback.
        """
        self.emu.map_memory(0x8000, 8)
        self.emu.map_memory(0x8008, 8)
        self.emu.write_memory(0x8004, data[:4])
        self.emu.write_memory(0x8008, data[4:])
        return 0x8004

    def test_memcmp_falls_back_on_bulk_read_failure(self):
        ptr1 = self._map_straddling(b"abcdefgh")
        with self.assertRaises(ModelsMockUnmappedError):
            self.emu.read_memory(ptr1, 8)
        self.assertEqual(_emu_memcmp(self.emu, ptr1, 0x9000, 8), 0)
        self.assertLess(_emu_memcmp(self.emu, ptr1, 0x9200, 8), 0)

    def test_strncmp_falls_back_on_bulk_read_failure(self):
        ptr1 = self._map_straddling(b"abcdefgh")
        with self.assertRaises(ModelsMockUnmappedError):
            self.emu.read_memory(ptr1, 8)
        self.assertEqual(_emu_strncmp(self.emu, ptr1, 0x9000, 8), 0)
        self.assertLess(_emu_strncmp(self.emu, ptr1, 0x9200, 8), 0)


class StringSearchModelTests(ModelTestCase):
    """c99/string.py Strstr/Memchr/Strchr/Strrchr rewritten with find/rfind."""

    HAY = 0x2000
    NEEDLE = 0x2100
    EMPTY = 0x2200
    ABS = 0x2300
    ABC = 0x2400

    def setUp(self):
        super().setUp()
        self.map_bytes(self.HAY, b"hello world\0")
        self.map_bytes(self.NEEDLE, b"lo w\0")
        self.map_bytes(self.EMPTY, b"\0")
        self.map_bytes(self.ABS, b"zq\0")
        self.map_bytes(self.ABC, b"abcabc\0")

    def test_strstr_finds_substring(self):
        model = self.lookup("strstr")
        self.assertEqual(self.call(model, self.HAY, self.NEEDLE), self.HAY + 3)

    def test_strstr_absent_needle_returns_null(self):
        model = self.lookup("strstr")
        self.assertEqual(self.call(model, self.HAY, self.ABS), 0)

    def test_strstr_empty_haystack_returns_null(self):
        model = self.lookup("strstr")
        self.assertEqual(self.call(model, self.EMPTY, self.NEEDLE), 0)

    def test_memchr_within_n(self):
        model = self.lookup("memchr")
        self.assertEqual(self.call(model, self.ABC, ord("b"), 6), self.ABC + 1)

    def test_memchr_respects_n_and_absent_value(self):
        model = self.lookup("memchr")
        self.assertEqual(self.call(model, self.ABC, ord("c"), 2), 0)
        self.assertEqual(self.call(model, self.ABC, ord("z"), 6), 0)

    def test_strchr_returns_first_occurrence(self):
        model = self.lookup("strchr")
        self.assertEqual(self.call(model, self.ABC, ord("b")), self.ABC + 1)

    def test_strrchr_returns_last_occurrence(self):
        model = self.lookup("strrchr")
        self.assertEqual(self.call(model, self.ABC, ord("b")), self.ABC + 4)


class SetArgumentEncodingTests(ModelTestCase):
    """cstd.py set_argument: negative values encode by the ARG type."""

    def test_negative_int_argument_uses_four_byte_encoding(self):
        # write() has a 4-byte INT first arg but an 8-byte SSIZE_T return
        # type; the two's complement must follow the argument type.
        model = self.lookup("write")
        model.set_argument(0, self.emu, -1)
        self.assertEqual(self.emu.registers["rdi"], 0xFFFFFFFF)

    def test_negative_ssize_t_argument_with_void_return(self):
        # swab() returns void; encoding a negative SSIZE_T argument must
        # not consult the return type at all.
        model = self.lookup("swab")
        model.set_argument(2, self.emu, -5)
        self.assertEqual(self.emu.registers["rdx"], (1 << 64) - 5)


class TlsGetAddrModelTests(ModelTestCase):
    """c99/stdlib.py TlsGetAddr: stable per-module arena storage in the model's
    own reserved static buffer (not the malloc heap)."""

    TI1 = 0x4000
    TI2 = 0x4010

    def setUp(self):
        super().setUp()
        self.emu.map_memory(0x4000, 32)
        # tls_index structs: {module, offset} as two 8-byte words
        self.emu.write_memory(
            self.TI1, (1).to_bytes(8, "little") + (0x10).to_bytes(8, "little")
        )
        self.emu.write_memory(
            self.TI2, (2).to_bytes(8, "little") + (0x10).to_bytes(8, "little")
        )
        self.model = self.lookup("__tls_get_addr")

    def test_requires_static_buffer(self):
        self.emu.write_register("rdi", self.TI1)
        with self.assertRaises(exceptions.ConfigurationError):
            self.model.model(self.emu)

    def test_stable_and_distinct_addresses(self):
        # The library reserves static_space_required bytes and assigns
        # static_buffer_address; emulate that here.
        self.model.static_buffer_address = 0x60000

        first = self.call(self.model, self.TI1)
        self.assertNotEqual(first, 0)

        again = self.call(self.model, self.TI1)
        self.assertEqual(again, first)

        other = self.call(self.model, self.TI2)
        self.assertNotEqual(other, first)

    def test_offsets_stay_inside_the_modules_own_arena(self):
        # The per-module arenas are adjacent, so an offset that overran its
        # own would land on another module's thread-locals rather than
        # somewhere obviously wrong. Garbage offsets are ordinary here: the
        # tls_index is guest memory, and a negative one is just an addend.
        self.model.static_buffer_address = 0x60000
        arena = 0x60000 + self.model.module_arena_offset(1)
        for offset in (
            0x0,
            0x10,
            self.model.TLS_ARENA_SIZE - 8,
            (1 << 64) - 8,
            1 << 63,
            0xDEADBEEFDEADBEEF,
        ):
            self.emu.write_memory(
                self.TI1, (1).to_bytes(8, "little") + offset.to_bytes(8, "little")
            )
            addr = self.call(self.model, self.TI1)
            self.assertTrue(
                arena <= addr < arena + self.model.TLS_ARENA_SIZE, hex(offset)
            )


class TlsArenaRoleTests(ModelTestCase):
    """models/tls.py: the library finds TLS storage by role, not by name.

    Which model hands out thread-local storage, and which borrows it, is not
    something a function name says -- and it is the library, holding both the
    models and the ELF, that has to pair them up. Declaring the roles is what
    lets it do that without knowing either model's name.
    """

    def test_tls_get_addr_owns_the_arena(self):
        owner = self.lookup("__tls_get_addr")
        self.assertIsInstance(owner, TlsArenaOwner)
        # An owner reserves the pool it divides into per-module arenas.
        self.assertEqual(
            owner.static_space_required, owner.TLS_ARENA_SIZE * owner.TLS_MAX_MODULES
        )

    def test_tlsdesc_resolve_borrows_it(self):
        borrower = self.lookup("__tlsdesc_resolve")
        self.assertIsInstance(borrower, TlsArenaBorrower)
        # A borrower reserves nothing and starts with nothing assigned.
        self.assertEqual(borrower.static_space_required, 0)
        self.assertIsNone(borrower.tls_arena_address)

    def test_owner_reports_no_arena_until_a_buffer_is_reserved(self):
        # The library assigns static_buffer_address; before that there is no
        # address to hand a borrower, and saying so is what stops the library
        # pointing one at offset-from-None.
        owner = self.lookup("__tls_get_addr")
        self.assertIsNone(owner.tls_arena_address_for(RELOCATED_TLS_MODULE))
        owner.static_buffer_address = 0x60000
        self.assertEqual(
            owner.tls_arena_address_for(RELOCATED_TLS_MODULE),
            0x60000 + owner.module_arena_offset(RELOCATED_TLS_MODULE),
        )

    def test_an_ordinary_model_holds_no_tls_state(self):
        # The point of the roles: a model of an unrelated function carries no
        # TLS fields at all.
        malloc = self.lookup("malloc")
        self.assertNotIsInstance(malloc, (TlsArenaOwner, TlsArenaBorrower))
        self.assertFalse(hasattr(malloc, "tls_arena_address"))
        self.assertFalse(hasattr(malloc, "tls_image_offset"))


class TlsDialectAgreementTests(ModelTestCase):
    """Both TLS dialects must reach one thread-local through the same bytes.

    gcc picks a TLS dialect per translation unit, so a single image can hold
    a general-dynamic `__tls_get_addr` reference and a gnu2 descriptor
    reference to the SAME `__thread` variable. When the two models kept
    separate pools this passed every test in isolation and still corrupted:
    the write through one dialect was invisible to the read through the other.
    """

    DESC = 0x4000
    TI = 0x4020
    BLOCK_OFFSET = 0x10

    def setUp(self):
        super().setUp()
        self.emu.map_memory(0x4000, 0x100)
        self.gd = self.lookup("__tls_get_addr")
        self.desc = self.lookup("__tlsdesc_resolve")
        # Stand in for the library: one pool, the descriptor model aimed at
        # the arena of the module the relocator reports.
        self.gd.static_buffer_address = 0x60000
        self.desc.tls_arena_address = 0x60000 + self.gd.module_arena_offset(
            RELOCATED_TLS_MODULE
        )
        self.desc.tls_arena_size = self.gd.TLS_ARENA_SIZE

    def _via_tls_get_addr(self, offset):
        self.emu.write_memory(
            self.TI,
            RELOCATED_TLS_MODULE.to_bytes(8, "little") + offset.to_bytes(8, "little"),
        )
        return self.call(self.gd, self.TI)

    def _via_descriptor(self, offset, thread_pointer=0):
        self.emu.write_memory(
            self.DESC, (0).to_bytes(8, "little") + offset.to_bytes(8, "little")
        )
        self.emu.write_register("rax", self.DESC)
        self.emu.write_register("fsbase", thread_pointer)
        self.desc.model(self.emu)
        # gnu2 returns a thread-pointer-relative offset; the caller adds the
        # thread pointer to get the address.
        return (thread_pointer + self.emu.read_register("rax")) & ((1 << 64) - 1)

    def test_both_dialects_reach_the_same_storage(self):
        self.assertEqual(
            self._via_descriptor(self.BLOCK_OFFSET),
            self._via_tls_get_addr(self.BLOCK_OFFSET),
        )

    def test_agreement_holds_with_a_thread_pointer(self):
        # The address the descriptor path lands on must not depend on where
        # the thread pointer happens to sit.
        expected = self._via_tls_get_addr(self.BLOCK_OFFSET)
        for tp in (0, 0x60000 + 0x50000, 0x7FFF0000):
            self.assertEqual(self._via_descriptor(self.BLOCK_OFFSET, tp), expected, tp)

    def test_negative_block_offsets_agree_across_dialects(self):
        # A negative offset is folded specially; both models must fold it the
        # SAME way or the split reintroduces the disagreement it was added to
        # prevent.
        neg = (1 << 64) - 8
        self.assertEqual(self._via_descriptor(neg), self._via_tls_get_addr(neg))

    def test_distinct_thread_locals_stay_distinct_across_dialects(self):
        # Sharing storage must not collapse different thread-locals together.
        self.assertNotEqual(
            self._via_descriptor(self.BLOCK_OFFSET),
            self._via_tls_get_addr(self.BLOCK_OFFSET + 8),
        )


class TlsDescFixtureTests(unittest.TestCase):
    """End-to-end over a real gnu2-dialect object (tests/tlsdesc).

    The tests above drive the pieces with synthetic inputs; this uses an image
    a compiler produced, catching what no hand-built rela can: that the
    relocation is found at all, and that the argument is the symbol's block
    offset rather than something rebased by the load address. Executing the
    call is TlsEndToEndTests' job.
    """

    SO = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "tlsdesc",
        "tlsdesc.gnu2.amd64.so",
    )

    def setUp(self):
        if not os.path.exists(self.SO):
            self.skipTest(f"{self.SO} not built (run `make amd64` in tests/)")
        # Constructing a POSIXLibc instantiates every model, which populates
        # the FileDescriptorManager/ProcInfoManager quasi-singletons; reset
        # them the way ModelTestCase does so they never leak between tests.
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        logging.disable(logging.ERROR)
        self.platform = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )
        with open(self.SO, "rb") as f:
            self.elf = ElfExecutable(f, platform=self.platform, user_base=0x100000)

    def tearDown(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        logging.disable(logging.NOTSET)

    def _descriptor(self, address):
        raw = self.elf.read_bytes(address, 16)
        return (
            int.from_bytes(raw[:8], "little"),
            int.from_bytes(raw[8:], "little"),
        )

    def test_image_loads(self):
        # Refusing the relocation raised here, which cost every function in
        # the image rather than only the ones using a thread-local.
        self.assertTrue(self.elf.relocator.tls_descriptors, "no TLS descriptors found")

    def test_arguments_are_distinct_block_offsets(self):
        # The fixture has two thread-locals, so the two descriptors must carry
        # different offsets. Rebasing the symbol value by the load address
        # turned both into large addresses and lost the distinction.
        args = sorted(
            self._descriptor(d)[1] for d in self.elf.relocator.tls_descriptors
        )
        self.assertEqual(len(args), 2)
        self.assertNotEqual(args[0], args[1])
        for arg in args:
            self.assertLess(
                arg, 0x1000, "argument looks like an address, not an offset"
            )

    def test_resolver_is_null_until_linked_then_bound(self):
        # Guard the loops below: with no descriptors they assert nothing, and
        # "no descriptors were recorded" is the condition this test exists to
        # detect.
        self.assertEqual(len(self.elf.relocator.tls_descriptors), 2)
        for d in self.elf.relocator.tls_descriptors:
            self.assertEqual(self._descriptor(d)[0], 0, "resolver bound too early")

        libc = POSIXLibc(0x900000, self.platform, platforms.ABI.SYSTEMV)
        libc.link(self.elf)
        model = libc.models.get("__tlsdesc_resolve")
        self.assertIsNotNone(model, "library provides no __tlsdesc_resolve model")
        for d in self.elf.relocator.tls_descriptors:
            self.assertEqual(self._descriptor(d)[0], model._address)

    def test_library_shares_tls_get_addrs_arena(self):
        # The resolver owns no storage: the library must aim it at
        # __tls_get_addr's arena for the module the relocator reports, or the
        # two dialects read and write different bytes for one thread-local.
        libc = POSIXLibc(0x900000, self.platform, platforms.ABI.SYSTEMV)
        libc.link(self.elf)
        desc = libc.models["__tlsdesc_resolve"]
        gd = libc.models["__tls_get_addr"]
        self.assertEqual(desc.static_space_required, 0, "reserved a second pool")
        self.assertEqual(
            desc.tls_arena_address,
            gd.static_buffer_address + gd.module_arena_offset(RELOCATED_TLS_MODULE),
        )
        self.assertEqual(desc.tls_arena_size, gd.TLS_ARENA_SIZE)
        self.assertGreaterEqual(desc.tls_arena_address, libc.address)
        self.assertLessEqual(
            desc.tls_arena_address + desc.tls_arena_size,
            libc.address + libc.get_capacity(),
        )

    def test_binding_survives_re_relocation(self):
        # update_symbol_value re-relocates every rela of a symbol, and
        # link_elf does exactly that. A relocator that hardcoded a null
        # resolver word would silently unbind the descriptors here, and an
        # un-deduped descriptor list would grow on every pass.
        libc = POSIXLibc(0x900000, self.platform, platforms.ABI.SYSTEMV)
        libc.link(self.elf)
        model = libc.models["__tlsdesc_resolve"]

        before = self.elf.relocator.tls_descriptors
        for name in ("first", "second"):
            self.elf.update_symbol_value(
                name, self.elf.get_symbol_value(name, rebase=False), rebase=False
            )

        self.assertEqual(
            self.elf.relocator.tls_descriptors, before, "descriptors duplicated"
        )
        for d in self.elf.relocator.tls_descriptors:
            self.assertEqual(
                self._descriptor(d)[0],
                model._address,
                "resolver unbound by re-relocation",
            )


class ElfIgnorePlatformTests(unittest.TestCase):
    """ElfExecutable(ignore_platform=True, platform=None) must load without
    dereferencing a None platform in _extract_symbols (SW-083)."""

    ELF = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "c99",
        "fabs",
        "fabs.amd64.elf",
    )

    def test_load_without_platform_does_not_crash(self):
        if not os.path.exists(self.ELF):
            self.skipTest(f"{self.ELF} not built (run `make amd64` in tests/)")
        with open(self.ELF, "rb") as f:
            # ignore_platform=True + platform=None leaves self.platform None; the
            # MIPS symbol-fixup block used to dereference it unconditionally.
            elf = ElfExecutable(
                f, platform=None, ignore_platform=True, user_base=0x100000
            )
        self.assertIsNone(elf.platform)


class ElfUnalignedSegmentTests(unittest.TestCase):
    """Segments whose address and file offset disagree modulo the page size
    load at their exact addresses, as bare-metal loaders put them.

    TriCore's linker aligns segments to 2 bytes, so this is its default
    layout; the loader used to load them a page off, at the file offset's
    page.
    """

    TEXT = bytes(range(1, 9))
    DATA = b"\xaa\xbb\xcc\xdd"

    def image(self):
        # Code at file offset 0x74, address 0x1000; data right after it in
        # the file, at address 0x1008, in the same page as the code, with
        # 4 more bytes of bss.
        text_offset = 0x34 + 2 * 0x20
        data_offset = text_offset + len(self.TEXT)
        ehdr = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
        ehdr += struct.pack(
            "<HHIIIIIHHHHHH", 2, 44, 1, 0x1000, 0x34, 0, 0, 0x34, 0x20, 2, 0x28, 0, 0
        )
        phdrs = struct.pack(
            "<IIIIIIII", 1, text_offset, 0x1000, 0x1000, 8, 8, 5, 2
        ) + struct.pack("<IIIIIIII", 1, data_offset, 0x1008, 0x1008, 4, 8, 6, 2)
        return ehdr + phdrs + self.TEXT + self.DATA

    def test_segments_load_at_their_addresses(self):
        elf = ElfExecutable(io.BytesIO(self.image()))
        self.assertEqual(elf.read_bytes(0x1000, 8), self.TEXT)
        self.assertEqual(elf.read_bytes(0x1008, 8), self.DATA + bytes(4))
        self.assertEqual(elf.entrypoint, 0x1000)
        self.assertTrue(elf.bounds.contains((0x1000, 0x1008)))
        self.assertFalse(elf.bounds.contains_value(0x1008))


class ElfArmFlaglessPlatformTests(unittest.TestCase):
    """An ARM ELF with no ABI flags, like a core dump, must honor an
    explicitly requested ARM32 platform instead of forcing ARM_V7A."""

    ELF = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "elf",
        "elf.armv6k.elf",
    )

    def _flagless(self):
        if not os.path.exists(self.ELF):
            self.skipTest(f"{self.ELF} not built (run `make armv6k` in tests/)")
        with open(self.ELF, "rb") as f:
            image = bytearray(f.read())
        # e_flags is at offset 0x24 in an ELF32 header.
        image[0x24:0x28] = b"\0\0\0\0"
        return io.BytesIO(bytes(image))

    def test_requested_arm32_platform_wins(self):
        plat = platforms.Platform(
            platforms.Architecture.ARM_V6K, platforms.Byteorder.LITTLE
        )
        elf = ElfExecutable(self._flagless(), platform=plat)
        self.assertEqual(elf.platform, plat)

    def test_unrequested_falls_back_to_v7a(self):
        elf = ElfExecutable(self._flagless())
        self.assertEqual(elf.platform.architecture, platforms.Architecture.ARM_V7A)


class ElfArmFloatAbiPlatformTests(unittest.TestCase):
    """A requested ARM32 platform wins over the ELF's float ABI.

    The float ABI is a build choice, not the architecture, but loading
    honored a requested platform only if its C models used the same float
    ABI, so a soft-float Cortex-M4 image couldn't load as ARMv7E-M.
    """

    LOGGER = "smallworld.state.memory.elf.elf"
    SOFT = ("elf", "elf.armv7m.elf")
    HARD = ("elf", "elf.armv7a.elf")

    def load(self, parts, arch, byteorder=platforms.Byteorder.LITTLE):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), *parts)
        if not os.path.exists(path):
            self.skipTest(f"{path} not built")
        platform = platforms.Platform(arch, byteorder)
        with open(path, "rb") as f:
            return ElfExecutable(f, platform=platform), platform

    def test_soft_float_image_on_hard_float_platforms(self):
        for arch in (
            platforms.Architecture.ARM_V7EM,
            platforms.Architecture.ARM_V7A,
            platforms.Architecture.ARM_V8A,
        ):
            with self.subTest(arch=arch.name):
                with self.assertLogs(self.LOGGER, "WARNING") as caught:
                    elf, platform = self.load(self.SOFT, arch)
                self.assertEqual(elf.platform, platform)
                self.assertIn("soft-float ABI", "\n".join(caught.output))

    def test_hard_float_image_on_soft_float_platforms(self):
        for arch in (
            platforms.Architecture.ARM_V6K,
            platforms.Architecture.ARM_V7M,
            platforms.Architecture.ARM_V8M,
        ):
            with self.subTest(arch=arch.name):
                with self.assertLogs(self.LOGGER, "WARNING") as caught:
                    elf, platform = self.load(self.HARD, arch)
                self.assertEqual(elf.platform, platform)
                self.assertIn("hard-float ABI", "\n".join(caught.output))

    def test_matching_float_abi_loads_without_a_warning(self):
        for parts, arch in (
            (self.SOFT, platforms.Architecture.ARM_V7M),
            (self.HARD, platforms.Architecture.ARM_V7R),
        ):
            with self.subTest(arch=arch.name):
                with self.assertNoLogs(self.LOGGER, "WARNING"):
                    elf, platform = self.load(parts, arch)
                self.assertEqual(elf.platform, platform)

    def test_unrequested_platform_follows_the_float_abi(self):
        for parts, arch in (
            (self.SOFT, platforms.Architecture.ARM_V5T),
            (self.HARD, platforms.Architecture.ARM_V7A),
        ):
            with self.subTest(arch=arch.name):
                path = os.path.join(os.path.dirname(os.path.abspath(__file__)), *parts)
                with open(path, "rb") as f:
                    elf = ElfExecutable(f)
                self.assertEqual(elf.platform.architecture, arch)

    def test_byteorder_mismatch_still_raises(self):
        with self.assertRaisesRegex(exceptions.ConfigurationError, "mismatch"):
            self.load(
                self.SOFT, platforms.Architecture.ARM_V7EM, platforms.Byteorder.BIG
            )


class ElfArmBe8Tests(unittest.TestCase):
    """A big-endian ARM ELF's EF_ARM_BE8 flag picks BE8 or BE32.

    BE8 code is little-endian and BE32 code big-endian, but loading ignored
    the flag: a BE8 ARMv6 image became BE32 ARMv5T, and a requested platform
    of the other kind was accepted, so every instruction decoded wrongly.
    """

    BE = platforms.Byteorder.BIG
    BE32 = "elf.armv5tbe.elf"
    BE8_SOFT = "elf.armv6kbe.elf"
    BE8_HARD = "elf.armv7abe.elf"

    def load(self, name, arch=None, byteorder=BE):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elf", name)
        if not os.path.exists(path):
            self.skipTest(f"{path} not built")
        platform = None if arch is None else platforms.Platform(arch, byteorder)
        with open(path, "rb") as f:
            return ElfExecutable(f, platform=platform)

    def test_unrequested_platform_follows_the_flag(self):
        for name, arch in (
            (self.BE32, platforms.Architecture.ARM_V5T),
            (self.BE8_SOFT, platforms.Architecture.ARM_V6K),
            (self.BE8_HARD, platforms.Architecture.ARM_V7A),
        ):
            with self.subTest(name=name):
                elf = self.load(name)
                self.assertEqual(
                    elf.platform, platforms.Platform(arch, platforms.Byteorder.BIG)
                )

    def test_be32_image_on_be8_platforms(self):
        for arch in (
            platforms.Architecture.ARM_V6K,
            platforms.Architecture.ARM_V7A,
            platforms.Architecture.ARM_V8R,
        ):
            with self.subTest(arch=arch.name):
                with self.assertRaisesRegex(
                    exceptions.ConfigurationError, "ELF code is BE32"
                ):
                    self.load(self.BE32, arch)

    def test_be8_image_on_be32_platforms(self):
        for arch in (
            platforms.Architecture.ARM_V4,
            platforms.Architecture.ARM_V4T,
            platforms.Architecture.ARM_V5T,
        ):
            with self.subTest(arch=arch.name):
                with self.assertRaisesRegex(
                    exceptions.ConfigurationError, "ELF code is BE8"
                ):
                    self.load(self.BE8_SOFT, arch)

    def test_matching_requests_load(self):
        for name, arch in (
            (self.BE32, platforms.Architecture.ARM_V4T),
            (self.BE8_SOFT, platforms.Architecture.ARM_V7A),
            (self.BE8_HARD, platforms.Architecture.ARM_V8A),
        ):
            with self.subTest(name=name, arch=arch.name):
                elf = self.load(name, arch)
                self.assertEqual(elf.platform.architecture, arch)

    def test_little_endian_images_are_unaffected(self):
        elf = self.load(
            "elf.armv5t.elf", platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        self.assertEqual(elf.platform.architecture, platforms.Architecture.ARM_V7A)


class ElfPickleTests(unittest.TestCase):
    """An ElfExecutable round-trips through pickle with its TLS state: the
    TLS image, and the TLS descriptors its relocator holds."""

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")

    def _load(self, name):
        path = os.path.join(self.HERE, name)
        if not os.path.exists(path):
            self.skipTest(f"{path} not built (run `make amd64` in tests/)")
        with open(path, "rb") as f:
            return ElfExecutable(f, user_base=0x100000)

    def test_tls_state_round_trips(self):
        for name in ("tlsdesc.gnu2.amd64.so", "tlsdesc.gnu2.amd64.o"):
            with self.subTest(name=name):
                elf = self._load(name)
                self.assertTrue(elf.tls_image)
                self.assertTrue(elf.relocator.tls_descriptors)
                copy = pickle.loads(pickle.dumps(elf))
                self.assertEqual(copy.tls_image, elf.tls_image)
                self.assertEqual(
                    copy.relocator.tls_descriptors, elf.relocator.tls_descriptors
                )
                # The copy's relocator still binds its own descriptors.
                copy.relocator.bind_tls_descriptor_resolver(copy, 0x1234)
                for descriptor in copy.relocator.tls_descriptors:
                    self.assertEqual(
                        copy.read_int(descriptor, 8, platforms.Byteorder.LITTLE),
                        0x1234,
                    )


class ElfSuperHPlatformTests(unittest.TestCase):
    """The ELF loader derives SH-1 and SH-2 from e_flags. The scenarios that
    load these images pass the platform explicitly, so nothing else checks
    the derivation."""

    def run_test(self, name, architecture):
        path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "exitpoint", name
        )
        if not os.path.exists(path):
            self.skipTest(f"{path} not built (run `make` in tests/)")
        with open(path, "rb") as f:
            elf = ElfExecutable(f)
        self.assertEqual(
            elf.platform, platforms.Platform(architecture, platforms.Byteorder.BIG)
        )

    def test_sh1(self):
        self.run_test("exitpoint.sh1.elf", platforms.Architecture.SUPERH_SH1)

    def test_sh2(self):
        self.run_test("exitpoint.sh2.elf", platforms.Architecture.SUPERH_SH2)


class ElfProcessorFlagsTests(unittest.TestCase):
    """ElfExecutable keeps the header's e_flags as processor_flags."""

    ELF = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "rela", "rela.ppc64.elf"
    )

    def _load(self):
        if not os.path.exists(self.ELF):
            self.skipTest(f"{self.ELF} not built (run `make ppc64` in tests/)")
        with open(self.ELF, "rb") as f:
            return ElfExecutable(f, user_base=0x80000000)

    def test_ppc64_elfv2_flags_are_kept(self):
        # zig's powerpc64-linux-gnu emits ELFv2, which e_flags records as 2.
        self.assertEqual(self._load().processor_flags & 0x3, 2)


class ElfCoreFileMissingPlatformTests(unittest.TestCase):
    """ElfCoreFile with no resolvable platform must fail with a
    ConfigurationError, not an assert (SW-169). ignore_platform=True skips the
    header-derived platform block, so self.platform stays None and the parse
    needs a real platform to build the PrStatus."""

    CORE = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "elf_core",
        "elf_core.amd64.elf.core",
    )

    def test_missing_platform_raises_configuration_error(self):
        if not os.path.exists(self.CORE):
            self.skipTest(f"{self.CORE} not built (run `make amd64` in tests/)")
        with open(self.CORE, "rb") as f:
            with self.assertRaises(exceptions.ConfigurationError):
                ElfCoreFile(f, platform=None, ignore_platform=True)


class TlsDescObjectFileTests(unittest.TestCase):
    """An unlinked object reaches thread-locals through a GOT that has no GOT.

    A linked image carries R_X86_64_TLSDESC: the linker already placed the
    two-word descriptor in the GOT and the relocation only fills it in. An
    object file carries R_X86_64_GOTPC32_TLSDESC instead, naming a GOT slot
    the linker never got to create. Refusing it failed the entire image, so
    every function in the object was lost, not just the TLS ones.
    """

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")
    OBJ = "tlsdesc.gnu2.amd64.o"
    SO = "tlsdesc.gnu2.amd64.so"
    BASE = 0x100000

    def setUp(self):
        self.path = os.path.join(self.HERE, self.OBJ)
        if not os.path.exists(self.path):
            self.skipTest(f"{self.path} not built (run `make amd64` in tests/)")
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        self.plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )

    def tearDown(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None

    def _load(self, name):
        with open(os.path.join(self.HERE, name), "rb") as f:
            return ElfExecutable(f, platform=self.plat, user_base=self.BASE)

    def _descriptor(self, elf, address):
        raw = elf.read_bytes(address, 16)
        return int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little")

    def test_object_file_loads(self):
        self.assertIsNotNone(self._load(self.OBJ))

    def test_arguments_are_block_offsets_not_image_offsets(self):
        # The descriptor argument is a TLS-block offset. Rebasing it by the
        # section's position in the image -- which is what happened to every
        # STT_TLS symbol in an object file -- turned 0 and 8 into 0x2000 and
        # 0x2008, pointing outside the block entirely.
        elf = self._load(self.OBJ)
        args = sorted(
            self._descriptor(elf, d)[1] for d in elf.relocator.tls_descriptors
        )
        self.assertEqual(args, [0x0, 0x8])

    def test_matches_the_linked_object(self):
        # Same source, two forms: they must describe the same thread-locals.
        obj, so = self._load(self.OBJ), self._load(self.SO)
        self.assertEqual(
            sorted(self._descriptor(obj, d)[1] for d in obj.relocator.tls_descriptors),
            sorted(self._descriptor(so, d)[1] for d in so.relocator.tls_descriptors),
        )
        self.assertEqual(obj.tls_image, so.tls_image)

    def test_one_slot_per_symbol(self):
        # `first` is referenced from two call sites. A real GOT gives it one
        # entry; allocating per relocation would give it two, and a write
        # through one would be invisible through the other.
        elf = self._load(self.OBJ)
        self.assertEqual(len(elf.relocator.tls_descriptors), 2)
        self.assertEqual(
            len(set(elf.relocator.tls_descriptors)), len(elf.relocator.tls_descriptors)
        )

    def test_synthetic_slots_are_inside_the_image(self):
        # The slots are laid out past the loaded sections, so the image must
        # have grown to cover them or they will not be mapped.
        elf = self._load(self.OBJ)
        for d in elf.relocator.tls_descriptors:
            self.assertGreaterEqual(d, elf.address)
            self.assertLessEqual(d + 16, elf.address + elf.get_capacity())

    def test_resolver_binds_into_the_synthetic_slots(self):
        elf = self._load(self.OBJ)
        libc = POSIXLibc(0x900000, self.plat, platforms.ABI.SYSTEMV)
        libc.link(elf)
        model = libc.models["__tlsdesc_resolve"]
        for d in elf.relocator.tls_descriptors:
            self.assertEqual(self._descriptor(elf, d)[0], model._address)


class TlsUninitializedBlockTests(unittest.TestCase):
    """The uninitialized half of a TLS block is still part of the block.

    Every other fixture here initializes all of its thread-locals, so its
    whole block is .tdata and PT_TLS has filesz == memsz. `tlsbss` adds an
    uninitialized `long long` and `int`, which puts two things under test: a
    linked image's initialization image has to be zero-EXTENDED to memsz, or
    the storage behind an uninitialized thread-local is not part of the image
    at all; and an object file, which no linker laid out, has to place .tbss
    itself -- honouring an alignment that no other fixture exercises, since
    dropping the padding moves every thread-local after the first.
    """

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")
    OBJ = "tlsbss.gnu2.amd64.o"
    SO = "tlsbss.gnu2.amd64.so"
    #: What the linker computed: one initialized byte, seven bytes of padding
    #: for 8-byte-aligned `wide`, then `tail`.
    OFFSETS = {"lead": 0x0, "wide": 0x8, "tail": 0x10}
    #: memsz: 8 bytes of .tdata plus padding, 12 of .tbss. filesz is 1.
    BLOCK_SIZE = 0x14

    def setUp(self):
        for name in (self.OBJ, self.SO):
            if not os.path.exists(os.path.join(self.HERE, name)):
                self.skipTest(f"{name} not built (run `make amd64` in tests/)")
        self.plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )

    def _load(self, name):
        with open(os.path.join(self.HERE, name), "rb") as f:
            return ElfExecutable(f, platform=self.plat, user_base=0x100000)

    def test_image_is_zero_extended_to_the_whole_block(self):
        # The file holds exactly one byte of TLS: `lead`. Everything after it
        # is .tbss, which occupies no file space, so an image cut off at
        # filesz cannot seed -- or even reach -- `wide` and `tail`.
        image = self._load(self.SO).tls_image
        self.assertEqual(len(image), self.BLOCK_SIZE)
        self.assertEqual(image[0], 3, "lead lost its initializer")
        self.assertEqual(image[1:], b"\0" * (self.BLOCK_SIZE - 1))

    def test_object_file_lays_tbss_out_where_the_linker_did(self):
        # Dropping the alignment padding puts `wide` at offset 1 instead of 8
        # and slides `tail` with it.
        obj = self._load(self.OBJ)
        for name, offset in self.OFFSETS.items():
            self.assertEqual(obj.get_symbol_value(name, rebase=False), offset, name)

    def test_object_file_matches_the_linked_block(self):
        # Same source, two forms; the linker's answer is the reference.
        obj, so = self._load(self.OBJ), self._load(self.SO)
        self.assertEqual(obj.tls_image, so.tls_image)
        for name in self.OFFSETS:
            self.assertEqual(
                obj.get_symbol_value(name, rebase=False),
                so.get_symbol_value(name, rebase=False),
                name,
            )

    def test_descriptors_carry_every_thread_locals_offset(self):
        # Three thread-locals, three distinct block offsets, in both forms.
        for name in (self.OBJ, self.SO):
            elf = self._load(name)
            args = sorted(
                int.from_bytes(elf.read_bytes(d, 16)[8:], "little")
                for d in elf.relocator.tls_descriptors
            )
            self.assertEqual(args, sorted(self.OFFSETS.values()), name)


class LibraryThumbAddressTests(unittest.TestCase):
    """Only Thumb-only ARM gets odd model addresses from link().

    The check tested the Thumb bit of the Capstone mode alone, and platforms
    Capstone lacks (LoongArch, Xtensa, MSP430) have a mode of -1, so every
    LoongArch library call went to an odd address the model never hooks.
    """

    @staticmethod
    def linked(arch):
        from smallworld.state.models.c99.libc import C99Libc

        libc = C99Libc(
            0x10000,
            platforms.Platform(arch, platforms.Byteorder.LITTLE),
            platforms.ABI.SYSTEMV,
        )
        symbol = types.SimpleNamespace(name="puts", defined=False)
        bound = {}
        elf = types.SimpleNamespace(
            _dynamic_relas=[types.SimpleNamespace(symbol=symbol)],
            _static_relas=[],
            tls_image=None,
            relocator=None,
            update_symbol_value=lambda sym, value: bound.__setitem__(sym.name, value),
        )
        libc.link(elf)
        return bound["puts"], libc.models["puts"]._address

    def test_loongarch_model_addresses_stay_even(self):
        bound, address = self.linked(platforms.Architecture.LOONGARCH64)
        self.assertEqual(bound, address)

    def test_a_profile_model_addresses_stay_even(self):
        bound, address = self.linked(platforms.Architecture.ARM_V7A)
        self.assertEqual(bound, address)

    def test_m_profile_model_addresses_are_thumb(self):
        bound, address = self.linked(platforms.Architecture.ARM_V7M)
        self.assertEqual(bound, address | 1)


class TlsImageSeedingTests(unittest.TestCase):
    """The model library is what puts a module's PT_TLS image into storage.

    The models hand out thread-local storage but cannot see the ELF; the
    library is the one place holding both. Skip this and every thread-local
    reads zero instead of its initializer, which is silent -- zero is a
    plausible value for a `__thread int`.
    """

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")
    SO = "tlsbss.gnu2.amd64.so"
    LIBC = 0x900000

    def setUp(self):
        self.path = os.path.join(self.HERE, self.SO)
        if not os.path.exists(self.path):
            self.skipTest(f"{self.path} not built (run `make amd64` in tests/)")
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        self.plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )

    def tearDown(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None

    def _load(self):
        with open(self.path, "rb") as f:
            return ElfExecutable(f, platform=self.plat, user_base=0x100000)

    def _libc(self):
        return POSIXLibc(self.LIBC, self.plat, platforms.ABI.SYSTEMV)

    @staticmethod
    def _arena(libc):
        gd = libc.models["__tls_get_addr"]
        return gd.static_buffer_address + gd.module_arena_offset(RELOCATED_TLS_MODULE)

    @staticmethod
    def _arena_bytes(libc, size):
        # Through to_bytes(), not read_bytes(): the seed lands on top of the
        # zeroed static buffer the library already reserved, and only the
        # flattened image resolves the overlap the way apply() does.
        start = TlsImageSeedingTests._arena(libc) - libc.address
        return libc.to_bytes()[start : start + size]

    def test_image_lands_where_both_dialects_look_for_it(self):
        elf, libc = self._load(), self._libc()
        libc.link(elf)
        arena = self._arena(libc)
        self.assertEqual(
            libc.models["__tlsdesc_resolve"].tls_arena_address,
            arena,
            "the resolver reads somewhere the image was not seeded",
        )
        self.assertEqual(
            self._arena_bytes(libc, len(elf.tls_image)),
            elf.tls_image,
            "the initialization image is not in the arena",
        )

    def test_oversized_image_is_truncated_with_a_warning(self):
        # A module whose block is bigger than one arena cannot be served
        # whole. The part that fits must still be correct, and the shortfall
        # has to be said out loud: the thread-locals past the end read zero,
        # which looks exactly like an uninitialized one.
        elf, libc = self._load(), self._libc()
        libc.link(elf)
        capacity = libc.models["__tls_get_addr"].tls_image_capacity
        oversized = bytes(range(256)) * (capacity // 256 + 2)
        elf._tls_image = oversized
        elf._tls_size = len(oversized)

        with self.assertLogs("smallworld.state.models.library", "WARNING") as caught:
            libc._seed_tls_image(elf)
        self.assertTrue(
            any("TLS image" in line for line in caught.output), caught.output
        )
        self.assertEqual(self._arena_bytes(libc, capacity), oversized[:capacity])

    def test_missing_resolver_model_is_reported(self):
        # A library with no __tlsdesc_resolve model leaves every descriptor's
        # resolver word null, and the next thread-local access calls address
        # zero. Nothing else in such a run would mention TLS.
        elf, libc = self._load(), self._libc()
        del libc.models["__tlsdesc_resolve"]
        with self.assertLogs("smallworld.state.models.library", "WARNING") as caught:
            libc.link(elf)
        self.assertTrue(
            any("__tlsdesc_resolve" in line for line in caught.output), caught.output
        )
        for d in elf.relocator.tls_descriptors:
            self.assertEqual(int.from_bytes(elf.read_bytes(d, 8), "little"), 0)


class TlsUndefinedThreadLocalTests(unittest.TestCase):
    """A thread-local no loaded module defines must not become a call to zero.

    Relocations against undefined symbols are left for `link_elf`, which is
    right for data and function references. A descriptor's first word is a
    resolver called indirectly, so a null one jumps to address zero -- and an
    unrecorded descriptor could not be bound later either, so the image
    loaded clean and jumped to zero with no warning.
    """

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")
    BASE, LIBC, TCB, RET = 0x100000, 0x900000, 0x600000, 0x7FFF0000

    def setUp(self):
        path = os.path.join(self.HERE, "tlsref.gnu2.amd64.so")
        if not os.path.exists(path):
            self.skipTest(f"{path} not built (run `make amd64` in tests/)")
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None
        self.plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )
        self.path = path

    def tearDown(self):
        FileDescriptorManager._singletons.clear()
        ProcInfoManager._singleton = None

    def _load(self):
        # tlsref imports `shared` from tlsdef; loading it ALONE is the case
        # under test -- the definer is deliberately absent.
        with open(self.path, "rb") as f:
            return ElfExecutable(f, platform=self.plat, user_base=self.BASE)

    def _descriptor(self, elf, address):
        raw = elf.read_bytes(address, 16)
        return int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little")

    def test_descriptor_is_recorded_without_a_definer(self):
        elf = self._load()
        self.assertTrue(
            elf.relocator.tls_descriptors,
            "descriptor for an undefined thread-local was never recorded",
        )

    def test_resolver_is_bound_so_the_call_is_not_to_zero(self):
        elf = self._load()
        libc = POSIXLibc(self.LIBC, self.plat, platforms.ABI.SYSTEMV)
        libc.link(elf)
        model = libc.models["__tlsdesc_resolve"]
        for d in elf.relocator.tls_descriptors:
            resolver, _ = self._descriptor(elf, d)
            self.assertEqual(resolver, model._address)
            self.assertNotEqual(resolver, 0, "descriptor still calls address zero")

    def test_warns_naming_the_unresolved_thread_local(self):
        # Silence would be the worst outcome: the access is bounded but wrong,
        # and nothing else in the run says the word TLS.
        with self.assertLogs("smallworld.state.memory.elf.elf", "WARNING") as caught:
            self._load()
        self.assertTrue(
            any("shared" in line for line in caught.output),
            f"warning does not name the unresolved thread-local: {caught.output}",
        )

    def test_reaches_the_resolver_instead_of_faulting(self):
        # The point of all of the above: execute the descriptor call. Before,
        # this jumped to address 0.
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.plat)
        elf = self._load()
        libc = POSIXLibc(self.LIBC, self.plat, platforms.ABI.SYSTEMV)
        libc.link(elf)
        machine.add(elf)
        machine.add(libc)
        machine.add(cpu)
        stack = state.memory.stack.Stack.for_platform(self.plat, 0x7FF00000, 0x10000)
        stack.push_integer(self.RET, 8, "return address")
        machine.add(stack)
        machine.add(state.memory.Memory(self.TCB, 0x1000))
        fn = elf._syms_by_name["readshared"][0]
        cpu.rip.set(fn.value + fn.baseaddr)
        cpu.rsp.set(stack.get_pointer())
        cpu.fsbase.set(self.TCB)
        machine.add_exit_point(self.RET)
        emu = emulators.UnicornEmulator(self.plat)
        machine.emulate(emu)
        # The block offset is unknown, so the value is whatever the shared
        # slot holds (zero) -- but it RAN, which is the whole point.
        self.assertEqual(emu.read_register("eax"), 0)


class MachineApplyOrderTests(unittest.TestCase):
    """A Machine applies its CPUs before anything else.

    Machine is a StatefulSet, so member order is arbitrary and varies between
    processes; anything whose apply() reads a register used to see it or not
    depending on where the CPU landed. Insertion order cannot force the bad
    case, so this uses many probes -- without the guarantee, some land first.
    """

    PROBES = 50
    SENTINEL = 0x1234

    class _RegisterProbe(state.Stateful):
        """Records what a register held when this member was applied."""

        def __init__(self):
            self.seen = None

        def apply(self, emulator):
            self.seen = emulator.read_register("rax")

        def extract(self, emulator):
            pass

    def test_cpu_applies_before_other_members(self):
        plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )
        machine = state.Machine()
        probes = [self._RegisterProbe() for _ in range(self.PROBES)]
        for probe in probes:
            machine.add(probe)
        cpu = state.cpus.CPU.for_platform(plat)
        cpu.rax.set(self.SENTINEL)
        machine.add(cpu)

        machine.apply(emulators.UnicornEmulator(plat))

        late = sum(1 for p in probes if p.seen != self.SENTINEL)
        self.assertEqual(
            late,
            0,
            f"{late}/{self.PROBES} members were applied before the CPU, so a "
            f"member that reads a register sees a stale value",
        )


class TlsCrossModuleTests(unittest.TestCase):
    """A thread-local resolved from another module keeps its block offset.

    A TLS symbol's value is an offset within its DEFINER's block, so linking
    must carry it across unchanged. Rebasing it -- adding the definer's load
    address and subtracting the referencer's -- leaves the delta between the
    two images, which indexes nothing: thread-locals in modules loaded far
    apart collapse onto the same storage, and a definer loaded BELOW the
    referencer yields a negative offset.
    """

    HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc")
    OFFSET = 0x4  # `shared` sits after `pad` in the definer's block

    def _link(self, ref_base, def_base):
        ref_path = os.path.join(self.HERE, "tlsref.gnu2.amd64.so")
        def_path = os.path.join(self.HERE, "tlsdef.gnu2.amd64.so")
        for path in (ref_path, def_path):
            if not os.path.exists(path):
                self.skipTest(f"{path} not built (run `make amd64` in tests/)")
        plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )
        with open(ref_path, "rb") as f:
            ref = ElfExecutable(f, platform=plat, user_base=ref_base)
        with open(def_path, "rb") as f:
            dfn = ElfExecutable(f, platform=plat, user_base=def_base)
        ref.link_elf(dfn)
        self.assertTrue(ref.relocator.tls_descriptors, "no descriptor to check")
        return [
            int.from_bytes(ref.read_bytes(d, 16)[8:], "little")
            for d in ref.relocator.tls_descriptors
        ]

    def test_offset_survives_a_definer_loaded_above(self):
        for argument in self._link(0x100000, 0x800000):
            self.assertEqual(argument, self.OFFSET)

    def test_offset_survives_a_definer_loaded_below(self):
        # The order that used to produce a negative offset.
        for argument in self._link(0x800000, 0x100000):
            self.assertEqual(argument, self.OFFSET)

    def test_offset_does_not_depend_on_the_gap_between_modules(self):
        near = self._link(0x100000, 0x108000)
        far = self._link(0x100000, 0x900000)
        self.assertEqual(near, far)


class TlsEndToEndTests(unittest.TestCase):
    """Emulate a real thread-local access and check the VALUE, not addresses.

    `bump(n)` does `first += n; return first + second` over `first = 7,
    second = 11`, so n + 18 requires the whole chain: the image loads, the
    resolver hands out storage, the thread pointer resolves, and the storage
    was seeded from PT_TLS. Zeroed storage silently returns n, which is what
    this used to do. Run for both dialects, which reach thread-locals by
    entirely different routes.
    """

    BASE, LIBC, TCB, RET = 0x100000, 0x900000, 0x600000, 0x7FFF0000

    def _run(self, name):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tlsdesc", name)
        if not os.path.exists(path):
            self.skipTest(f"{path} not built (run `make amd64` in tests/)")
        plat = platforms.Platform(
            architecture=platforms.Architecture.X86_64,
            byteorder=platforms.Byteorder.LITTLE,
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(plat)
        with open(path, "rb") as f:
            elf = ElfExecutable(f, platform=plat, user_base=self.BASE)
        libc = POSIXLibc(self.LIBC, plat, platforms.ABI.SYSTEMV)
        libc.link(elf)
        machine.add(elf)
        machine.add(libc)
        machine.add(cpu)

        stack = state.memory.stack.Stack.for_platform(plat, 0x7FF00000, 0x10000)
        stack.push_integer(self.RET, 8, "return address")
        machine.add(stack)
        # Standing in for the TCB glibc would allocate. Left zeroed on purpose:
        # the model is responsible for making the self-pointer consistent.
        machine.add(state.memory.Memory(self.TCB, 0x1000))

        bump = elf._syms_by_name["bump"][0]
        cpu.rip.set(bump.value + bump.baseaddr)
        cpu.rsp.set(stack.get_pointer())
        cpu.edi.set(5)
        cpu.fsbase.set(self.TCB)
        machine.add_exit_point(self.RET)

        emu = emulators.UnicornEmulator(plat)
        machine.emulate(emu)
        return emu.read_register("eax")

    def test_gnu2_dialect_reads_its_initializers(self):
        self.assertEqual(self._run("tlsdesc.gnu2.amd64.so"), 23)

    def test_gnu_dialect_reads_its_initializers(self):
        self.assertEqual(self._run("tlsdesc.gnu.amd64.so"), 23)

    def test_gnu2_object_file_reads_its_initializers(self):
        # Same source, never linked: the descriptors are synthesized and the
        # TLS image comes from the .tdata section rather than a PT_TLS header,
        # so agreeing with the shared object is the whole point.
        self.assertEqual(self._run("tlsdesc.gnu2.amd64.o"), 23)

    def test_uninitialized_thread_locals_keep_the_initialized_one(self):
        # tlsbss's bump(n) is `wide += n; return (int)wide + lead` over
        # lead = 3 and an UNINITIALIZED wide, so 8 needs the .tbss half of
        # the block to be reachable and zero while .tdata is still seeded.
        self.assertEqual(self._run("tlsbss.gnu2.amd64.so"), 8)

    def test_uninitialized_thread_locals_in_an_object_file(self):
        # The same, with .tbss laid out by the loader rather than a linker.
        self.assertEqual(self._run("tlsbss.gnu2.amd64.o"), 8)


class TlsDescResolveModelTests(ModelTestCase):
    """c99/stdlib.py TlsDescResolve: the gnu2 TLS-descriptor resolver.

    Unlike __tls_get_addr it returns a THREAD-POINTER-RELATIVE offset, because
    the caller finishes the access with %fs:(%rax); the tests check the offset
    lands back inside the arena for both a zero and a non-zero thread pointer.
    """

    DESC = 0x4000
    ARENA = 0x60000

    def setUp(self):
        super().setUp()
        self.emu.map_memory(self.DESC, 0x100)
        self.model = self.lookup("__tlsdesc_resolve")
        # The library normally assigns this from __tls_get_addr's pool; the
        # model owns no storage of its own.
        self.ARENA_SIZE = TlsGetAddr.TLS_ARENA_SIZE
        self.model.tls_arena_address = self.ARENA
        self.model.tls_arena_size = self.ARENA_SIZE

    def _resolve(self, argument, thread_pointer=0):
        """Call the resolver the way gnu2 code does: descriptor in %rax."""
        self.emu.write_memory(
            self.DESC,
            (0).to_bytes(8, "little") + argument.to_bytes(8, "little"),
        )
        self.emu.write_register("rax", self.DESC)
        self.emu.write_register("fsbase", thread_pointer)
        self.model.model(self.emu)
        return self.emu.read_register("rax")

    def test_requires_shared_arena(self):
        self.model.tls_arena_address = None
        with self.assertRaises(exceptions.ConfigurationError):
            self._resolve(0)

    def test_offset_lands_in_the_arena(self):
        # With no thread pointer set the offset IS the address.
        offset = self._resolve(0x10)
        self.assertTrue(self.ARENA <= offset < self.ARENA + self.ARENA_SIZE)

    def test_offset_is_thread_pointer_relative(self):
        # The real layout puts the thread pointer above the block, so the
        # offset is negative and wraps; the caller's add wraps it back.
        tp = self.ARENA + 0x50000
        offset = self._resolve(0x10, thread_pointer=tp)
        self.assertEqual((tp + offset) & ((1 << 64) - 1), self._resolve(0x10))

    def test_stable_and_distinct_storage(self):
        first = self._resolve(0x10)
        self.assertEqual(self._resolve(0x10), first)
        self.assertNotEqual(self._resolve(0x20), first)

    def test_negative_offset_does_not_alias_a_real_one(self):
        # An addend like `x - 8` yields a negative block offset, which the
        # relocator packs as a huge unsigned word. Folding that into the arena
        # the obvious way put it on top of the legitimate offset 0xff8 -- two
        # different thread-locals sharing storage, silently.
        negative = self._resolve((1 << 64) - 8)
        self.assertNotEqual(negative, self._resolve(0xFF8))
        self.assertNotEqual(negative, self._resolve(0x8))

    def test_negative_offsets_are_stable_and_distinct(self):
        first = self._resolve((1 << 64) - 8)
        self.assertEqual(self._resolve((1 << 64) - 8), first)
        self.assertNotEqual(self._resolve((1 << 64) - 16), first)

    def test_negative_offset_stays_bounded(self):
        for raw in ((1 << 64) - 8, (1 << 64) - 0x100000, 1 << 63):
            offset = self._resolve(raw)
            self.assertTrue(
                self.ARENA <= offset < self.ARENA + self.ARENA_SIZE, hex(raw)
            )

    def test_garbage_argument_stays_bounded(self):
        # A descriptor holding nonsense must not send the access out of the
        # pool; that is the whole point of indexing rather than allocating.
        offset = self._resolve(0xDEADBEEFDEADBEEF)
        self.assertTrue(self.ARENA <= offset < self.ARENA + self.ARENA_SIZE)

    def test_requires_platform_registers(self):
        # The descriptor ABI names its registers per architecture. A platform
        # for which they were never filled in has to say so, rather than
        # reading a register called "" and returning nonsense.
        self.model.descriptor_register = ""
        with self.assertRaises(exceptions.ConfigurationError):
            self._resolve(0x10)

    def test_degrades_when_the_backend_has_no_thread_pointer(self):
        # ghidra and triton do not model segment bases, so asking for fsbase
        # raises. That must degrade to handing back the arena address -- what
        # every backend does when nothing has set a thread pointer -- rather
        # than propagating out of a thread-local read.
        real = self.emu.read_register

        def read_register(name):
            if name == "fsbase":
                raise exceptions.UnsupportedRegisterError("no segment bases")
            return real(name)

        self.emu.read_register = read_register  # type: ignore[method-assign]
        self.emu.write_memory(
            self.DESC, (0).to_bytes(8, "little") + (0x10).to_bytes(8, "little")
        )
        self.emu.write_register("rax", self.DESC)
        self.model.model(self.emu)
        self.assertEqual(self.emu.read_register("rax"), self.ARENA + 0x10)


class TlsDescResolveApplyTests(ModelTestCase):
    """The resolver installs the TCB self-pointer at apply time, not call time.

    gcc completes a descriptor call either by adding %fs directly or by adding
    the word AT %fs:0, and hoists the load of that word above the call. glibc's
    TCB starts with a self-pointer, which is what makes the two forms agree;
    writing one during the call would already be too late.

    Needs a real emulator: the mock one cannot hook functions, which
    Model.apply insists on.
    """

    TCB = 0x600000

    def test_apply_installs_the_tcb_self_pointer(self):
        model = self.lookup("__tlsdesc_resolve")
        emu = emulators.UnicornEmulator(MODELS_AMD64)
        emu.write_register("fsbase", self.TCB)

        model.apply(emu)

        # apply() maps the word itself: a harness that maps its own TCB may
        # not have been applied yet.
        self.assertEqual(
            int.from_bytes(emu.read_memory(self.TCB, 8), "little"), self.TCB
        )

    def test_apply_tolerates_a_backend_with_no_thread_pointer(self):
        # Best effort: a backend that cannot report a thread pointer gets no
        # self-pointer, but applying the model must still succeed.
        model = self.lookup("__tlsdesc_resolve")
        emu = emulators.UnicornEmulator(MODELS_AMD64)
        real = emu.read_register

        def read_register(name):
            if name == "fsbase":
                raise exceptions.UnsupportedRegisterError("no segment bases")
            return real(name)

        emu.read_register = read_register  # type: ignore[method-assign]
        model.apply(emu)


class ErrnoLocationModelTests(ModelTestCase):
    """posix/unistd.py ErrnoLocation: returns its static buffer address."""

    def test_returns_static_buffer_address(self):
        model = self.lookup("__errno_location")
        self.assertEqual(model.static_space_required, 8)
        model.static_buffer_address = 0x5100
        ret = self.call(model)
        self.assertEqual(ret, 0x5100)


class ScanfScansetTests(ModelTestCase):
    """c99/fmt_scan.py handle_constrained: non-negated scansets work."""

    SRC = 0x3000
    FMT = 0x3100
    OUT = 0x3200

    def test_sscanf_non_negated_scanset(self):
        self.map_bytes(self.SRC, b"abcd\0")
        self.map_bytes(self.FMT, b"%[abc]\0")
        self.emu.map_memory(self.OUT, 16)

        model = self.lookup("sscanf")
        ret = self.call(model, self.SRC, self.FMT, self.OUT)
        self.assertEqual(ret, 1)
        self.assertEqual(self.emu.read_memory(self.OUT, 4), b"abc\0")

    def test_sscanf_negated_scanset(self):
        self.map_bytes(self.SRC, b"xyzc\0")
        self.map_bytes(self.FMT, b"%[^abc]\0")
        self.emu.map_memory(self.OUT, 16)

        model = self.lookup("sscanf")
        ret = self.call(model, self.SRC, self.FMT, self.OUT)
        self.assertEqual(ret, 1)
        self.assertEqual(self.emu.read_memory(self.OUT, 4), b"xyz\0")


class C99LibcConstructionTests(ModelTestCase):
    """c99/libc.py + library.py: unbound names skipped, region sized right."""

    LIB_ADDR = 0x100000

    def test_aarch64_construction_skips_unbound_models(self):
        # __tls_get_addr is only bound on amd64; the aarch64 library must
        # still construct, simply omitting the unbound model.
        lib = C99Libc(self.LIB_ADDR, MODELS_AARCH64, MODELS_SYSV)
        self.assertNotIn("__tls_get_addr", lib.models)
        self.assertIn("malloc", lib.models)

    def test_amd64_construction_includes_tls_get_addr(self):
        lib = C99Libc(self.LIB_ADDR, MODELS_AMD64, MODELS_SYSV)
        self.assertIn("__tls_get_addr", lib.models)

    def test_static_buffers_fit_within_region(self):
        lib = C99Libc(self.LIB_ADDR, MODELS_AMD64, MODELS_SYSV)
        region_end = lib.address + lib.get_capacity()
        checked = 0
        for model in lib.models.values():
            if model.static_space_required > 0:
                self.assertIsNotNone(model.static_buffer_address)
                self.assertLessEqual(
                    model.static_buffer_address + model.static_space_required,
                    region_end,
                    f"static buffer of {model.name} overflows the region",
                )
                checked += 1
        self.assertGreater(checked, 0)


class SwabModelTests(ModelTestCase):
    """posix/unistd.py Swab: bulk byte-pair swapping."""

    SRC = 0x2000
    DST = 0x2100

    def setUp(self):
        super().setUp()
        self.map_bytes(self.SRC, b"abcdef\xee\xee")
        self.model = self.lookup("swab")

    def _reset_dst(self):
        self.map_bytes(self.DST, b"\xcc" * 8)

    def test_swab_even_size(self):
        self._reset_dst()
        self.call(self.model, self.SRC, self.DST, 4)
        self.assertEqual(self.emu.read_memory(self.DST, 8), b"badc" + b"\xcc" * 4)

    def test_swab_odd_size_touches_rounded_up_range(self):
        self._reset_dst()
        self.call(self.model, self.SRC, self.DST, 5)
        self.assertEqual(self.emu.read_memory(self.DST, 8), b"badcfe" + b"\xcc" * 2)

    def test_swab_size_zero_writes_nothing(self):
        self._reset_dst()
        self.call(self.model, self.SRC, self.DST, 0)
        self.assertEqual(self.emu.read_memory(self.DST, 8), b"\xcc" * 8)

    def test_swab_negative_size_writes_nothing(self):
        self._reset_dst()
        self.call(self.model, self.SRC, self.DST, (1 << 64) - 3)
        self.assertEqual(self.emu.read_memory(self.DST, 8), b"\xcc" * 8)


class _ModelsRecvSocket(SocketIO):
    """SocketIO with a canned datagram and peer for recvfrom tests."""

    def __init__(self, data: bytes, peer: SockaddrIn):
        super().__init__("Socket", 2, 1, 0, True)
        self._data = data
        self._peer = peer

    def on_recv(self, peek):
        return (self._data, self._peer)


class RecvfromModelTests(ModelTestCase):
    """posix/sys/socket.py Recvfrom: writes the length to addrlen."""

    BUF = 0x2000
    ADDR = 0x2100
    ADDRLEN = 0x2200

    def test_recvfrom_writes_addr_and_addrlen_separately(self):
        model = self.lookup("recvfrom")
        peer = SockaddrIn(0x7F000001, 5555)
        model._fdmgr._fds[5] = _ModelsRecvSocket(b"ping", peer)

        self.emu.map_memory(self.BUF, 16)
        self.emu.map_memory(self.ADDR, 16)
        self.emu.map_memory(self.ADDRLEN, 4)

        ret = self.call(model, 5, self.BUF, 16, 0, self.ADDR, self.ADDRLEN)
        self.assertEqual(ret, 4)
        self.assertEqual(self.emu.read_memory(self.BUF, 4), b"ping")
        # The sockaddr goes to addr...
        self.assertEqual(self.emu.read_memory(self.ADDR, 16), peer.to_bytes("little"))
        # ...and its LENGTH goes to addrlen, not on top of addr.
        self.assertEqual(
            self.emu.read_memory(self.ADDRLEN, 4), (16).to_bytes(4, "little")
        )


def _make_symbol(value: int, baseaddr: int) -> ElfSymbol:
    return ElfSymbol(
        idx=0,
        dynamic=False,
        name="test_symbol",
        type=0,
        bind=0,
        visibility=0,
        shndx=1,
        defined=True,
        value=value,
        size=0,
        baseaddr=baseaddr,
    )


class _FakeElf:
    def __init__(self, address: int = 0, processor_flags: int = 0):
        self.address = address
        self.processor_flags = processor_flags


class AMD64StackInitTests(unittest.TestCase):
    def test_argv_pointers_are_absolute_addresses(self):
        # Each argv[i] pointer on the stack must be the absolute address
        # of the pushed string, not its stack-relative offset.
        argv = [b"foo\0", b"barbaz\0"]
        s = AMD64Stack.initialize_stack(argv, 0x71000000, 0x1000)

        strings = {}
        pointers = {}
        for offset, value in s.items():
            label = value.get_label()
            for i, arg in enumerate(argv):
                if label == f"argv[{i}]":
                    strings[i] = s.address + offset
                elif label == f"pointer to argv[{i}]":
                    pointers[i] = int.from_bytes(value.to_bytes(), "little")

        self.assertEqual(len(strings), len(argv))
        self.assertEqual(len(pointers), len(argv))
        for i in range(len(argv)):
            self.assertEqual(pointers[i], strings[i])
            data = s.to_bytes()
            start = strings[i] - s.address
            self.assertEqual(data[start : start + len(argv[i])], argv[i])

    def test_no_extra_padding_when_already_aligned(self):
        # If argc/argv content is already 16-byte aligned, no padding
        # bytes should be inserted (the old formula inserted 16).
        argv = [b"aaaaaaa\0", b"bbbbbbb\0"]  # 16 string bytes
        s = AMD64Stack.initialize_stack(argv, 0x71000000, 0x1000)
        # strings (16) + padding (0) + NULL (8) + 2 pointers (16) + argc (8)
        self.assertEqual(s.get_pointer(), 0x71000000 + 0x1000 - 48)
        self.assertEqual(s.get_pointer() % 16, 0)

    def test_stack_pointer_is_aligned_with_padding(self):
        argv = [b"foo\0", b"barbaz\0"]  # 11 string bytes
        s = AMD64Stack.initialize_stack(argv, 0x71000000, 0x1000)
        self.assertEqual(s.get_pointer() % 16, 0)


class StackRegionCorrectnessTests(unittest.TestCase):
    """state/memory/stack correctness fixes (SW-179/180/181/182)."""

    def test_descending_push_returns_absolute_stack_pointer(self):
        # SW-182: push (and the push_* helpers) return the stack pointer after
        # the push -- the absolute address of the value -- per the base
        # Stack.push contract, not the region-relative offset.
        s = AMD64Stack(0x2000, 0x1000)  # stack_pointer starts at 0x3000
        ret = s.push_integer(0xAABBCCDD, size=8, label="x")
        self.assertEqual(ret, s.get_pointer())  # absolute SP
        self.assertEqual(ret, 0x3000 - 8)  # not the region offset (0xFF8)

    def test_initialize_stack_aligns_argc_over_misaligned_region(self):
        # SW-179: argc must be 16-aligned even when the region top is not. The
        # old formula aligned only relative to the region top, so a top of
        # 0x71001008 (8 mod 16) left argc misaligned.
        argv = [b"foo\0", b"barbaz\0"]
        s = AMD64Stack.initialize_stack(argv, 0x71000008, 0x1000)
        self.assertEqual(s.get_pointer() % 16, 0)

    def test_loongarch_stack_inherits_get_pointer(self):
        # SW-180: the redundant, divergent get_pointer override is gone; the
        # stack reports the maintained stack_pointer like every other subclass.
        self.assertNotIn("get_pointer", LoongArchStack.__dict__)
        s = LoongArch64Stack(0x2000, 0x1000)
        s.push_integer(0x1122, size=4, label="x")
        self.assertEqual(s.get_pointer(), s.stack_pointer)

    def test_unimplemented_stack_messages_name_right_arch(self):
        # SW-181: the NotImplementedError messages named unrelated arches.
        for cls, arch in (
            (M68KStack, "M68K"),
            (MSP430Stack, "MSP430"),
            (RISCV32Stack, "RISCV32"),
            (RISCV64Stack, "RISCV64"),
            (LoongArchStack, "LoongArch"),
        ):
            with self.assertRaisesRegex(NotImplementedError, arch):
                cls.initialize_stack([])


class AMD64TlsDescRelocatorTests(unittest.TestCase):
    """R_X86_64_TLSDESC writes a descriptor instead of refusing to load.

    Refusing cost every function in the image, not just the ones using a
    thread-local: one unresolvable relocation made the whole ELF unloadable.
    """

    def _rela(self, value, addend):
        return ElfRela(
            is_rela=True,
            offset=0x2000,
            type=36,  # R_X86_64_TLSDESC
            symbol=_make_symbol(value=value, baseaddr=0x400000),
            addend=addend,
        )

    def test_writes_descriptor_and_records_it(self):
        relocator = AMD64ElfRelocator()
        elf = _FakeElf()
        val = relocator._compute_value(self._rela(0, 0x10), elf)
        self.assertEqual(len(val), 16, "descriptor is two words")
        resolver = int.from_bytes(val[:8], "little")
        argument = int.from_bytes(val[8:], "little")
        # Resolver is left null; Library.link binds it once a model exists.
        self.assertEqual(resolver, 0)
        self.assertEqual(argument, 0x10)
        self.assertEqual(
            relocator.tls_descriptors,
            [0x2000],
            "descriptor must be recorded for binding",
        )

    def test_writes_the_bound_resolver_when_one_exists(self):
        # Relocation is not one-shot: update_symbol_value re-runs it for every
        # rela of a symbol. Hardcoding a null resolver here would silently
        # unbind descriptors that the model library had already bound.
        relocator = AMD64ElfRelocator()
        elf = _FakeElf()
        relocator.bind_tls_descriptor_resolver(elf, 0x900144)
        val = relocator._compute_value(self._rela(0, 0x10), elf)
        self.assertEqual(int.from_bytes(val[:8], "little"), 0x900144)

    def test_argument_is_block_relative_not_rebased(self):
        # A TLS symbol's st_value is an offset within the TLS block. Rebasing
        # it by the load address turns adjacent thread-locals into addresses
        # and loses the distinction the resolver indexes on.
        relocator = AMD64ElfRelocator()
        val = relocator._compute_value(self._rela(0x8, 0x4), _FakeElf())
        self.assertEqual(int.from_bytes(val[8:], "little"), 0xC)


class RISCVElfRelocatorTests(unittest.TestCase):
    """RiscV's dynamic relocations, at both widths: TLS module and offset
    relocations are resolved as AMD64's are, and COPY and TPREL, which need
    context the relocator lacks, are refused by name."""

    CASES = (
        # relocator, width, DTPMOD, DTPREL, TPREL
        (RISCV32ElfRelocator, 4, 6, 8, 10),
        (RISCV64ElfRelocator, 8, 7, 9, 11),
    )

    def _value(self, relocator, type_, value=0x20, addend=4):
        rela = ElfRela(
            is_rela=True,
            offset=0x2000,
            type=type_,
            symbol=_make_symbol(value=value, baseaddr=0x400000),
            addend=addend,
        )
        return relocator._compute_value(rela, _FakeElf())

    def test_tls_module_and_offset(self):
        for cls, width, dtpmod, dtprel, _ in self.CASES:
            with self.subTest(cls=cls.__name__):
                self.assertEqual(
                    self._value(cls(), dtpmod), (1).to_bytes(width, "little")
                )
                # Block-relative: the load base is not added.
                self.assertEqual(
                    self._value(cls(), dtprel), (0x24).to_bytes(width, "little")
                )

    def test_absolute_and_relative(self):
        # R_RISCV_32/64 write S + B + A; R_RISCV_RELATIVE writes the image's
        # load address + A.
        for cls, width, _, _, _ in self.CASES:
            with self.subTest(cls=cls.__name__):
                absolute = 1 if width == 4 else 2
                self.assertEqual(
                    self._value(cls(), absolute), (0x400024).to_bytes(width, "little")
                )
                elf = _FakeElf(address=0x800000)
                rela = ElfRela(
                    is_rela=True,
                    offset=0x2000,
                    type=3,
                    symbol=_make_symbol(value=0, baseaddr=0),
                    addend=0x10,
                )
                self.assertEqual(
                    cls()._compute_value(rela, elf),
                    (0x800010).to_bytes(width, "little"),
                )

    def test_copy_and_tprel_are_refused_by_name(self):
        for cls, _, _, _, tprel in self.CASES:
            for type_, detail in ((4, "copied symbol"), (tprel, "thread-pointer")):
                with self.subTest(cls=cls.__name__, type=type_):
                    with self.assertRaisesRegex(exceptions.ConfigurationError, detail):
                        self._value(cls(), type_)


class ElfRelocatorSignedAddendMaskingTests(unittest.TestCase):
    """RELA addends are signed, so S + B + A can be negative or overflow.

    ``int.to_bytes`` raises ``OverflowError`` on a negative or too-wide int,
    so every relocator must reduce the sum modulo its output width -- exactly
    as the hardware does when it stores the field -- before packing. Prior to
    the fix these paths handed a raw (negative) int straight to ``to_bytes``
    and aborted the load of any image with a negative addend.

    Each case uses ``S + B == 0`` and ``A == -0x1234`` so the result is
    ``-0x1234`` mod 2**width. Distinct low bytes pin down width and byteorder
    as well as the masking itself.
    """

    ADDEND = -0x1234
    #: -0x1234 masked to 32/64 bits, packed big/little.
    BE32 = b"\xff\xff\xed\xcc"
    LE32 = b"\xcc\xed\xff\xff"
    BE64 = b"\xff\xff\xff\xff\xff\xff\xed\xcc"
    LE64 = b"\xcc\xed\xff\xff\xff\xff\xff\xff"

    def _value(self, relocator, type_, processor_flags=0):
        rela = ElfRela(
            is_rela=True,
            offset=0x2000,
            type=type_,
            symbol=_make_symbol(value=0, baseaddr=0),
            addend=self.ADDEND,
        )
        return relocator._compute_value(rela, _FakeElf(processor_flags=processor_flags))

    def test_ppc64_elfv2_r_ppc64_jmp_slot(self):
        # R_PPC64_JMP_SLOT == 21; ELFv2 (e_flags 2) has no function descriptors.
        self.assertEqual(
            self._value(PowerPC64ElfRelocator(), 21, processor_flags=2), self.BE64
        )

    def test_ppc64_elfv1_r_ppc64_jmp_slot_is_refused(self):
        # ELFv1 (e_flags 1, or 0 for unspecified) needs a function descriptor.
        for flags in (0, 1):
            with self.subTest(processor_flags=flags):
                with self.assertRaises(NotImplementedError):
                    self._value(PowerPC64ElfRelocator(), 21, processor_flags=flags)

    def test_m68k_r_68k_32(self):
        # R_68K_32 == 1
        self.assertEqual(self._value(M68KElfRelocator(), 1), self.BE32)

    def test_loongarch32_r_larch_32(self):
        # R_LARCH_32 == 1
        self.assertEqual(self._value(LoongArch32ElfRelocator(), 1), self.LE32)

    def test_loongarch64_r_larch_64(self):
        # R_LARCH_64 == 2
        self.assertEqual(self._value(LoongArch64ElfRelocator(), 2), self.LE64)

    def test_riscv32_r_riscv_32(self):
        # R_RISCV_32 == 1
        self.assertEqual(self._value(RISCV32ElfRelocator(), 1), self.LE32)

    def test_riscv64_r_riscv_64(self):
        # R_RISCV_64 == 2
        self.assertEqual(self._value(RISCV64ElfRelocator(), 2), self.LE64)

    def test_mips32_r_mips_32(self):
        # R_MIPS_32 == 2, big-endian 32-bit
        self.assertEqual(
            self._value(
                ElfRelocator.for_platform(
                    platforms.Platform(
                        platforms.Architecture.MIPS32, platforms.Byteorder.BIG
                    )
                ),
                2,
            ),
            self.BE32,
        )

    def test_mips64_r_mips_64(self):
        # R_MIPS_64 == 18, big-endian 64-bit
        self.assertEqual(
            self._value(
                ElfRelocator.for_platform(
                    platforms.Platform(
                        platforms.Architecture.MIPS64, platforms.Byteorder.BIG
                    )
                ),
                18,
            ),
            self.BE64,
        )

    def test_mips64el_r_mips_64(self):
        # R_MIPS_64 == 18, little-endian 64-bit
        self.assertEqual(
            self._value(
                ElfRelocator.for_platform(
                    platforms.Platform(
                        platforms.Architecture.MIPS64, platforms.Byteorder.LITTLE
                    )
                ),
                18,
            ),
            self.LE64,
        )

    def test_powerpc_r_ppc_abs32(self):
        # R_PPC_ABS32 == 1
        self.assertEqual(self._value(PowerPCElfRelocator(), 1), self.BE32)

    def test_powerpc_vle_r_ppc_abs32(self):
        # R_PPC_ABS32 == 1; VLE uses the standard data relocations.
        self.assertEqual(self._value(PowerPCVLEElfRelocator(), 1), self.BE32)

    def test_powerpc_vle_code_relocation_refused(self):
        # R_PPC_VLE_REL24 == 218
        with self.assertRaisesRegex(
            exceptions.ConfigurationError, "VLE code relocations"
        ):
            self._value(PowerPCVLEElfRelocator(), 218)

    def test_powerpc64_r_ppc64_addr64(self):
        # R_PPC64_ADDR64 == 38
        self.assertEqual(self._value(PowerPC64ElfRelocator(), 38), self.BE64)


class PowerPC64ObjectRelocationTests(unittest.TestCase):
    """The relocations a PowerPC64 relocatable object needs, from the
    `static_rela` scenario: TOC-relative and PC-relative 16-bit fields, and
    the 24-bit displacement of `bl`."""

    P = 0x400000

    class _Elf:
        def __init__(self, existing: bytes, processor_flags=2):
            self.address = 0x400000
            self.processor_flags = processor_flags
            self._existing = existing

        def read_int(self, address, size, byteorder):
            return int.from_bytes(self._existing[:size], "big")

    def _value(
        self,
        type_,
        symval,
        existing=b"\0\0\0\0",
        toc_base=0x418000,
        other=0,
        processor_flags=2,
    ):
        symbol = _make_symbol(value=symval, baseaddr=0)
        symbol.other = other
        rela = ElfRela(
            is_rela=True,
            offset=self.P,
            type=type_,
            symbol=symbol,
            addend=0,
        )
        relocator = PowerPC64ElfRelocator()
        relocator.toc_base = toc_base
        return relocator._compute_value(rela, self._Elf(existing, processor_flags))

    def test_rel16_halves(self):
        # S - P = 0x18000: lo is 0x8000, which `addi` sign-extends to
        # -0x8000, so ha rounds the high half up to 2 where hi says 1.
        symval = self.P + 0x18000
        self.assertEqual(self._value(250, symval), b"\x80\x00")  # REL16_LO
        self.assertEqual(self._value(251, symval), b"\x00\x01")  # REL16_HI
        self.assertEqual(self._value(252, symval), b"\x00\x02")  # REL16_HA

    def test_toc16_is_relative_to_the_toc_base(self):
        # TOC16_HA/LO of TOC - 0x10: ha 0, lo 0xFFF0.
        self.assertEqual(self._value(50, 0x418000 - 0x10), b"\x00\x00")
        self.assertEqual(self._value(48, 0x418000 - 0x10), b"\xff\xf0")

    def test_toc16_lo_ds_keeps_the_opcode_bits(self):
        # `lwa` is DS-form with XO = 2 in the field's low two bits.
        self.assertEqual(
            self._value(64, 0x418000 + 0x8008, existing=b"\x00\x02"), b"\x80\x0a"
        )

    def test_toc16_overflow_is_refused(self):
        with self.assertRaises(exceptions.ConfigurationError):
            self._value(47, 0x418000 + 0x8000)

    def test_toc16_without_a_toc_base_is_refused(self):
        with self.assertRaises(exceptions.ConfigurationError):
            self._value(48, 0x418000, toc_base=None)

    def test_rel24_fills_the_branch_displacement(self):
        # `bl` (0x48000001) back to 0x10000 from P.
        self.assertEqual(
            self._value(10, 0x10000, existing=b"\x48\x00\x00\x01"),
            ((0x48000001 | ((0x10000 - self.P) & 0x03FFFFFC))).to_bytes(4, "big"),
        )

    def test_rel24_out_of_range_is_refused(self):
        with self.assertRaises(exceptions.ConfigurationError):
            self._value(10, self.P + (1 << 25), existing=b"\x48\x00\x00\x01")

    def test_rel24_enters_an_elfv2_callee_at_its_local_entry(self):
        # st_other 0x60 encodes a local entry 8 bytes in, past the two
        # instructions that set r2 from r12; GNU ld branches there too.
        bl = b"\x48\x00\x00\x01"
        for other, offset in ((0x00, 0), (0x20, 0), (0x40, 4), (0x60, 8), (0x80, 16)):
            with self.subTest(other=other):
                self.assertEqual(
                    self._value(10, 0x10000, existing=bl, other=other),
                    (0x48000001 | ((0x10000 + offset - self.P) & 0x03FFFFFC)).to_bytes(
                        4, "big"
                    ),
                )

    def test_rel24_ignores_st_other_under_elfv1(self):
        # ELFv1 has no local entry points.
        self.assertEqual(
            self._value(
                10, 0x10000, existing=b"\x48\x00\x00\x01", other=0x60, processor_flags=1
            ),
            ((0x48000001 | ((0x10000 - self.P) & 0x03FFFFFC))).to_bytes(4, "big"),
        )


class ElfRelocatorPlatformTests(unittest.TestCase):
    """A relocator may cover several platforms; for_platform hands it the one
    it was selected for."""

    def platform(self, architecture, byteorder):
        return platforms.Platform(architecture, byteorder)

    def test_family_relocator_gets_its_platform(self):
        for architecture, byteorder in (
            (platforms.Architecture.SUPERH_SH1, platforms.Byteorder.BIG),
            (platforms.Architecture.SUPERH_SH4, platforms.Byteorder.LITTLE),
            (platforms.Architecture.MIPS64, platforms.Byteorder.LITTLE),
        ):
            platform = self.platform(architecture, byteorder)
            with self.subTest(platform=platform):
                relocator = ElfRelocator.for_platform(platform)
                self.assertEqual(relocator.platform, platform)
                self.assertEqual(relocator.arch, architecture)
                self.assertEqual(relocator.byteorder, byteorder)

    def test_single_platform_relocator_needs_no_platform(self):
        relocator = M68KElfRelocator()
        self.assertEqual(
            relocator.platform,
            self.platform(platforms.Architecture.M68K, platforms.Byteorder.BIG),
        )

    def test_family_relocator_needs_a_platform(self):
        relocator_class = type(
            ElfRelocator.for_platform(
                self.platform(platforms.Architecture.MIPS32, platforms.Byteorder.BIG)
            )
        )
        self.assertRaises(ValueError, relocator_class)
        self.assertRaises(
            ValueError,
            relocator_class,
            self.platform(platforms.Architecture.M68K, platforms.Byteorder.BIG),
        )


POWERPC32_PLATFORM = platforms.Platform(
    platforms.Architecture.POWERPC32, platforms.Byteorder.BIG
)
POWERPC32_VLE_PLATFORM = platforms.Platform(
    platforms.Architecture.POWERPC32_VLE, platforms.Byteorder.BIG
)


def _build_ppc32_executable(
    section_flags: typing.Optional[int], segment_flags: int
) -> bytes:
    """Build a minimal big-endian ELF32 PowerPC executable.

    It has one PT_LOAD with `segment_flags` and, unless `section_flags` is
    None, a `.text` section with those flags and a `.shstrtab`.
    """
    base = 0x10000
    text_offset = 0x100
    text = bytes.fromhex("44004400")  # se_nop; se_nop
    shstrtab = b"\0.text\0.shstrtab\0"
    shstrtab_offset = text_offset + len(text)
    shoff = (shstrtab_offset + len(shstrtab) + 3) & ~3

    if section_flags is None:
        shdrs = b""
        shnum = shstrndx = 0
        shoff = 0
    else:
        SHT_PROGBITS, SHT_STRTAB = 1, 3

        def shdr(name, typ, flags, addr, offset, size):
            return struct.pack(
                ">IIIIIIIIII", name, typ, flags, addr, offset, size, 0, 0, 1, 0
            )

        shdrs = b"".join(
            [
                shdr(0, 0, 0, 0, 0, 0),
                shdr(
                    1,
                    SHT_PROGBITS,
                    section_flags,
                    base + text_offset,
                    text_offset,
                    len(text),
                ),
                shdr(7, SHT_STRTAB, 0, 0, shstrtab_offset, len(shstrtab)),
            ]
        )
        shnum, shstrndx = 3, 2

    ident = b"\x7fELF" + bytes([1, 2, 1]) + bytes(9)
    ehdr = ident + struct.pack(
        ">HHIIIIIHHHHHH",
        2,  # ET_EXEC
        20,  # EM_PPC
        1,
        base + text_offset,
        52,  # e_phoff
        shoff,
        0,
        52,
        32,
        1,
        40,
        shnum,
        shstrndx,
    )
    end = text_offset + len(text)
    phdr = struct.pack(">IIIIIIII", 1, 0, base, base, end, end, segment_flags, 4)
    image = bytearray(ehdr + phdr)
    image += bytes(text_offset - len(image)) + text + shstrtab
    if shdrs:
        image += bytes(shoff - len(image)) + shdrs
    return bytes(image)


class PowerPCVLEElfDetectionTests(unittest.TestCase):
    """The ELF header doesn't distinguish VLE; the loader reads the VLE
    flags on sections and on segments."""

    SHF_ALLOC_EXEC = 0x6
    SHF_PPC_VLE = 0x10000000
    PF_R_X = 0x5
    PF_PPC_VLE = 0x10000000

    def load(self, image, platform=None):
        return ElfExecutable(io.BytesIO(image), platform=platform)

    def test_vle_section_detected(self):
        image = _build_ppc32_executable(
            self.SHF_ALLOC_EXEC | self.SHF_PPC_VLE, self.PF_R_X | self.PF_PPC_VLE
        )
        self.assertEqual(self.load(image).platform, POWERPC32_VLE_PLATFORM)

    def test_standard_file_detected(self):
        image = _build_ppc32_executable(self.SHF_ALLOC_EXEC, self.PF_R_X)
        self.assertEqual(self.load(image).platform, POWERPC32_PLATFORM)

    def test_vle_segment_without_section_headers_detected(self):
        image = _build_ppc32_executable(None, self.PF_R_X | self.PF_PPC_VLE)
        self.assertEqual(self.load(image).platform, POWERPC32_VLE_PLATFORM)

    def test_vle_file_refuses_standard_platform(self):
        image = _build_ppc32_executable(
            self.SHF_ALLOC_EXEC | self.SHF_PPC_VLE, self.PF_R_X | self.PF_PPC_VLE
        )
        with self.assertRaisesRegex(exceptions.ConfigurationError, "mismatch"):
            self.load(image, POWERPC32_PLATFORM)

    def test_mixed_file_defaults_to_vle(self):
        # The segment is marked VLE, but the code section is not.
        image = _build_ppc32_executable(
            self.SHF_ALLOC_EXEC, self.PF_R_X | self.PF_PPC_VLE
        )
        with self.assertLogs("smallworld.state.memory.elf.elf", "WARNING"):
            self.assertEqual(self.load(image).platform, POWERPC32_VLE_PLATFORM)

    def test_mixed_file_honours_requested_platform(self):
        image = _build_ppc32_executable(
            self.SHF_ALLOC_EXEC, self.PF_R_X | self.PF_PPC_VLE
        )
        for platform in (POWERPC32_PLATFORM, POWERPC32_VLE_PLATFORM):
            with self.assertLogs("smallworld.state.memory.elf.elf", "WARNING"):
                self.assertEqual(self.load(image, platform).platform, platform)


class PowerPCVLEAngrTests(unittest.TestCase):
    """VLE code on angr, which runs it on pypcode's e200 language. Each code
    blob was assembled with GNU as -mvle."""

    def run_code(self, code, registers, hook=None):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(POWERPC32_VLE_PLATFORM)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        machine.add(state.memory.RawMemory.from_bytes(b"\x00" * 0x10, 0x2000))
        cpu.pc.set(0x1000)
        for name, value in registers.items():
            getattr(cpu, name).set(value)
        emu = emulators.AngrEmulator(POWERPC32_VLE_PLATFORM)
        if hook is not None:
            emu.hook_syscalls(hook)
        emu.add_exit_point(0x1000 + len(code))
        machine.emulate(emu)
        return emu

    def test_byte_and_halfword_register_parts(self):
        # se_stb r4,0(r3); se_sth r4,2(r3); se_extzb r5; se_extsh r6;
        # se_cmph r6,r7. Big-endian sleigh reads a register's low byte or
        # half partway into it; angr's engine used to read its start.
        emu = self.run_code(
            bytes.fromhex("9043b14300c500f60e76"),
            {
                "r3": 0x2000,
                "r4": 0x11223344,
                "r5": 0x55667788,
                "r6": 0x1234FFFE,
                "r7": 0x7FFFFFFE,
            },
        )
        self.assertEqual(emu.read_memory(0x2000, 4), b"\x44\x00\x33\x44")
        self.assertEqual(emu.read_register("r5"), 0x88)
        self.assertEqual(emu.read_register("r6"), 0xFFFFFFFE)
        # The low halves are both -2: equal, so cr0's LT, GT and EQ bits are
        # EQ alone. (SO copies xer_so, which nothing set, so it's symbolic.)
        cr0 = emu.read_register_symbolic("cr0") & 0xE
        self.assertEqual(emu.state.solver.eval_upto(cr0, 2), [0x2])

    def test_spe_arithmetic(self):
        # efsmul r3,r3,r3; efsdiv r3,r3,r4; efssub r3,r3,r4, on the
        # general registers.
        def single(value):
            return int.from_bytes(struct.pack(">f", value), "big")

        for code, registers, expected in (
            ("10631ac8", {"r3": single(1.5)}, 2.25),
            ("106322c9", {"r3": single(3.0), "r4": single(2.0)}, 1.5),
            ("106322c1", {"r3": single(3.0), "r4": single(10.0)}, -7.0),
        ):
            with self.subTest(code=code):
                emu = self.run_code(bytes.fromhex(code), registers)
                self.assertEqual(emu.read_register("r3"), single(expected))

    def test_spe_branching_instructions_are_refused(self):
        # efscfsi r3,r3 and efsctsiz r3,r3 branch within their own p-code,
        # which angr can't run.
        for code in ("10601ad1", "10601ada"):
            with self.subTest(code=code):
                with self.assertRaises(exceptions.EmulationExecFailure) as raised:
                    self.run_code(bytes.fromhex(code), {"r3": 5})
                self.assertEqual(raised.exception.pc, 0x1000)

    @unittest.expectedFailure
    def test_rlwinm_wrap_around_mask(self):
        # e_rlwinm r14,r4,15,17,7: with MB > ME the mask wraps around and
        # keeps bits 17-31 and 0-7, 0xFF007FFF. pypcode's e200 sleigh
        # computes 0xFE003FFF, clearing bits MB and ME. Upstream bug,
        # documented in support.rst; this passes once pypcode fixes it.
        emu = self.run_code(bytes.fromhex("748e7c4f"), {"r4": 0xFFFFFFFF})
        self.assertEqual(emu.read_register("r14"), 0xFF007FFF)

    def test_barrier_and_cache_userops_do_nothing(self):
        # msync; mbar 0; mbar 1; se_isync; dcbf, dcbst, dcbt, dcbtst, dcbi
        # and icbi at 0(r3); se_li r3,5
        emu = self.run_code(
            bytes.fromhex(
                "7c0004ac7c0006ac7c2006ac00017c0018ac7c00186c"
                "7c001a2c7c0019ec7c001bac7c001fac4853"
            ),
            {"r3": 0x2000},
        )
        self.assertEqual(emu.read_register("r3"), 5)

    def test_dcbz_still_raises(self):
        # dcbz 0,r3 clears memory, so it is not dropped as a no-op.
        with self.assertRaises(exceptions.EmulationError):
            self.run_code(bytes.fromhex("7c001fec"), {"r3": 0x2000})

    def test_se_sc_and_e_sc_resume_after_the_trap(self):
        # se_li r0,4; se_sc; se_li r3,7; e_sc; se_li r4,9
        calls = []

        def hook(emu, number):
            calls.append((number, emu.read_register("r3")))

        emu = self.run_code(
            bytes.fromhex("4840000248737c0000484894"), {"r3": 1, "r4": 0}, hook
        )
        # se_sc resumes 2 bytes on, so se_li r3,7 runs before e_sc, and e_sc
        # resumes 4 bytes on, at se_li r4,9.
        self.assertEqual(calls, [(4, 1), (4, 7)])
        self.assertEqual(emu.read_register("r4"), 9)

    def test_16_bit_branches_and_long_immediates(self):
        #     se_bl f; e_li r4,0x7ffff; e_add16i r5,r4,-16; se_b end
        # f:  se_cmpi r3,5; se_beq 1f; se_li r3,0; se_blr
        # 1:  se_li r3,1; se_blr
        # end: se_nop
        code = bytes.fromhex("e906709f3fff1ca4fff0e8072a53e60348030004481300044400")
        for arg, result in ((5, 1), (4, 0)):
            emu = self.run_code(code, {"r3": arg})
            self.assertEqual(emu.read_register("r3"), result)
            # se_bl links past itself, 2 bytes on.
            self.assertEqual(emu.read_register("lr"), 0x1002)
            self.assertEqual(emu.read_register("r4"), 0x7FFFF)
            self.assertEqual(emu.read_register("r5"), 0x7FFEF)


class AMD64TlsBlockOffsetRelocationTests(unittest.TestCase):
    """DTPOFF relocations write a TLS-BLOCK offset, not an address.

    These are the offset half of what general-dynamic (`-mtls-dialect=gnu`)
    code hands __tls_get_addr, and what debug info uses to describe where a
    thread-local lives. Refusing them made any image containing one
    unloadable; resolving them like an ordinary data symbol -- by adding the
    load base -- would hand the resolver an address to index its arena with.
    """

    #: A load address the result must NOT pick up.
    BASE = 0x400000

    def _value(self, type_, value, addend, size):
        rela = ElfRela(
            is_rela=True,
            offset=0x2000,
            type=type_,
            symbol=_make_symbol(value=value, baseaddr=self.BASE),
            addend=addend,
        )
        return AMD64ElfRelocator()._compute_value(rela, _FakeElf()), size

    def test_dtpoff64_is_the_block_offset(self):
        val, size = self._value(17, 0x8, 0, 8)  # R_X86_64_DTPOFF64
        self.assertEqual(val, (0x8).to_bytes(size, "little"))

    def test_dtpoff64_adds_the_addend(self):
        # An addend reaches into a thread-local: `&x.field`, or `x - 8`.
        val, size = self._value(17, 0x8, 0x4, 8)
        self.assertEqual(val, (0xC).to_bytes(size, "little"))

    def test_dtpoff32_is_the_same_offset_in_four_bytes(self):
        val, size = self._value(21, 0x8, 0x4, 4)  # R_X86_64_DTPOFF32
        self.assertEqual(val, (0xC).to_bytes(size, "little"))

    def test_dtpoff32_truncates_rather_than_overflowing(self):
        # A negative offset is legal and must come out as a wrapped 32-bit
        # word, not an OverflowError from int.to_bytes.
        val, _ = self._value(21, 0x0, -8, 4)
        self.assertEqual(val, (0xFFFFFFF8).to_bytes(4, "little"))


class ElfRelocatorTlsDescriptorQueryTests(unittest.TestCase):
    """Only a relocator can say which of its relocation types is a descriptor.

    The loader sweeps for descriptors whose thread-local nothing defines and
    asks the relocator, type by type. An architecture with a descriptor ABI
    this loader does not implement -- i386's R_386_TLS_DESC, for one -- has to
    answer no, so the sweep leaves it alone instead of relocating it as
    something it is not.
    """

    def _rela(self, type_):
        return ElfRela(
            is_rela=True,
            offset=0x2000,
            type=type_,
            symbol=_make_symbol(value=0, baseaddr=0),
            addend=0,
        )

    def test_amd64_tells_the_two_descriptor_forms_apart(self):
        relocator = AMD64ElfRelocator()
        linked = self._rela(36)  # R_X86_64_TLSDESC
        unlinked = self._rela(34)  # R_X86_64_GOTPC32_TLSDESC
        marker = self._rela(35)  # R_X86_64_TLSDESC_CALL

        self.assertTrue(relocator.is_tls_descriptor(linked))
        self.assertTrue(relocator.is_tls_descriptor_reference(unlinked))
        # The questions are distinct: the linked form is not the unlinked one,
        # and the call marker -- which relocates to nothing -- is neither.
        self.assertFalse(relocator.is_tls_descriptor(unlinked))
        self.assertFalse(relocator.is_tls_descriptor_reference(linked))
        self.assertFalse(relocator.is_tls_descriptor(marker))
        self.assertFalse(relocator.is_tls_descriptor_reference(marker))

    def test_an_unimplemented_descriptor_abi_answers_no(self):
        relocator = I386ElfRelocator()
        # R_386_TLS_GOTDESC, R_386_TLS_DESC_CALL, R_386_TLS_DESC: i386 has
        # descriptors, this loader has no i386 resolver model for them.
        for type_ in (39, 40, 41):
            self.assertFalse(relocator.is_tls_descriptor(self._rela(type_)), type_)
            self.assertFalse(
                relocator.is_tls_descriptor_reference(self._rela(type_)), type_
            )


def _little_endian(relocator_class):
    """A relocator for the little-endian member of its platforms."""
    (platform,) = (
        p
        for p in relocator_class.supported_platforms
        if p.byteorder is platforms.Byteorder.LITTLE
    )
    return relocator_class(platform)


class _FakeArmObject:
    """An object file: no GOT, so GOT entries are synthesized on request."""

    _dtags: dict = {}
    _elf = None
    address = 0x400000

    slot_base = 0x9000

    def __init__(self):
        self.slots: list = []
        self.memory: dict = {}

    def reserve_synthetic(self, size: int, description: str) -> int:
        self.slots.append(self.slot_base + size * len(self.slots))
        return self.slots[-1]

    def write_bytes(self, address: int, data: bytes) -> None:
        self.memory[address] = data


class ArmGotEntryRelocatorTests(unittest.TestCase):
    """R_ARM_GOT_PREL in an object file points at a synthesized GOT entry.

    An object file has no GOT, so these relocations used to refuse to load,
    leaving PIC objects (static_rela) unloadable on every ARM-state platform.
    """

    _R_ARM_GOT_PREL = 96
    _R_ARM_GLOB_DAT = 21

    def _rela(self, symbol, offset=0x1000, addend=0):
        rela = ElfRela(
            is_rela=True,
            offset=offset,
            type=self._R_ARM_GOT_PREL,
            symbol=symbol,
            addend=addend,
        )
        symbol.relas.append(rela)
        return rela

    def test_object_file_gets_a_filled_got_entry(self):
        relocator = _little_endian(Armv7AElfRelocator)
        elf = _FakeArmObject()
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        val = relocator._compute_value(self._rela(symbol, addend=-8), elf)
        slot = relocator._synthetic_slots[("got", symbol.idx)]
        # GOT(S) + A - P
        self.assertEqual(int.from_bytes(val, "little"), slot - 8 - 0x1000)
        # The entry holds the symbol's address, as GLOB_DAT would write it.
        self.assertEqual(elf.memory[slot], (0x402340).to_bytes(4, "little"))

    def test_call_sites_share_an_entry_that_follows_the_symbol(self):
        # update_symbol_value re-relocates every rela of a symbol, so a
        # rebound symbol must rewrite its one entry, not allocate another.
        relocator = _little_endian(Armv7AElfRelocator)
        elf = _FakeArmObject()
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        first = self._rela(symbol, offset=0x1000)
        second = self._rela(symbol, offset=0x1010)
        relocator._compute_value(first, elf)
        relocator._compute_value(second, elf)
        self.assertEqual(len(elf.slots), 1)
        symbol.value = 0x5000
        relocator._compute_value(first, elf)
        self.assertEqual(
            elf.memory[relocator._synthetic_slots[("got", symbol.idx)]],
            (0x405000).to_bytes(4, "little"),
        )

    def test_linked_image_uses_its_own_got_entry(self):
        relocator = _little_endian(Armv7AElfRelocator)
        elf = _FakeArmObject()
        elf._dtags = {3: 0x8000}  # DT_PLTGOT
        elf._rebase_file = lambda address: address
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        symbol.relas.append(
            ElfRela(
                is_rela=True,
                offset=0x8010,
                type=self._R_ARM_GLOB_DAT,
                symbol=symbol,
                addend=0,
            )
        )
        val = relocator._compute_value(self._rela(symbol), elf)
        self.assertEqual(int.from_bytes(val, "little"), 0x8010 - 0x1000)
        self.assertEqual(elf.slots, [])


class ArmCallToThumbRelocatorTests(unittest.TestCase):
    """An Arm call to Thumb becomes BLX only where the architecture has it.

    ARMv4 and ARMv4T have no BLX, but the relocator patched one in anyway,
    leaving an instruction those cores can't execute.
    """

    _R_ARM_CALL = 28
    BL = 0xEBFFFFFE  # bl .

    class _Object(_FakeArmObject):
        def __init__(self, word, byteorder):
            super().__init__()
            self.word = word

        def read_int(self, offset, size, byteorder):
            return self.word

    def relocate(self, relocator, target):
        symbol = _make_symbol(value=target, baseaddr=0x400000)
        rela = ElfRela(
            is_rela=False,
            offset=0x1000,
            type=self._R_ARM_CALL,
            symbol=symbol,
            addend=0,
        )
        symbol.relas.append(rela)
        out = relocator._compute_value(rela, self._Object(self.BL, relocator.byteorder))
        return int.from_bytes(out, relocator.byteorder.name.lower())

    def test_no_blx_on_v4_and_v4t(self):
        for cls in (Armv4ElfRelocator, Armv4TElfRelocator, Armv4TBEElfRelocator):
            with self.subTest(relocator=cls.__name__):
                with self.assertRaisesRegex(exceptions.ConfigurationError, "no BLX"):
                    self.relocate(_little_endian(cls), 0x2001)

    def test_blx_from_v5t(self):
        for cls in (Armv5TElfRelocator, Armv7AElfRelocator):
            with self.subTest(relocator=cls.__name__):
                self.assertEqual(
                    self.relocate(_little_endian(cls), 0x2001) >> 25, 0xFA >> 1
                )

    def test_v4t_arm_call_stays_bl(self):
        self.assertEqual(
            self.relocate(_little_endian(Armv4TElfRelocator), 0x2000) >> 24, 0xEB
        )


class ThumbBranchRangeRelocatorTests(unittest.TestCase):
    """Thumb branches fit the encodings the architecture has.

    Before Thumb-2, BL reaches only +-4 MB, and B.W and B<c>.W don't exist.
    The relocator allowed +-16 MB and patched both wide branches anyway, so a
    far call silently became two BL prefixes and never branched.
    """

    _R_ARM_THM_CALL = 10
    _R_ARM_THM_JUMP24 = 30
    _R_ARM_THM_JUMP19 = 51
    BL = 0xF000F800  # bl, offset 0
    B_W = 0xF0009000  # b.w, offset 0
    BEQ_W = 0xF0008000  # beq.w, offset 0
    NO_THUMB2 = (
        Armv4TElfRelocator,
        Armv5TElfRelocator,
        Armv5TBEElfRelocator,
        Armv6KElfRelocator,
    )

    class _Object(_FakeArmObject):
        def __init__(self, word):
            super().__init__()
            self.word = word

        def read_int(self, offset, size, byteorder):
            return self.word >> 16 if offset == 0x1000 else self.word & 0xFFFF

    def relocate(self, relocator, type, word, distance):
        symbol = _make_symbol(value=0x1000 + distance + 1, baseaddr=0)
        rela = ElfRela(is_rela=True, offset=0x1000, type=type, symbol=symbol, addend=0)
        symbol.relas.append(rela)
        out = relocator._compute_value(rela, self._Object(word))
        order = relocator.byteorder.name.lower()
        return int.from_bytes(out[:2], order), int.from_bytes(out[2:], order)

    def test_bl_reaches_4mb_without_thumb2(self):
        for cls in self.NO_THUMB2:
            with self.subTest(relocator=cls.__name__):
                for distance in (0x3FFFFE, -0x400000):
                    _, hw2 = self.relocate(
                        _little_endian(cls), self._R_ARM_THM_CALL, self.BL, distance
                    )
                    # The pre-Thumb-2 BL suffix
                    self.assertEqual(hw2 >> 11, 0b11111)
                for distance in (0x400000, -0x400002):
                    with self.assertRaisesRegex(
                        exceptions.ConfigurationError, "overflowed THM_CALL"
                    ):
                        self.relocate(
                            _little_endian(cls), self._R_ARM_THM_CALL, self.BL, distance
                        )

    def test_bl_reaches_16mb_with_thumb2(self):
        for cls in (Armv6MElfRelocator, Armv7AElfRelocator):
            with self.subTest(relocator=cls.__name__):
                hw1, hw2 = self.relocate(
                    _little_endian(cls), self._R_ARM_THM_CALL, self.BL, 0x500000
                )
                self.assertEqual((hw1, hw2), (0xF100, 0xF000))

    def test_no_wide_branches_without_thumb2(self):
        for cls in self.NO_THUMB2 + (Armv6MElfRelocator,):
            for type, word in (
                (self._R_ARM_THM_JUMP24, self.B_W),
                (self._R_ARM_THM_JUMP19, self.BEQ_W),
            ):
                with self.subTest(relocator=cls.__name__, type=type):
                    with self.assertRaisesRegex(
                        exceptions.ConfigurationError, "no 32-bit Thumb branches"
                    ):
                        self.relocate(_little_endian(cls), type, word, 0x100)

    def test_wide_branches_with_thumb2(self):
        for type, word in (
            (self._R_ARM_THM_JUMP24, self.B_W),
            (self._R_ARM_THM_JUMP19, self.BEQ_W),
        ):
            with self.subTest(type=type):
                _, hw2 = self.relocate(
                    _little_endian(Armv7AElfRelocator), type, word, 0x100
                )
                self.assertEqual(hw2 & 0x7FF, 0x80)


class _FakeAArch64Object(_FakeArmObject):
    """An AArch64 object file whose relocated instructions all start as
    ``insn``, with GOT entries a page above the code."""

    def __init__(self, insn: int):
        super().__init__()
        self.insn = insn

    slot_base = 0x403000

    def read_int(self, address, size, byteorder) -> int:
        return self.insn


class AArch64GotEntryRelocatorTests(unittest.TestCase):
    """adrp + ldr through the GOT in an object file reach a synthesized entry.

    An object file has no GOT, so these relocations used to refuse to load,
    leaving PIC objects (static_rela) unloadable on every AArch64 platform.
    """

    _R_AARCH64_ADR_GOT_PAGE = 311
    _R_AARCH64_LD64_GOT_LO12_NC = 312
    _R_AARCH64_LD64_GOTPAGE_LO15 = 313
    _R_AARCH64_GLOB_DAT = 1025
    _ADRP_X0 = 0x90000000  # adrp x0, 0
    _LDR_X0 = 0xF9400000  # ldr x0, [x0]

    def _rela(self, symbol, type_, offset=0x400010):
        rela = ElfRela(is_rela=True, offset=offset, type=type_, symbol=symbol, addend=0)
        symbol.relas.append(rela)
        return rela

    def test_object_file_gets_a_filled_got_entry(self):
        relocator = AArch64ElfRelocator()
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        adrp = self._rela(symbol, self._R_AARCH64_ADR_GOT_PAGE)
        ldr = self._rela(symbol, self._R_AARCH64_LD64_GOT_LO12_NC, 0x400014)

        elf = _FakeAArch64Object(self._ADRP_X0)
        insn = int.from_bytes(relocator._compute_value(adrp, elf), "little")
        slot = relocator._synthetic_slots[("got", symbol.idx)]
        # Page(G(S)) - Page(P), in pages, split across immlo and immhi.
        pages = (slot >> 12) - (0x400010 >> 12)
        self.assertEqual(((insn >> 29) & 0x3) | (((insn >> 5) & 0x7FFFF) << 2), pages)
        # The entry holds the symbol's address, as GLOB_DAT would write it.
        self.assertEqual(elf.memory[slot], (0x402340).to_bytes(8, "little"))

        elf.insn = self._LDR_X0
        insn = int.from_bytes(relocator._compute_value(ldr, elf), "little")
        self.assertEqual(((insn >> 10) & 0xFFF) << 3, slot & 0xFFF)
        self.assertEqual(len(elf.slots), 1)

    def test_entry_follows_a_rebound_symbol(self):
        # update_symbol_value re-relocates every rela of a symbol, so a
        # rebound symbol must rewrite its one entry, not allocate another.
        relocator = AArch64ElfRelocator()
        elf = _FakeAArch64Object(self._ADRP_X0)
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        rela = self._rela(symbol, self._R_AARCH64_ADR_GOT_PAGE)
        relocator._compute_value(rela, elf)
        symbol.value = 0x5000
        relocator._compute_value(rela, elf)
        self.assertEqual(len(elf.slots), 1)
        self.assertEqual(
            elf.memory[relocator._synthetic_slots[("got", symbol.idx)]],
            (0x405000).to_bytes(8, "little"),
        )

    def test_big_endian_entry_is_big_endian(self):
        from smallworld.state.memory.elf.rela import AArch64BEElfRelocator

        relocator = AArch64BEElfRelocator()
        elf = _FakeAArch64Object(self._ADRP_X0)
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        relocator._compute_value(self._rela(symbol, self._R_AARCH64_ADR_GOT_PAGE), elf)
        self.assertEqual(
            elf.memory[relocator._synthetic_slots[("got", symbol.idx)]],
            (0x402340).to_bytes(8, "big"),
        )

    def test_linked_image_uses_its_own_got_entry(self):
        relocator = AArch64ElfRelocator()
        elf = _FakeAArch64Object(self._LDR_X0)
        elf._dtags = {3: 0x408000}  # DT_PLTGOT
        elf._rebase_file = lambda address: address
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        self._rela(symbol, self._R_AARCH64_GLOB_DAT, 0x408018)
        insn = int.from_bytes(
            relocator._compute_value(
                self._rela(symbol, self._R_AARCH64_LD64_GOT_LO12_NC), elf
            ),
            "little",
        )
        self.assertEqual(((insn >> 10) & 0xFFF) << 3, 0x018)
        self.assertEqual(elf.slots, [])

    def test_got_relative_forms_still_need_a_got(self):
        # LD64_GOTPAGE_LO15 is an offset from the GOT's page, which an object
        # file doesn't have.
        relocator = AArch64ElfRelocator()
        elf = _FakeAArch64Object(self._LDR_X0)
        symbol = _make_symbol(value=0x2340, baseaddr=0x400000)
        rela = self._rela(symbol, self._R_AARCH64_LD64_GOTPAGE_LO15)
        with self.assertRaisesRegex(exceptions.ConfigurationError, "GOT base"):
            relocator._compute_value(rela, elf)


class AArch64Lo12RelocatorTests(unittest.TestCase):
    """A scaled LO12 load or store takes its target's offset into its page.

    The relocator used to scale the whole address before masking, so any
    target above the first 4KiB got the wrong offset.
    """

    _R_AARCH64_LDST16_ABS_LO12_NC = 284
    _R_AARCH64_LDST64_ABS_LO12_NC = 286
    _R_AARCH64_LDST128_ABS_LO12_NC = 299

    def _imm12(self, type_, insn, target):
        symbol = _make_symbol(value=target - 0x400000, baseaddr=0x400000)
        rela = ElfRela(
            is_rela=True, offset=0x400010, type=type_, symbol=symbol, addend=0
        )
        val = AArch64ElfRelocator()._compute_value(rela, _FakeAArch64Object(insn))
        return (int.from_bytes(val, "little") >> 10) & 0xFFF

    def test_offset_is_taken_within_the_page(self):
        # ldrh w0, [x0]; ldr x0, [x0]; ldr q0, [x0]
        self.assertEqual(
            self._imm12(self._R_AARCH64_LDST16_ABS_LO12_NC, 0x79400000, 0x403456),
            0x456 >> 1,
        )
        self.assertEqual(
            self._imm12(self._R_AARCH64_LDST64_ABS_LO12_NC, 0xF9400000, 0x403458),
            0x458 >> 3,
        )
        self.assertEqual(
            self._imm12(self._R_AARCH64_LDST128_ABS_LO12_NC, 0x3DC00000, 0x403450),
            0x450 >> 4,
        )


class I386RelocatorTests(unittest.TestCase):
    def test_r_386_32_masks_overflow_to_32_bits(self):
        # A symbol+addend sum that overflows 32 bits must be truncated,
        # not raise OverflowError from int.to_bytes.
        relocator = I386ElfRelocator()
        rela = ElfRela(
            is_rela=True,
            offset=0x1000,
            type=1,  # R_386_32
            symbol=_make_symbol(value=0xFFFFFFFF, baseaddr=0),
            addend=0x10,
        )
        val = relocator._compute_value(rela, None)
        self.assertEqual(val, (0x0000000F).to_bytes(4, "little"))

    def test_r_386_32_masks_negative_value(self):
        relocator = I386ElfRelocator()
        rela = ElfRela(
            is_rela=True,
            offset=0x1000,
            type=1,  # R_386_32
            symbol=_make_symbol(value=0x10, baseaddr=0),
            addend=-0x20,
        )
        val = relocator._compute_value(rela, None)
        self.assertEqual(val, (0xFFFFFFF0).to_bytes(4, "little"))

    def test_r_386_relative_masks_to_32_bits(self):
        relocator = I386ElfRelocator()
        rela = ElfRela(
            is_rela=True,
            offset=0x1000,
            type=8,  # R_386_RELATIVE
            symbol=_make_symbol(value=0, baseaddr=0),
            addend=0x20,
        )
        val = relocator._compute_value(rela, _FakeElf(0xFFFFFFF0))
        self.assertEqual(val, (0x00000010).to_bytes(4, "little"))


class FindSubclassCacheTests(unittest.TestCase):
    """Tests for the find_subclass cache_key memoization."""

    class _Base:
        marker: str = ""

        def __init__(self, tag):
            self.tag = tag

    class _ImplA(_Base):
        marker = "a"

    class _ImplB(_Base):
        marker = "b"

    def test_cached_lookup_returns_fresh_instances(self):
        first = utils.find_subclass(
            self._Base, lambda x: x.marker == "a", 1, cache_key="marker-a"
        )
        second = utils.find_subclass(
            self._Base, lambda x: x.marker == "a", 2, cache_key="marker-a"
        )
        self.assertIsInstance(first, self._ImplA)
        self.assertIsInstance(second, self._ImplA)
        self.assertIsNot(first, second)
        self.assertEqual(first.tag, 1)
        self.assertEqual(second.tag, 2)

    def test_distinct_cache_keys_resolve_independently(self):
        a = utils.find_subclass(
            self._Base, lambda x: x.marker == "a", 0, cache_key="key-a"
        )
        b = utils.find_subclass(
            self._Base, lambda x: x.marker == "b", 0, cache_key="key-b"
        )
        self.assertIsInstance(a, self._ImplA)
        self.assertIsInstance(b, self._ImplB)

    def test_model_lookup_memoized_instances_are_distinct(self):
        platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        one = Model.lookup("strlen", platform, platforms.ABI.SYSTEMV, 0x1000)
        two = Model.lookup("strlen", platform, platforms.ABI.SYSTEMV, 0x2000)
        self.assertIsNot(one, two)
        self.assertIs(type(one), type(two))
        self.assertEqual(one.name, "strlen")
        self.assertEqual(one._address, 0x1000)
        self.assertEqual(two._address, 0x2000)

    def test_cached_miss_skips_the_traversal(self):
        with self.assertRaises(ValueError):
            utils.find_subclass(
                self._Base, lambda x: x.marker == "none", cache_key="marker-none"
            )
        # A repeated miss must not call check() again: it answers from the cache.
        check = mock.Mock(return_value=False)
        with self.assertRaises(ValueError):
            utils.find_subclass(self._Base, check, cache_key="marker-none")
        check.assert_not_called()

    def test_uncached_miss_still_traverses(self):
        # Without a cache_key nothing is memoized: every call walks the whole tree.
        check = mock.Mock(return_value=False)
        with self.assertRaises(ValueError):
            utils.find_subclass(self._Base, check)
        per_call = check.call_count
        self.assertGreater(per_call, 0)
        with self.assertRaises(ValueError):
            utils.find_subclass(self._Base, check)
        self.assertEqual(check.call_count, 2 * per_call)

    def test_forget_subclass_misses_reenables_the_traversal(self):
        with self.assertRaises(ValueError):
            utils.find_subclass(
                self._Base, lambda x: x.marker == "c", cache_key="marker-c"
            )

        class _ImplC(self._Base):
            marker = "c"

        utils.forget_subclass_misses()
        found = utils.find_subclass(
            self._Base, lambda x: x.marker == "c", 0, cache_key="marker-c"
        )
        self.assertIsInstance(found, _ImplC)

    def test_model_defined_after_a_miss_is_found(self):
        late_platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        late_name = "__find_subclass_late_model"
        with self.assertRaises(ValueError):
            Model.lookup(late_name, late_platform, platforms.ABI.SYSTEMV, 0x1000)

        # Defining the class is all it takes: Model.__init_subclass__ drops the
        # memoized miss, with no explicit call from the test.
        class _LateModel(Model):
            name = late_name
            platform = late_platform
            abi = platforms.ABI.SYSTEMV

            def model(self, emulator):
                pass

        found = Model.lookup(late_name, late_platform, platforms.ABI.SYSTEMV, 0x1000)
        self.assertIsInstance(found, _LateModel)


def _amd64_platform():
    return platforms.Platform(platforms.Architecture.X86_64, platforms.Byteorder.LITTLE)


class EmulatorExitPointCopyTests(unittest.TestCase):
    """Emulator.get_exit_points() must return a copy, not the internal set.

    Previously it returned the internal set itself, so callers mutating the
    result silently corrupted the emulator's exit-point bookkeeping.
    """

    def setUp(self):
        self.emu = emulators.UnicornEmulator(_amd64_platform())
        self.emu.add_exit_point(0x1000)

    def test_mutating_returned_set_does_not_add_exit_points(self):
        pts = self.emu.get_exit_points()
        pts.add(0x9999)
        self.assertEqual(self.emu.get_exit_points(), {0x1000})

    def test_clearing_returned_set_does_not_remove_exit_points(self):
        pts = self.emu.get_exit_points()
        pts.clear()
        self.assertEqual(self.emu.get_exit_points(), {0x1000})


class UnicornRegisterLabelReadTests(unittest.TestCase):
    """read_register_label must return None when no labels exist.

    Previously, once any byte of a base register was labeled, reading the
    label of a disjoint sub-register returned "" (a join over an empty set)
    instead of None.
    """

    def setUp(self):
        self.emu = emulators.UnicornEmulator(_amd64_platform())

    def test_fresh_register_label_is_none(self):
        self.assertIsNone(self.emu.read_register_label("rax"))

    def test_labeled_subregister_reads_back(self):
        self.emu.write_register_label("al", "tag")
        self.assertEqual(self.emu.read_register_label("al"), "tag")
        self.assertEqual(self.emu.read_register_label("rax"), "tag")

    def test_unlabeled_bytes_of_labeled_base_register_are_none(self):
        # "al" labels byte 0 of rax; "ah" is byte 1, which stays unlabeled.
        # The base register IS present in the label map, so this exercises
        # the empty-label-set path that used to return "".
        self.emu.write_register_label("al", "tag")
        self.assertIsNone(self.emu.read_register_label("ah"))


class ModelGuestSizeBoundsTests(unittest.TestCase):
    """Models must test a guest-supplied size before building a buffer of it.

    memset built `bytes([val]) * n` with n straight from the size register, so
    the fill was charged to host RAM before write_memory could refuse it.
    Harnessing libjpeg.jinit_c_master_control called memset with
    n = 463,889,665,536 and the worker was OOM-killed. Driven through a real
    UnicornEmulator rather than the model mock, since the bound comes from the
    emulator's memory map.
    """

    HEAP = 0x60000
    SIZE = 0x1000
    HUGE = 463889665536  # the size the libjpeg run actually passed

    def setUp(self):
        self.plat = _amd64_platform()
        self.emu = emulators.UnicornEmulator(self.plat)
        self.emu.map_memory(self.HEAP, self.SIZE)

    def _memset(self, ptr, val, n):
        model = Model.lookup("memset", self.plat, platforms.ABI.SYSTEMV, 0x10004)
        for reg, v in zip(["rdi", "rsi", "rdx"], [ptr, val, n]):
            self.emu.write_register(reg, v)
        model.model(self.emu)

    def test_memset_with_a_guest_sized_fill_is_refused(self):
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            self._memset(self.HEAP, 0x41, self.HUGE)

    def test_memset_within_the_mapped_region_still_works(self):
        self._memset(self.HEAP, 0x41, 64)
        self.assertEqual(self.emu.read_memory(self.HEAP, 4), b"AAAA")

    def test_memset_straddling_the_end_of_the_region_is_refused(self):
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            self._memset(self.HEAP + self.SIZE - 8, 0x41, 64)

    def test_memset_of_zero_bytes_keeps_its_existing_behaviour(self):
        """An empty write has always raised; the new guard must not mask it
        by returning early on size 0."""
        with self.assertRaisesRegex(ValueError, "memory write cannot be empty"):
            self._memset(self.HEAP, 0x41, 0)

    def test_a_negative_size_is_not_mapped(self):
        """Zero is vacuously mapped, but a guard must not call nonsense safe.
        The underlying range test answers True for an inverted range, so this
        has to be handled explicitly rather than left to it."""
        self.assertFalse(self.emu.is_memory_mapped(self.HEAP, -8))
        self.assertFalse(self.emu.is_memory_mapped(0x900000, -8))
        self.assertTrue(self.emu.is_memory_mapped(self.HEAP, 0))
        self.assertTrue(self.emu.is_memory_mapped(0x900000, 0))

    def test_base_implementation_matches_the_unicorn_override(self):
        """Every non-unicorn engine inherits Emulator.is_memory_mapped, so the
        two must agree -- including across adjacent and disjoint regions."""
        from smallworld.emulators.emulator import Emulator

        self.emu.map_memory(self.HEAP + self.SIZE, self.SIZE)  # adjacent
        self.emu.map_memory(self.HEAP + 0x8000, self.SIZE)  # disjoint
        for addr in (
            0x0,
            self.HEAP - 8,
            self.HEAP,
            self.HEAP + self.SIZE - 8,
            self.HEAP + self.SIZE,
            self.HEAP + 0x8000,
        ):
            for size in (-8, 0, 1, 8, self.SIZE, self.SIZE * 2, 1 << 40):
                with self.subTest(addr=hex(addr), size=size):
                    self.assertEqual(
                        self.emu.is_memory_mapped(addr, size),
                        Emulator.is_memory_mapped(self.emu, addr, size),
                    )

    def test_is_memory_mapped_agrees_with_a_per_byte_check(self):
        for start in (0x0, self.HEAP - 8, self.HEAP, self.HEAP + self.SIZE - 8):
            for size in (0, 1, 8, self.SIZE, self.SIZE * 2):
                with self.subTest(start=hex(start), size=size):
                    brute = all(
                        self.emu._is_address_mapped(a)
                        for a in range(start, start + size)
                    )
                    self.assertEqual(self.emu.is_memory_mapped(start, size), brute)


class UnicornMemoryBoundsTests(unittest.TestCase):
    """Sized memory operations are bounded by the guest's map, not sys.maxsize.

    A size arriving from an emulated program is unconstrained. unicorn's binding
    does ``ctypes.create_string_buffer(size)`` before uc_mem_read validates the
    range, so an unmapped read was charged to host RAM -- zero-filled, so
    resident -- before anything checked it. Harnessing a libjpeg function this
    way mapped 432 GiB and was OOM-killed. The label paths were worse: they walk
    the range a byte at a time, and the write side stores one dict entry per
    byte.
    """

    BASE = 0x1000
    SIZE = 0x1000
    HUGE = 432 * 1024**3
    UNMAPPED = 0x900000

    def setUp(self):
        self.emu = emulators.UnicornEmulator(_amd64_platform())
        self.emu.map_memory(self.BASE, self.SIZE)

    def test_huge_unmapped_read_never_reaches_the_engine(self):
        """The buffer is built inside engine.mem_read, so not getting there is
        the property that matters -- deterministic, unlike watching RSS."""
        reached = []

        def spy(*args, **kwargs):
            reached.append(args)
            return b""

        self.emu.engine.mem_read = spy
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
            self.emu.read_memory(self.UNMAPPED, self.HUGE)
        # _error disassembles the faulting instruction, so a small read at the
        # pc is expected; what must not happen is the oversized one.
        self.assertEqual(
            [a for a in reached if len(a) > 1 and a[1] == self.HUGE],
            [],
            "mem_read reached with the huge size; the buffer was built",
        )

    def test_huge_unmapped_write_never_reaches_the_engine(self):
        reached = []

        def spy(*args, **kwargs):
            reached.append(args)

        self.emu.engine.mem_write = spy
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            self.emu.write_memory(self.UNMAPPED, b"A" * 32)
        self.assertEqual(reached, [])

    def test_label_read_over_a_huge_range_terminates(self):
        """Used to be a range() walk: 463 billion iterations at this size."""
        self.emu.write_memory_label(self.BASE, 8, "tag")
        self.assertEqual(self.emu.read_memory_label(self.BASE, self.HUGE), "tag")

    def test_label_read_still_finds_nothing_outside_the_labeled_bytes(self):
        self.emu.write_memory_label(self.BASE, 8, "tag")
        self.assertIsNone(self.emu.read_memory_label(self.BASE + 8, self.HUGE))

    def test_label_write_to_an_unmapped_range_stores_nothing(self):
        """One dict entry per byte, so this is the bigger bomb of the two."""
        before = len(self.emu.label.get("mem", {}))
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            self.emu.write_memory_label(self.UNMAPPED, self.HUGE, "tag")
        self.assertEqual(len(self.emu.label.get("mem", {})), before)

    def test_ordinary_accesses_are_unchanged(self):
        self.assertEqual(len(self.emu.read_memory(self.BASE, 16)), 16)
        self.emu.write_memory(self.BASE, b"A" * 8)
        self.assertEqual(self.emu.read_memory(self.BASE, 8), b"A" * 8)
        self.assertEqual(self.emu.read_memory(self.BASE, 0), b"")

    def test_access_straddling_the_end_of_a_region_still_fails(self):
        edge = self.BASE + self.SIZE - 8
        with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
            self.emu.read_memory(edge, 32)
        with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
            self.emu.write_memory(edge, b"A" * 32)

    def test_range_test_agrees_with_a_per_byte_check(self):
        """The O(log n) form must answer exactly what the old per-byte walk did."""
        self.emu.map_memory(0x8000, 0x1000)
        for start in (0x0, 0xFF8, self.BASE, self.BASE + 0xFF0, 0x7FF8, 0x8FF8):
            for size in (0, 1, 8, 0x1000, 0x2000):
                with self.subTest(start=hex(start), size=size):
                    brute = all(
                        self.emu._is_address_mapped(a)
                        for a in range(start, start + size)
                    )
                    self.assertEqual(
                        self.emu._is_address_range_mapped((start, start + size)),
                        brute,
                    )


class UnicornUnsupportedRegisterTests(unittest.TestCase):
    """Registers whose unicorn id is 0 must raise UnsupportedRegisterError.

    On amd64, "fpr0" (among others) maps to UC_X86_REG_INVALID (0).
    Reads already raised, but with a literal "{name}" placeholder in the
    message; writes did not check at all and fell through to unicorn.
    """

    def setUp(self):
        self.emu = emulators.UnicornEmulator(_amd64_platform())

    def test_write_invalid_register_raises_unsupported(self):
        with self.assertRaises(exceptions.UnsupportedRegisterError) as cm:
            self.emu.write_register_content("fpr0", 1)
        self.assertIn("fpr0", str(cm.exception))
        self.assertNotIn("{name}", str(cm.exception))

    def test_read_invalid_register_message_names_register(self):
        with self.assertRaises(exceptions.UnsupportedRegisterError) as cm:
            self.emu.read_register_content("fpr0")
        self.assertIn("fpr0", str(cm.exception))
        self.assertNotIn("{name}", str(cm.exception))


class AngrPreInitHookBookkeepingTests(unittest.TestCase):
    """Pre-initialization hook bookkeeping in AngrEmulator.

    These exercise the cached hook lists an uninitialized AngrEmulator
    maintains, without ever starting emulation.
    """

    def setUp(self):
        self.emu = emulators.AngrEmulator(_amd64_platform())

    @staticmethod
    def _read_cb(emu, addr, size, value):
        return None

    def test_unhook_memory_read_removes_only_exact_range(self):
        # The old filter used `and`, which also removed any hook sharing
        # either endpoint with the range being unhooked.
        self.emu.hook_memory_read(0x1000, 0x1004, self._read_cb)
        self.emu.hook_memory_read(0x1000, 0x2000, self._read_cb)

        self.emu.unhook_memory_read(0x1000, 0x1004)

        ranges = [(start, end) for start, end, _ in self.emu._read_hooks]
        self.assertNotIn((0x1000, 0x1004), ranges)
        self.assertEqual(ranges, [(0x1000, 0x2000)])

    def test_unhook_instructions_clears_pending_global_hook(self):
        def cb(emu):
            pass

        self.emu.hook_instructions(cb)
        self.assertIs(self.emu._gb_instr_hook, cb)

        self.emu.unhook_instructions()

        # The old code assigned to a nonexistent attribute
        # (_gb_instruction_hook), leaving the real one set.
        self.assertIsNone(self.emu._gb_instr_hook)
        self.assertFalse(hasattr(self.emu, "_gb_instruction_hook"))

    def test_unhook_memory_writes_clears_write_hook_only(self):
        def write_cb(emu, addr, size, value):
            pass

        self.emu.hook_memory_writes(write_cb)
        self.emu.hook_memory_reads(self._read_cb)
        self.assertIsNotNone(self.emu._gb_write_hook)
        self.assertIsNotNone(self.emu._gb_read_hook)

        # The old code had no pre-init path (it touched self.state, which
        # does not exist yet) and removed the READ hook when it did run.
        self.emu.unhook_memory_writes()

        self.assertIsNone(self.emu._gb_write_hook)
        self.assertIsNotNone(self.emu._gb_read_hook)

    def test_unhook_syscalls_clears_pending_global_hook(self):
        def syscall_cb(emu, number):
            pass

        self.emu.hook_syscalls(syscall_cb)
        self.assertIs(self.emu._gb_syscall_hook, syscall_cb)

        # The old code had no pre-init path and dereferenced self.state (which
        # does not exist yet), raising AttributeError instead of clearing the
        # pending hook.
        self.emu.unhook_syscalls()

        self.assertIsNone(self.emu._gb_syscall_hook)

    # SW-141: angr must reject empty/inverted ranges at registration too; its
    # own hook mechanism does not use the Q*MemoryHookable mixin.
    def test_hook_memory_read_rejects_empty_and_inverted_range(self):
        with self.assertRaises(ValueError):
            self.emu.hook_memory_read(0x1000, 0x1000, self._read_cb)  # empty
        with self.assertRaises(ValueError):
            self.emu.hook_memory_read(0x2000, 0x1000, self._read_cb)  # inverted
        self.assertEqual(self.emu._read_hooks, [])

    def test_hook_memory_write_rejects_empty_and_inverted_range(self):
        with self.assertRaises(ValueError):
            self.emu.hook_memory_write(0x1000, 0x1000, self._read_cb)  # empty
        with self.assertRaises(ValueError):
            self.emu.hook_memory_write(0x2000, 0x1000, self._read_cb)  # inverted
        self.assertEqual(self.emu._write_hooks, [])


class AngrGlobalReadUnhookTests(unittest.TestCase):
    """unhook_memory_reads presence check on an initialized AngrEmulator.

    The old code raised ConfigurationError when a global read hook WAS
    present (inverted check) and tried to remove a None breakpoint when
    one was absent.
    """

    def _initialized_emulator(self):
        emu = emulators.AngrEmulator(_amd64_platform())
        emu.write_code(0x1000, b"\x90" * 16)
        emu.initialize()
        return emu

    def test_unhook_removes_installed_global_read_hook(self):
        emu = self._initialized_emulator()

        def cb(e, addr, size, expr):
            return None

        emu.hook_memory_reads_symbolic(cb)
        self.assertIsNotNone(emu.state.scratch.global_read_bp)

        emu.unhook_memory_reads()

        self.assertIsNone(emu.state.scratch.global_read_bp)

    def test_unhook_without_hook_raises_configuration_error(self):
        emu = self._initialized_emulator()
        with self.assertRaises(exceptions.ConfigurationError):
            emu.unhook_memory_reads()


class AngrNWBTAnalysisInitTests(unittest.TestCase):
    """AngrNWBTAnalysis.__init__ must forward to the base Analysis.

    Previously it never called super().__init__, so the hinter was
    silently dropped and the instance had no `hinter` attribute.
    """

    def test_hinter_reaches_base_analysis(self):
        from smallworld.analyses.unstable.angr_nwbt import AngrNWBTAnalysis

        hinter = hinting.Hinter()
        analysis = AngrNWBTAnalysis(hinter, max_steps=10)
        self.assertIs(analysis.hinter, hinter)
        self.assertEqual(analysis.steps_left, 10)


class HinterSendTests(unittest.TestCase):
    """hinting.Hinter.send(): hot-path serialization guard (SW-078) and
    exception safety (SW-162)."""

    @staticmethod
    def _hint():
        return hinting.Hint(message="hello")

    def test_no_serialization_when_debug_disabled(self):
        # SW-078: with DEBUG output off, send() must not serialize the hint.
        with mock.patch(
            "smallworld.hinting.hinting.logger.isEnabledFor", return_value=False
        ):
            with mock.patch("smallworld.hinting.hinting.json.dumps") as dumps:
                hinting.Hinter().send(self._hint())
        dumps.assert_not_called()

    def test_serializes_when_debug_enabled(self):
        # Regression: DEBUG on still serializes the hint for the log line.
        with mock.patch(
            "smallworld.hinting.hinting.logger.isEnabledFor", return_value=True
        ):
            with mock.patch("smallworld.hinting.hinting.json.dumps") as dumps:
                hinting.Hinter().send(self._hint())
        dumps.assert_called_once()

    def test_keyboard_interrupt_propagates(self):
        # SW-162: a KeyboardInterrupt raised mid-serialization must propagate,
        # not be swallowed by the (previously bare) except.
        with mock.patch(
            "smallworld.hinting.hinting.logger.isEnabledFor", return_value=True
        ):
            with mock.patch(
                "smallworld.hinting.hinting.json.dumps", side_effect=KeyboardInterrupt
            ):
                with self.assertRaises(KeyboardInterrupt):
                    hinting.Hinter().send(self._hint())


class FieldDetectionFilterTests(unittest.TestCase):
    """FieldDetectionFilter must accept a hinter and register with it.

    Previously __init__ took no hinter (and called super().__init__()
    with no arguments, which the base Analysis rejects), and activate()
    called a nonexistent self.listen().
    """

    def _make_filter(self, hinter):
        from smallworld.analyses.field_detection.field_analysis import (
            FieldDetectionFilter,
        )

        # FieldDetectionFilter inherits the abstract Analysis.run, so give
        # it a trivial implementation to allow instantiation.
        class ConcreteFilter(FieldDetectionFilter):
            def run(self, machine):
                pass

        return ConcreteFilter(hinter)

    def test_init_stores_hinter(self):
        hinter = hinting.Hinter()
        filt = self._make_filter(hinter)
        self.assertIs(filt.hinter, hinter)
        self.assertEqual(filt.partial_ranges, {})

    def test_activate_registers_analyze_with_hinter(self):
        from smallworld.analyses.field_detection.hints import FieldEventHint

        hinter = hinting.Hinter()
        filt = self._make_filter(hinter)
        filt.activate()

        self.assertIn(FieldEventHint, hinter.callbacks)
        self.assertIn(filt.analyze, hinter.callbacks[FieldEventHint])

    def test_sent_field_event_hint_reaches_analyze(self):
        from smallworld.analyses.field_detection.hints import FieldEventHint

        hinter = hinting.Hinter()
        filt = self._make_filter(hinter)
        filt.activate()

        hint = FieldEventHint(
            message="unit-test field event",
            address=0x1000,
            size=4,
            pc=0x400000,
            access="read",
        )
        # analyze() pretty-prints every FieldEventHint via log.error.
        with self.assertLogs(
            "smallworld.analyses.field_detection.field_analysis", level="ERROR"
        ) as captured:
            hinter.send(hint)
        self.assertTrue(
            any("unit-test field event" in line for line in captured.output)
        )


@unittest.skipUnless(_STYX_AVAILABLE, "styx_emulator not installed")
class StyxInterruptDispatcherTests(unittest.TestCase):
    """Exactly one processor-level InterruptHook dispatcher is registered, and
    it fires BOTH the global and per-number handlers.

    Two properties are checked:

    - Only one InterruptHook is registered no matter which order hook_interrupt
      / hook_interrupts are called in (the old code registered a second one,
      double-firing every handler).
    - A hooked interrupt number runs the global handler AND the per-number
      handler (global first), matching the InterruptHookable contract as
      implemented by the Unicorn and Panda backends. The old dispatcher ran the
      per-number handler *instead of* the global one (SW-072), so a specific
      hook silently suppressed the catch-all.
    """

    def setUp(self):
        self.platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        self.emu = emulators.StyxEmulator(self.platform)
        self.per_calls = []
        self.glob_calls = []
        self.order = []

    def _per_handler(self, emu):
        self.per_calls.append(emu)
        self.order.append(("per",))
        return True

    def _glob_handler(self, emu, intno):
        self.glob_calls.append(intno)
        self.order.append(("glob", intno))
        return True

    def _capture_dispatchers(self, *hook_calls):
        """Run the given hook registrations, capturing InterruptHook uses.

        Returns the list of dispatcher callbacks wrapped in InterruptHook
        objects (one entry per processor-level registration).
        """
        import smallworld.emulators.styx.styx as styx_module

        captured = []
        registered = []

        def fake_interrupt_hook(cb):
            captured.append(cb)
            return ("interrupt-hook", cb)

        with mock.patch.object(
            styx_module, "InterruptHook", side_effect=fake_interrupt_hook
        ):
            with mock.patch.object(
                self.emu, "_register_styx_hook", side_effect=registered.append
            ):
                for call in hook_calls:
                    call()

        interrupt_registrations = [
            item
            for item in registered
            if isinstance(item, tuple) and item[0] == "interrupt-hook"
        ]
        self.assertEqual(len(captured), len(interrupt_registrations))
        return captured

    def _assert_both_fire(self, dispatcher):
        # A hooked interrupt number fires the global handler AND the per-number
        # handler, global first.
        dispatcher(object(), 3)
        self.assertEqual(self.per_calls, [self.emu])
        self.assertEqual(self.glob_calls, [3])
        self.assertEqual(self.order, [("glob", 3), ("per",)])

        # An unhooked number fires only the global handler (no per-number hook
        # for it), and does not re-fire the per-number handler.
        dispatcher(object(), 5)
        self.assertEqual(self.per_calls, [self.emu])
        self.assertEqual(self.glob_calls, [3, 5])
        self.assertEqual(self.order, [("glob", 3), ("per",), ("glob", 5)])

    def test_per_number_then_global_registers_single_dispatcher(self):
        dispatchers = self._capture_dispatchers(
            lambda: self.emu.hook_interrupt(3, self._per_handler),
            lambda: self.emu.hook_interrupts(self._glob_handler),
        )
        self.assertEqual(len(dispatchers), 1)
        self._assert_both_fire(dispatchers[0])

    def test_global_then_per_number_registers_single_dispatcher(self):
        dispatchers = self._capture_dispatchers(
            lambda: self.emu.hook_interrupts(self._glob_handler),
            lambda: self.emu.hook_interrupt(3, self._per_handler),
        )
        self.assertEqual(len(dispatchers), 1)
        self._assert_both_fire(dispatchers[0])

    def test_per_number_only_still_fires_without_global(self):
        # With no global hook registered, a hooked number still fires its
        # per-number handler (and nothing else).
        dispatchers = self._capture_dispatchers(
            lambda: self.emu.hook_interrupt(3, self._per_handler),
        )
        self.assertEqual(len(dispatchers), 1)
        dispatchers[0](object(), 3)
        self.assertEqual(self.per_calls, [self.emu])
        self.assertEqual(self.glob_calls, [])


class StyxStubProgramFdTests(unittest.TestCase):
    """The RawLoader stub tempfile handle is closed once its path is captured.

    Only the path is needed after target_program is set; leaving the handle
    open leaked a file descriptor until GC (SW-149).
    """

    def test_stub_handle_closed_but_file_retained(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.StyxEmulator(platform)
        # Handle is closed (no leaked fd)...
        self.assertTrue(emu._stub_program.closed)
        # ...but the file is retained on disk for the loader (delete=False).
        self.assertTrue(os.path.exists(emu._stub_program.name))


class RangeCollectionMissingRangesSignatureTests(unittest.TestCase):
    """get_missing_ranges takes a single (start, end) tuple.

    Documents the signature relied on by the fixed angr.py callbacks:
    the old call sites passed two separate ints, which TypeErrors.
    """

    def test_takes_single_range_tuple(self):
        rc = utils.RangeCollection()
        rc.add_range((0x1000, 0x2000))
        self.assertEqual(
            rc.get_missing_ranges((0x0, 0x3000)),
            [(0x0, 0x1000), (0x2000, 0x3000)],
        )

    def test_two_positional_ints_rejected(self):
        rc = utils.RangeCollection()
        rc.add_range((0x1000, 0x2000))
        with self.assertRaises(TypeError):
            rc.get_missing_ranges(0x0, 0x3000)


_GHIDRA_EMU_CACHE: typing.Dict[typing.Any, typing.Any] = {}


def _ensure_pyghidra_started() -> None:
    """Boot the pyghidra JVM, preloading the SymZ3 extension if possible.

    The SymbolicSummaryZ3 native libraries can only be registered before
    the JVM starts, and unittest may run a concrete-emulator test first,
    so every ghidra test boots the JVM through this helper.
    """
    import pyghidra

    if pyghidra.started():
        return
    try:
        from smallworld.emulators.ghidra import symz3_loader

        symz3_loader.ensure_loaded()
    except Exception:
        # SymZ3 extension unavailable; symbolic tests will error, but the
        # concrete-emulator tests can still run.
        pass
    if not pyghidra.started():
        pyghidra.start()


def _ghidra_concrete_emulator(arch: platforms.Architecture):
    """Return a cached concrete GhidraEmulator for a little-endian platform."""
    key = ("concrete", arch)
    if key not in _GHIDRA_EMU_CACHE:
        _ensure_pyghidra_started()
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        _GHIDRA_EMU_CACHE[key] = emulators.ghidra.GhidraEmulator(platform)
    return _GHIDRA_EMU_CACHE[key]


def _ghidra_symbolic_amd64_emulator():
    """Construct a fresh amd64 GhidraSymbolicEmulator (never cached)."""
    _ensure_pyghidra_started()
    platform = platforms.Platform(
        platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
    )
    return emulators.ghidra.GhidraSymbolicEmulator(platform)


class GhidraMemoryHookRangeGuardTests(unittest.TestCase):
    """ghidra emulators reject empty/inverted memory-hook ranges (SW-141).

    Ghidra manages its own hook dicts rather than the Q*MemoryHookable mixin,
    so it needs the same guard. Only the raising path is exercised, so the
    shared, cached concrete emulator is never mutated.
    """

    @staticmethod
    def _cb(*args):
        return None

    def test_concrete_rejects_empty_and_inverted_range(self):
        emu = _ghidra_concrete_emulator(platforms.Architecture.X86_64)
        with self.assertRaises(ValueError):
            emu.hook_memory_read(0x1000, 0x1000, self._cb)  # empty
        with self.assertRaises(ValueError):
            emu.hook_memory_write(0x2000, 0x1000, self._cb)  # inverted

    def test_symbolic_rejects_empty_and_inverted_range(self):
        emu = _ghidra_symbolic_amd64_emulator()
        with self.assertRaises(ValueError):
            emu.hook_memory_read(0x1000, 0x1000, self._cb)  # empty
        with self.assertRaises(ValueError):
            emu.hook_memory_read_symbolic(0x2000, 0x1000, self._cb)  # inverted
        with self.assertRaises(ValueError):
            emu.hook_memory_write_symbolic(0x3000, 0x3000, self._cb)  # empty


class GhidraDirectMemoryAccessTests(unittest.TestCase):
    """Any p-code op may reach memory at a fixed address through a varnode,
    not only LOAD, STORE and COPY; the Ghidra emulators treat each such
    instruction as one read and one write."""

    INC_0X2000 = bytes.fromhex("ff0500200000")  # inc dword [0x2000]
    MOV_0X2000_EAX = bytes.fromhex("a300200000")  # mov [0x2000], eax
    INC_0X9000 = bytes.fromhex("ff0500900000")  # inc dword [0x9000]

    def _emulators(self, code):
        for cls in (emulators.GhidraEmulator, emulators.GhidraSymbolicEmulator):
            emu = cls(
                platforms.Platform(
                    platforms.Architecture.X86_32, platforms.Byteorder.LITTLE
                )
            )
            emu.map_memory(0x1000, 0x1000)
            emu.map_memory(0x2000, 0x1000)
            emu.write_code(0x1000, code)
            emu.write_register("pc", 0x1000)
            yield cls.__name__, emu

    def _hook(self, emu, start, end, read=None):
        accesses = []

        def on_read(emu, addr, size, data):
            accesses.append(("R", addr, bytes(data)))
            return read

        def on_write(emu, addr, size, data):
            accesses.append(("W", addr, bytes(data)))

        emu.hook_memory_read(start, end, on_read)
        emu.hook_memory_write(start, end, on_write)
        return accesses

    def test_read_modify_write_is_one_read_and_one_write(self):
        # inc's p-code reads the varnode to add and for its flags, and again
        # once written.
        for name, emu in self._emulators(self.INC_0X2000):
            emu.write_memory(0x2000, (5).to_bytes(4, "little"))
            accesses = self._hook(emu, 0x2000, 0x2004)
            emu.step_instruction()
            self.assertEqual(
                accesses,
                [
                    ("R", 0x2000, (5).to_bytes(4, "little")),
                    ("W", 0x2000, (6).to_bytes(4, "little")),
                ],
                name,
            )
            self.assertEqual(emu.read_memory(0x2000, 4), (6).to_bytes(4, "little"))

    def test_read_hook_supplies_what_the_instruction_reads(self):
        for name, emu in self._emulators(self.INC_0X2000):
            emu.write_memory(0x2000, (5).to_bytes(4, "little"))
            accesses = self._hook(emu, 0x2000, 0x2004, read=b"\xff\xff\xff\xff")
            emu.step_instruction()
            self.assertEqual(accesses[-1], ("W", 0x2000, b"\0\0\0\0"), name)
            self.assertEqual(emu.read_memory(0x2000, 4), b"\0\0\0\0", name)
            # ZF, from the incremented value, not from a second hooked read.
            self.assertEqual(emu.read_sleigh_register("ZF"), 1, name)

    def test_direct_write_lands(self):
        # The symbolic emulator once ran the write hooks and dropped the
        # write.
        for name, emu in self._emulators(self.MOV_0X2000_EAX):
            emu.write_register("eax", 0x11223344)
            accesses = self._hook(emu, 0x2000, 0x2004)
            emu.step_instruction()
            self.assertEqual(accesses, [("W", 0x2000, bytes.fromhex("44332211"))])
            self.assertEqual(emu.read_memory(0x2000, 4), bytes.fromhex("44332211"))

    def test_unmapped_read_modify_write_is_refused(self):
        for name, emu in self._emulators(self.INC_0X9000):
            with self.assertRaises(exceptions.EmulationReadUnmappedFailure, msg=name):
                emu.step_instruction()

    def test_harvard_read_modify_write(self):
        # 8051 `orl 0x30, #0x01` ORs into internal RAM directly.
        from smallworld.platforms.defs.mcs51 import MCS51_IDATA_BASE

        emu = emulators.GhidraEmulator(
            platforms.Platform(platforms.Architecture.MCS51, platforms.Byteorder.BIG)
        )
        emu.map_memory(0, 0x100)
        emu.write_code(0, bytes.fromhex("433001"))
        emu.write_register("pc", 0)
        address = MCS51_IDATA_BASE + 0x30
        emu.write_memory(address, b"\x04")
        accesses = self._hook(emu, address, address + 1)
        emu.step_instruction()
        self.assertEqual(accesses, [("R", address, b"\x04"), ("W", address, b"\x05")])
        self.assertEqual(emu.read_memory(address, 1), b"\x05")


class GhidraArmFramePointerAliasTests(unittest.TestCase):
    """The ghidra ARM machdef bound "fp" to r10; ARM's frame pointer is r11."""

    @classmethod
    def setUpClass(cls):
        cls.emu = _ghidra_concrete_emulator(platforms.Architecture.ARM_V7A)

    def test_fp_maps_to_r11_in_register_map(self):
        regs = self.emu.machdef._registers
        self.assertEqual(regs["fp"], "r11")
        self.assertEqual(regs["r11"], "r11")
        # The stack-limit alias must still resolve to r10.
        self.assertEqual(regs["sl"], "r10")
        self.assertEqual(regs["r10"], "r10")

    def test_fp_write_aliases_r11_not_r10(self):
        emu = self.emu
        emu.write_register("r10", 0xAAAA5555)
        emu.write_register("r11", 0)
        emu.write_register("fp", 0xDEADBEEF)
        self.assertEqual(emu.read_register("r11"), 0xDEADBEEF)
        self.assertEqual(emu.read_register("fp"), 0xDEADBEEF)
        self.assertEqual(emu.read_register("r10"), 0xAAAA5555)


class GhidraDefaultSpaceCacheTests(unittest.TestCase):
    """GhidraEmulator must cache the default address space at construction."""

    def test_default_space_cached_at_construction(self):
        emu = _ghidra_concrete_emulator(platforms.Architecture.X86_64)
        self.assertTrue(
            hasattr(emu, "_default_space"),
            "GhidraEmulator has no _default_space attribute",
        )
        expected = emu.machdef.language.getDefaultSpace()
        self.assertEqual(
            int(emu._default_space.getSpaceID()), int(expected.getSpaceID())
        )
        self.assertTrue(emu._default_space.equals(expected))


class GhidraMultiByteBoundsCheckTests(unittest.TestCase):
    """Read/write guards must validate every byte of a multi-byte access.

    The old guard called ``contains_value(addr)``, which only checks the
    starting byte, so an access beginning inside a region but running off its
    end straddled into unmapped memory without raising. ``_require_mapped``
    validates the whole span and reports the first unmapped byte.
    """

    @classmethod
    def setUpClass(cls):
        cls.emu = _ghidra_concrete_emulator(platforms.Architecture.X86_64)

    @staticmethod
    def _map(*ranges):
        mm = utils.RangeCollection()
        for r in ranges:
            mm.add_range(r)
        return mm

    def _run_with_map(self, mm, fn):
        # Swap in a private memory map so the shared cached emulator is never
        # polluted, then restore it.
        saved = self.emu._memory_map
        self.emu._memory_map = mm
        try:
            return fn(self.emu)
        finally:
            self.emu._memory_map = saved

    def test_multibyte_read_straddling_region_end_is_rejected(self):
        def check(emu):
            # Fully inside the region: must not raise.
            emu._require_mapped(
                0x1000, 4, exceptions.EmulationReadUnmappedFailure, "Read"
            )
            # Last mapped byte is 0x1FFF; a 4-byte read from 0x1FFE runs to
            # 0x2002, off the end of the region.
            with self.assertRaises(exceptions.EmulationReadUnmappedFailure) as cm:
                emu._require_mapped(
                    0x1FFE, 4, exceptions.EmulationReadUnmappedFailure, "Read"
                )
            # Reports the first unmapped byte, not the (mapped) start address.
            self.assertEqual(cm.exception.address, 0x2000)

        self._run_with_map(self._map((0x1000, 0x2000)), check)

    def test_multibyte_write_straddling_region_end_is_rejected(self):
        def check(emu):
            with self.assertRaises(exceptions.EmulationWriteUnmappedFailure):
                emu._require_mapped(
                    0x1FFC, 8, exceptions.EmulationWriteUnmappedFailure, "Write"
                )

        self._run_with_map(self._map((0x1000, 0x2000)), check)

    def test_access_spanning_a_hole_between_regions_is_rejected(self):
        def check(emu):
            # Two regions with a one-page gap; an 8-byte read at the end of the
            # first region crosses the hole.
            with self.assertRaises(exceptions.EmulationReadUnmappedFailure) as cm:
                emu._require_mapped(
                    0x1FFC, 8, exceptions.EmulationReadUnmappedFailure, "Read"
                )
            self.assertEqual(cm.exception.address, 0x2000)

        self._run_with_map(self._map((0x1000, 0x2000), (0x3000, 0x4000)), check)

    def test_single_unmapped_byte_still_rejected(self):
        def check(emu):
            with self.assertRaises(exceptions.EmulationReadUnmappedFailure):
                emu._require_mapped(
                    0x3000, 1, exceptions.EmulationReadUnmappedFailure, "Read"
                )

        self._run_with_map(self._map((0x1000, 0x2000)), check)

    def test_wide_access_into_narrow_hooked_region_is_allowed(self):
        # An MMIO model registers its region both in the memory map (at its
        # true, possibly sub-word size) and as a ranged access hook. The model
        # owns the access, so a wider-than-region load/store beginning inside
        # the hook must NOT raise -- even though the trailing bytes fall outside
        # the mapped region. (Regression: the integration corpus signals success
        # by reading a 1-byte sentinel with a word-sized load.)
        def check(emu):
            hook = (0x3000, 0x3001)
            # 4-byte read starting on the 1-byte hooked region: allowed.
            emu._require_mapped(
                0x3000,
                4,
                exceptions.EmulationReadUnmappedFailure,
                "Read",
                [hook],
            )
            # Same for a write.
            emu._require_mapped(
                0x3000,
                8,
                exceptions.EmulationWriteUnmappedFailure,
                "Write",
                [hook],
            )

        self._run_with_map(self._map((0x1000, 0x2000), (0x3000, 0x3001)), check)

    def test_wide_access_outside_hooked_region_still_rejected(self):
        # The exemption keys off the access's starting byte. A read that begins
        # in plain RAM and runs off its end is rejected even when an unrelated
        # hooked region exists elsewhere.
        def check(emu):
            with self.assertRaises(exceptions.EmulationReadUnmappedFailure) as cm:
                emu._require_mapped(
                    0x1FFE,
                    4,
                    exceptions.EmulationReadUnmappedFailure,
                    "Read",
                    [(0x3000, 0x3001)],
                )
            self.assertEqual(cm.exception.address, 0x2000)

        self._run_with_map(self._map((0x1000, 0x2000), (0x3000, 0x3001)), check)


class GhidraMips64DelaySlotMnemonicTests(unittest.TestCase):
    """A missing comma fused "bne", "bnez" into one "bnebnez" entry."""

    def test_bne_and_bnez_are_separate_entries(self):
        # Importing the machdef package requires a running JVM.
        _ensure_pyghidra_started()
        from smallworld.emulators.ghidra.machdefs.mips64 import MIPS64MachineDef

        opcodes = MIPS64MachineDef._delay_slot_opcodes
        self.assertIn("bne", opcodes)
        self.assertIn("bnez", opcodes)
        self.assertNotIn("bnebnez", opcodes)


class GhidraNegativeRegisterWriteTests(unittest.TestCase):
    """Negative register writes must wrap via two's complement.

    The old write path passed the raw int to int.to_bytes, which raises
    OverflowError for any negative value.
    """

    @classmethod
    def setUpClass(cls):
        cls.emu = _ghidra_concrete_emulator(platforms.Architecture.X86_64)

    def test_write_negative_one_to_rax(self):
        self.emu.write_register("rax", -1)
        self.assertEqual(self.emu.read_register("rax"), 0xFFFFFFFFFFFFFFFF)

    def test_write_negative_two_to_rax(self):
        self.emu.write_register("rax", -2)
        self.assertEqual(self.emu.read_register("rax"), 0xFFFFFFFFFFFFFFFE)

    def test_write_negative_one_to_eax(self):
        self.emu.write_register("eax", -1)
        self.assertEqual(self.emu.read_register("eax"), 0xFFFFFFFF)


class GhidraThumbOnlyPcTests(unittest.TestCase):
    """M-profile pc writes drop the Thumb bit on both Ghidra emulators.

    The Thumb-only language decodes at whatever pc holds, so an odd pc, such
    as a model's return through lr, faulted as a misaligned fetch.
    """

    M_PROFILES = (
        platforms.Architecture.ARM_V6M,
        platforms.Architecture.ARM_V7M,
        platforms.Architecture.ARM_V8M,
    )

    # movs r0, #1; movs r1, #2; nop
    MOVS = bytes.fromhex("0120022100bf")
    # bl 0x1100; movs r0, #5
    CALL = bytes.fromhex("00f07ef80520")

    def emulator(self, cls, arch, code):
        _ensure_pyghidra_started()
        emu = cls(platforms.Platform(arch, platforms.Byteorder.LITTLE))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        return emu

    def test_odd_pc_write_steps_thumb_code(self):
        for cls in (
            emulators.ghidra.GhidraEmulator,
            emulators.ghidra.GhidraSymbolicEmulator,
        ):
            for arch in self.M_PROFILES:
                with self.subTest(emulator=cls.__name__, arch=arch.name):
                    emu = self.emulator(cls, arch, self.MOVS)
                    emu.write_register("r0", 0)
                    emu.write_register("pc", 0x1001)
                    self.assertEqual(emu.read_register("pc"), 0x1000)
                    emu.step()
                    self.assertEqual(emu.read_register("pc"), 0x1002)
                    self.assertEqual(emu.read_register("r0"), 1)

    def test_symbolic_function_hook_returns_through_lr(self):
        for arch in self.M_PROFILES:
            with self.subTest(arch=arch.name):
                emu = self.emulator(
                    emulators.ghidra.GhidraSymbolicEmulator, arch, self.CALL
                )
                emu.write_register("r0", 0)
                emu.write_register("pc", 0x1000)
                emu.add_exit_point(0x1006)
                lrs = []

                def model(emu):
                    lrs.append(emu.read_register("lr"))
                    emu.write_register("pc", emu.read_register("lr"))

                emu.hook_function(0x1100, model)
                emu.run()
                self.assertEqual(lrs, [0x1005])
                self.assertEqual(emu.read_register("r0"), 5)

    def test_m_profile_is_thumb_only(self):
        for arch in self.M_PROFILES:
            with self.subTest(arch=arch.name):
                emu = self.emulator(emulators.ghidra.GhidraEmulator, arch, self.MOVS)
                self.assertTrue(emu.get_isa_mode())
                emu.set_isa_mode(1)
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.set_isa_mode(0)


class GhidraThumbTests(unittest.TestCase):
    """On A- and R-profile, an odd pc enters Thumb state on both Ghidra
    emulators, as on Unicorn and angr, and get_isa_mode/set_isa_mode work.

    Ghidra picks ARM or Thumb decoding from its TMode context register, so an
    odd pc used to be fetched as is and fault as misaligned.
    """

    EMULATORS = (
        emulators.ghidra.GhidraEmulator,
        emulators.ghidra.GhidraSymbolicEmulator,
    )

    # (architecture, byte order, Thumb code is big-endian (BE32))
    PLATFORMS = (
        (platforms.Architecture.ARM_V4T, platforms.Byteorder.LITTLE, False),
        (platforms.Architecture.ARM_V5T, platforms.Byteorder.BIG, True),
        (platforms.Architecture.ARM_V6K, platforms.Byteorder.LITTLE, False),
        (platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE, False),
        (platforms.Architecture.ARM_V7A, platforms.Byteorder.BIG, False),
        (platforms.Architecture.ARM_V7R, platforms.Byteorder.LITTLE, False),
        (platforms.Architecture.ARM_V8A, platforms.Byteorder.LITTLE, False),
        (platforms.Architecture.ARM_V8R, platforms.Byteorder.BIG, False),
    )

    # movs r0, #1; movs r1, #2; nop
    MOVS = "2001" "2102" "bf00"
    # bl 0x1100; movs r0, #5
    CALL = "f000" "f87e" "2005"

    def emulator(self, cls, arch, byteorder, be32, halfwords):
        _ensure_pyghidra_started()
        code = bytes.fromhex(halfwords)
        if not be32:
            code = b"".join(code[i : i + 2][::-1] for i in range(0, len(code), 2))
        emu = cls(platforms.Platform(arch, byteorder))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.write_register("r0", 0)
        emu.write_register("r1", 0)
        return emu

    def cases(self):
        """(subtest parameters, emulator factory) for each emulator and platform"""
        return [
            (
                dict(emulator=cls.__name__, arch=arch.name, byteorder=byteorder.name),
                functools.partial(self.emulator, cls, arch, byteorder, be32),
            )
            for cls in self.EMULATORS
            for arch, byteorder, be32 in self.PLATFORMS
        ]

    def test_odd_pc_write_enters_thumb(self):
        for params, make in self.cases():
            with self.subTest(**params):
                emu = make(self.MOVS)
                self.assertFalse(emu.get_isa_mode())
                emu.write_register("pc", 0x1001)
                self.assertTrue(emu.get_isa_mode())
                self.assertEqual(emu.read_register("pc"), 0x1000)
                emu.step()
                self.assertEqual(emu.read_register("pc"), 0x1002)
                self.assertEqual(emu.read_register("r0"), 1)
                # Writing back the even pc keeps Thumb state, as on Unicorn.
                emu.write_register("pc", 0x1002)
                self.assertTrue(emu.get_isa_mode())
                emu.step()
                self.assertEqual(emu.read_register("r1"), 2)

    def test_set_thumb(self):
        for params, make in self.cases():
            with self.subTest(**params):
                emu = make(self.MOVS)
                emu.write_register("pc", 0x1000)
                emu.set_isa_mode(1)
                self.assertTrue(emu.get_isa_mode())
                emu.step()
                self.assertEqual(emu.read_register("r0"), 1)
                emu.set_isa_mode(0)
                self.assertFalse(emu.get_isa_mode())
                self.assertEqual(emu.read_register("pc"), 0x1002)

    def test_function_hook_returns_into_thumb_code(self):
        for params, make in self.cases():
            with self.subTest(**params):
                emu = make(self.CALL)
                emu.write_register("pc", 0x1001)
                emu.add_exit_point(0x1006)
                lrs = []

                def model(emu):
                    lrs.append(emu.read_register("lr"))
                    emu.write_register("pc", emu.read_register("lr"))

                emu.hook_function(0x1100, model)
                emu.run()
                self.assertEqual(lrs, [0x1005])
                self.assertEqual(emu.read_register("r0"), 5)

    def test_cpsr_t_bit_is_thumb_state(self):
        for params, make in self.cases():
            with self.subTest(**params):
                emu = make(self.MOVS)
                emu.write_register("pc", 0x1001)
                self.assertEqual(emu.read_register("cpsr") & 0x20, 0x20)
                cpsr = emu.read_register("cpsr")
                emu.write_register("cpsr", cpsr & ~0x20)
                self.assertFalse(emu.get_isa_mode())
                emu.write_register("cpsr", cpsr)
                self.assertTrue(emu.get_isa_mode())
                emu.step()
                self.assertEqual(emu.read_register("r0"), 1)

    def test_v4_has_no_thumb(self):
        _ensure_pyghidra_started()
        for cls in self.EMULATORS:
            with self.subTest(emulator=cls.__name__):
                emu = cls(
                    platforms.Platform(
                        platforms.Architecture.ARM_V4, platforms.Byteorder.LITTLE
                    )
                )
                # ARMv4 has one instruction set, so no ISA mode to read or set.
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.get_isa_mode()
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.set_isa_mode(1)
                # cpsr's T bit has nothing to select.
                emu.write_register("cpsr", 0x30)

    def test_get_thumb_needs_arm32(self):
        for arch in (platforms.Architecture.AARCH64, platforms.Architecture.X86_64):
            with self.subTest(arch=arch.name):
                emu = _ghidra_concrete_emulator(arch)
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.get_isa_mode()
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.set_isa_mode(1)


class _GhidraFakeConcretePair:
    """Stand-in for a Java Pair<byte[], SymValueZ3> with no symbolic side.

    GhidraSymbolicEmulator.read_memory_symbolic's concrete fallback only
    runs when SymZ3 returns a null symbolic side, which the public write
    paths never produce; this fake drives that branch deterministically.
    """

    def __init__(self, raw: bytes):
        self._raw = raw

    def getLeft(self):
        return self._raw

    def getRight(self):
        return None


class GhidraSymbolicMemoryBVWidthTests(unittest.TestCase):
    """read_memory_symbolic returns a full-width BV holding the byte sequence.

    Per the documented contract (state.py) it returns the bytes in memory
    order -- first byte most significant -- so it agrees with angr (the
    oracle) and the triton emulator, rather than the platform-endianness
    integer SymZ3 stores internally.
    """

    @classmethod
    def setUpClass(cls):
        cls.emu = _ghidra_symbolic_amd64_emulator()

    def test_concrete_fallback_returns_byte_sequence(self):
        emu = self.emu
        data = bytes(range(0x11, 0x19))
        emu.map_memory(0x4000, 0x1000)
        original = emu._read_memory_pair
        emu._read_memory_pair = lambda address, size: _GhidraFakeConcretePair(data)
        try:
            bv = emu.read_memory_symbolic(0x4000, len(data))
        finally:
            emu._read_memory_pair = original
        self.assertFalse(bv.symbolic)
        self.assertEqual(bv.size(), len(data) * 8)
        self.assertEqual(bv.concrete_value, int.from_bytes(data, "big"))

    def test_written_memory_reads_back_as_byte_sequence(self):
        emu = self.emu
        data = b"\x99\x88\x77\x66\x55\x44\x33\x22"
        emu.map_memory(0x5000, 0x1000)
        emu.write_memory_content(0x5000, data)
        bv = emu.read_memory_symbolic(0x5000, len(data))
        self.assertFalse(bv.symbolic)
        self.assertEqual(bv.size(), len(data) * 8)
        self.assertEqual(bv.concrete_value, int.from_bytes(data, "big"))
        # read_memory_content returns the raw bytes; read_memory_symbolic is
        # the same bytes in memory order (first byte most significant).
        self.assertEqual(
            bv.concrete_value,
            int.from_bytes(emu.read_memory_content(0x5000, len(data)), "big"),
        )


class GhidraUndecodableInstructionTests(unittest.TestCase):
    """Both Ghidra emulators report an instruction their language cannot
    decode as EmulationExecInvalidFailure, rather than letting Ghidra's
    DecodePcodeExecutionException escape. RH850's rotl is not in Ghidra's
    V850 language."""

    CODE = 0x1000
    ROTL = bytes.fromhex("e337c438")  # rotl 3, r6, r7

    def _check(self, emulator_class):
        _ensure_pyghidra_started()
        platform = platforms.Platform(
            platforms.Architecture.V850, platforms.Byteorder.LITTLE
        )
        emu = emulator_class(platform)
        emu.map_memory(self.CODE, 0x1000)
        emu.write_memory_content(self.CODE, self.ROTL)
        emu.write_register("pc", self.CODE)
        with self.assertRaises(exceptions.EmulationExecInvalidFailure) as ctx:
            emu.step_instruction()
        self.assertEqual(ctx.exception.pc, self.CODE)

    def test_concrete(self):
        self._check(emulators.ghidra.GhidraEmulator)

    def test_symbolic(self):
        self._check(emulators.ghidra.GhidraSymbolicEmulator)


class GhidraSymbolicStoreTrackingTests(unittest.TestCase):
    """STOREs of user-symbolic values must be tracked for later reads.

    Executes ``mov qword ptr [0x2000], rax`` with rax labeled symbolic.
    The store's destination range must be recorded so read_memory_content
    runs the precise symbolic check (and raises) instead of silently
    returning stale concrete bytes.
    """

    CODE = 0x1000
    DATA = 0x2000
    LABEL = "stored_rax"

    @classmethod
    def setUpClass(cls):
        cls.emu = _ghidra_symbolic_amd64_emulator()
        # mov qword ptr [0x2000], rax
        insn = bytes.fromhex("48890425" + "00200000")
        cls.emu.map_memory(cls.CODE, 0x1000)
        cls.emu.map_memory(cls.DATA, 0x1000)
        cls.emu.write_memory_content(cls.CODE, insn)
        cls.emu.write_register("pc", cls.CODE)
        cls.emu.write_register_label("rax", cls.LABEL)
        cls.emu.step_instruction()

    def test_symbolic_store_range_is_recorded(self):
        self.assertIn((self.DATA, self.DATA + 8), self.emu._symbolic_store_ranges)

    def test_read_memory_content_after_symbolic_store_raises(self):
        # Ghidra's native STORE writes the symbolic side in a form the
        # state accessor does not reproduce on read-back, so overlay the
        # value the store semantically wrote (public API); the range
        # tracked during the step must then force the precise symbolic
        # check, which raises.
        self.emu.write_memory_content(
            self.DATA, claripy.BVS(self.LABEL, 64, explicit_name=True)
        )
        with self.assertRaises(exceptions.SymbolicValueError):
            self.emu.read_memory_content(self.DATA, 8)


class GhidraSymbolicWriteHookByteOrderTests(unittest.TestCase):
    """Symbolic write hooks must observe values in platform byte order.

    Executes ``mov qword ptr [0x2000], 0x11223344`` (fully concrete data)
    with a global symbolic write hook installed; the hook must see the
    little-endian 0x11223344. Guards the write-breakpoint hook path whose
    concrete fallback was rebuilt in platform byte order; SymZ3 currently
    populates the symbolic side for immediate stores, so this exercises
    the hook plumbing rather than the (unreachable) null-side fallback.
    """

    def test_concrete_store_hook_sees_platform_order_value(self):
        emu = _ghidra_symbolic_amd64_emulator()
        # mov qword ptr [0x2000], 0x11223344
        insn = bytes.fromhex("48C70425" + "00200000" + "44332211")
        emu.map_memory(0x1000, 0x1000)
        emu.map_memory(0x2000, 0x1000)
        emu.write_memory_content(0x1000, insn)
        emu.write_register("pc", 0x1000)
        seen = []
        emu.hook_memory_writes_symbolic(
            lambda e, addr, size, value: seen.append((addr, size, value))
        )
        emu.step_instruction()
        self.assertEqual(len(seen), 1)
        addr, size, value = seen[0]
        self.assertEqual(addr, 0x2000)
        self.assertEqual(size, 8)
        self.assertFalse(value.symbolic)
        self.assertEqual(value.size(), 64)
        self.assertEqual(value.concrete_value, 0x11223344)


_GHIDRA_CONCRETE_THEN_SYMBOLIC = """
from smallworld import emulators, platforms

platform = platforms.Platform(platforms.Architecture.X86_64, platforms.Byteorder.LITTLE)
emulators.ghidra.GhidraEmulator(platform)
emulators.ghidra.GhidraSymbolicEmulator(platform)
"""


class GhidraEmulatorStartOrderTests(unittest.TestCase):
    """A GhidraSymbolicEmulator must work after a GhidraEmulator started the JVM.

    The SymbolicSummaryZ3 native libraries can only be registered before the
    JVM starts, so the concrete factory has to prepare them too. This needs a
    fresh JVM, so it runs in a subprocess.
    """

    def test_symbolic_after_concrete(self):
        cmd = ["python3", "-c", _GHIDRA_CONCRETE_THEN_SYMBOLIC]
        result = subprocess.run(
            wrap_python_command(cmd),
            cwd=os.path.abspath(os.path.dirname(__file__)),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())


class GhidraSymbolicUseropTests(unittest.TestCase):
    """The symbolic Ghidra emulator runs the userops SmallWorld implements.

    ``crc32w`` lifts to a Crc32Calc userop Ghidra's emulator doesn't
    implement. SmallWorld runs it on concrete values, and refuses an argument
    that depends on a symbolic input.
    """

    CODE = 0x1000
    CRC32W = bytes.fromhex("401041e1")  # crc32w r1, r1, r0

    def _emulator(self):
        _ensure_pyghidra_started()
        platform = platforms.Platform(
            platforms.Architecture.ARM_V8A, platforms.Byteorder.LITTLE
        )
        emu = emulators.ghidra.GhidraSymbolicEmulator(platform)
        emu.map_memory(self.CODE, 0x1000)
        emu.write_memory_content(self.CODE, self.CRC32W)
        emu.write_register("pc", self.CODE)
        emu.write_register("r0", 0x12345678)
        emu.write_register("r1", 0xFFFFFFFF)
        return emu

    def test_runs_userop_on_concrete_values(self):
        emu = self._emulator()
        emu.step_instruction()
        # crc32w applies no inversion, so from all ones it gives zlib's CRC-32
        # inverted.
        expected = zlib.crc32((0x12345678).to_bytes(4, "little")) ^ 0xFFFFFFFF
        self.assertEqual(emu.read_register("r1"), expected)

    def test_refuses_symbolic_argument(self):
        emu = self._emulator()
        emu.write_register_label("r0", "crc_input")
        with self.assertRaisesRegex(exceptions.SymbolicValueError, "Crc32Calc"):
            emu.step_instruction()

    def test_runs_a_userop_that_decodes_the_instruction(self):
        # vrinta lifts to cdp2's coprocessor_function2, whose implementation
        # reads the instruction's bytes and registers from the emulator.
        emu = self._emulator()
        emu.write_memory_content(self.CODE, bytes.fromhex("400ab8fe"))
        emu.write_register("s0", int.from_bytes(struct.pack("<f", -2.5), "little"))
        emu.step_instruction()
        self.assertEqual(
            struct.unpack("<f", emu.read_register("s0").to_bytes(4, "little"))[0],
            -3.0,
        )


class GhidraSymbolicSelfLoopTests(unittest.TestCase):
    """The symbolic Ghidra emulator halts on an instruction that jumps to
    itself and changes nothing else, which would run the same way forever.

    An instruction that returns to its own address having changed something
    keeps running, as the concrete emulator does.
    """

    CODE = 0x1000
    STACK = 0x8000

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()

    def _emulator(self, code):
        emu = _ghidra_symbolic_amd64_emulator()
        emu.map_memory(self.CODE, 0x1000)
        emu.write_memory_content(self.CODE, code)
        emu.map_memory(self.STACK, 0x1000)
        emu.write_register("rsp", self.STACK + 0x1000)
        emu.write_register("rip", self.CODE)
        return emu

    def _run(self, emu, exit_point):
        emu.add_exit_point(exit_point)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass

    def test_halts_on_jump_to_itself(self):
        for name, code in (("hlt", "f4"), ("jmp .", "ebfe")):
            with self.subTest(name):
                emu = self._emulator(bytes.fromhex(code))
                with self.assertRaises(exceptions.EmulationExitpoint):
                    emu.step_instruction()
                self.assertEqual(emu.read_register("rip"), self.CODE)

    def test_rep_runs_every_iteration(self):
        # rep stosb repeats itself with goto inst_start, once per byte.
        emu = self._emulator(bytes.fromhex("f3aa"))  # rep stosb
        emu.write_register("rcx", 4)
        emu.write_register("rdi", self.STACK)
        emu.write_register("rax", 0x41)
        self._run(emu, self.CODE + 2)
        self.assertEqual(emu.read_register("rip"), self.CODE + 2)
        self.assertEqual(emu.read_register("rcx"), 0)
        self.assertEqual(emu.read_memory_content(self.STACK, 5), b"AAAA\x00")

    def test_return_to_an_identical_return(self):
        # A recursive call directly before its ret returns, from the inner
        # ret, to the outer one at the same address.
        #     call f; nop; f: dec rdi; jz 1f; call f; 1: ret
        code = bytes.fromhex("e801000000" "90" "48ffcf" "7405" "e8f6ffffff" "c3")
        emu = self._emulator(code)
        emu.write_register("rdi", 3)
        self._run(emu, self.CODE + 5)
        self.assertEqual(emu.read_register("rip"), self.CODE + 5)
        self.assertEqual(emu.read_register("rsp"), self.STACK + 0x1000)


class GhidraUpstreamCanaryTests(unittest.TestCase):
    """Ghidra still has the userops SmallWorld runs, and still can't run them.

    A failure after an upgrade means Ghidra changed: review the machine
    definition's ``userops`` or ``nop_userops``, which may now be redundant or
    never match, rather than changing the test to pass.
    """

    # Ghidra's setISAMode fails on the v4 language, which has no TMode, so
    # SmallWorld deliberately runs it as a no-op there.
    DELIBERATE_OVERRIDES = {(platforms.Architecture.ARM_V4, "setISAMode")}

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()
        from ghidra.pcode.emu import PcodeEmulator

        from smallworld.emulators.ghidra.machdefs.machdef import GhidraMachineDef

        cls.machdefs = []
        for arch in platforms.Architecture:
            if not arch.name.startswith(("ARM", "AARCH64")):
                continue
            for byteorder in (platforms.Byteorder.LITTLE, platforms.Byteorder.BIG):
                platform = platforms.Platform(arch, byteorder)
                try:
                    machdef = GhidraMachineDef.for_platform(platform)
                except ValueError:
                    continue
                language = machdef.language
                declared = {
                    str(language.getUserDefinedOpName(i))
                    for i in range(language.getNumberOfUserDefinedOpNames())
                }
                library = PcodeEmulator(language).newThread().getUseropLibrary()
                native = {str(name) for name in library.getUserops().keySet()}
                cls.machdefs.append((platform, machdef, declared, native))

    def test_every_userop_is_declared_by_a_language(self):
        # Crc32Calc is in every ARM machdef but only the v8 languages have it.
        declared = set().union(*(entry[2] for entry in self.machdefs))
        for platform, machdef, _, _ in self.machdefs:
            for name in set(machdef.userops) | set(machdef.nop_userops):
                with self.subTest(platform=str(platform), userop=name):
                    self.assertIn(
                        name,
                        declared,
                        "No Ghidra language declares this userop now: review "
                        f"{type(machdef).__name__}'s userops",
                    )

    def test_ghidra_runs_none_of_the_userops_smallworld_runs(self):
        for platform, machdef, _, native in self.machdefs:
            for name in set(machdef.userops) | set(machdef.nop_userops):
                if (platform.architecture, name) in self.DELIBERATE_OVERRIDES:
                    continue
                with self.subTest(platform=str(platform), userop=name):
                    self.assertNotIn(
                        name,
                        native,
                        "Ghidra's emulator runs this userop now: review "
                        f"{type(machdef).__name__}'s userops",
                    )


class GhidraAArch64Crc32Tests(unittest.TestCase):
    """AArch64's crc32 and crc32c run on Ghidra.

    They lift to crc32b, crc32h, crc32w and crc32x userops, with the
    polynomial as an argument, which Ghidra's emulator doesn't implement.
    """

    # crc32{b,h,w,x} w0, w1, {w2,w2,w2,x2}; crc32c sets bit 12.
    ENCODINGS = {"b": 0x1AC24020, "h": 0x1AC24420, "w": 0x1AC24820, "x": 0x9AC24C20}
    SIZES = {"b": 1, "h": 2, "w": 4, "x": 8}
    FORMS = ("crc32b", "crc32h", "crc32w", "crc32x")
    FORMS += ("crc32cb", "crc32ch", "crc32cw", "crc32cx")

    def emulator(self, cls, byteorder=platforms.Byteorder.LITTLE):
        _ensure_pyghidra_started()
        emu = cls(platforms.Platform(platforms.Architecture.AARCH64, byteorder))
        emu.map_memory(0x1000, 0x1000)
        return emu

    def crc(self, emu, form, acc, value):
        word = self.ENCODINGS[form[-1]] | (0x1000 if form.startswith("crc32c") else 0)
        # Ghidra caches what it decodes, so each form gets its own address.
        address = 0x1000 + 4 * self.FORMS.index(form)
        # Instructions are little-endian on big-endian AArch64 too.
        emu.write_memory_content(address, word.to_bytes(4, "little"))
        emu.write_register("x1", acc)
        emu.write_register("x2", value)
        emu.write_register("pc", address)
        emu.step_instruction()
        return emu.read_register("x0") & 0xFFFFFFFF

    def test_crc32_matches_zlib(self):
        emu = self.emulator(emulators.ghidra.GhidraEmulator)
        value = 0x0123456789ABCDEF
        for form, size in self.SIZES.items():
            with self.subTest(form=f"crc32{form}"):
                data = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
                # zlib inverts before and after; the instruction doesn't.
                expected = zlib.crc32(data, 0x5A5A5A5A ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
                self.assertEqual(
                    self.crc(emu, f"crc32{form}", 0x5A5A5A5A, value), expected
                )

    def test_crc32c_check_value(self):
        # CRC-32C of "123456789" is 0xE3069283, starting from and inverting
        # with all ones.
        emu = self.emulator(emulators.ghidra.GhidraEmulator)
        for chunks in (("x", "b"), ("w", "h", "h", "b")):
            with self.subTest(forms=chunks):
                acc, data = 0xFFFFFFFF, b"123456789"
                for form in chunks:
                    size = self.SIZES[form]
                    chunk, data = data[:size], data[size:]
                    acc = self.crc(
                        emu, f"crc32c{form}", acc, int.from_bytes(chunk, "little")
                    )
                self.assertEqual(acc ^ 0xFFFFFFFF, 0xE3069283)

    def test_big_endian_and_symbolic_emulators(self):
        expected = zlib.crc32(b"1", 0) ^ 0xFFFFFFFF
        for cls, byteorder in (
            (emulators.ghidra.GhidraEmulator, platforms.Byteorder.BIG),
            (emulators.ghidra.GhidraSymbolicEmulator, platforms.Byteorder.LITTLE),
        ):
            with self.subTest(emulator=cls.__name__, byteorder=byteorder.name):
                emu = self.emulator(cls, byteorder)
                self.assertEqual(
                    self.crc(emu, "crc32b", 0xFFFFFFFF, ord("1")), expected
                )


class Z3BridgeImpliesTests(unittest.TestCase):
    """SymZ3 expressions with implications convert to claripy.

    Ghidra's SymZ3 uses implication in, for one, ARM's carry and overflow
    flags, which claripy's z3 backend can't abstract, so reading a register
    whose value depended on a label through them raised ClaripyError.
    """

    def _bv(self, condition):
        import z3

        from smallworld.emulators.ghidra import z3bridge

        bv = z3.If(condition, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
        solver = z3.Solver()
        solver.add(bv == bv)
        return z3bridge.smt2_to_claripy_bv("V:" + solver.to_smt2())

    def test_implication_converts(self):
        import z3

        x = z3.BitVec("x", 8)
        # x > 1 implies x > 0 (unsigned), so this is always 1.
        bv = self._bv(z3.Implies(z3.UGT(x, 1), z3.UGT(x, 0)))
        self.assertEqual(set(claripy.Solver().eval(bv, 3)), {1})

    def test_nested_implication_converts(self):
        import z3

        x = z3.BitVec("x", 8)
        # (x == 1 implies x == 2) implies x == 3: holds only for x == 1 or 3.
        bv = self._bv(z3.Implies(z3.Implies(x == 1, x == 2), x == 3))
        x_claripy = next(leaf for leaf in bv.leaf_asts() if leaf.symbolic)
        solver = claripy.Solver()
        solver.add(bv == 1)
        self.assertEqual(set(solver.eval(x_claripy, 4)), {1, 3})

    def test_shared_implications_convert(self):
        import z3

        from smallworld.emulators.ghidra import z3bridge

        # Each level uses the one below twice, as the carry and overflow
        # flags reuse a sum, so walking it as a tree takes 2**200 steps.
        a, b, c = z3.Bools("a b c")
        expr = a
        for _ in range(200):
            expr = z3.And(z3.Implies(expr, b), z3.Or(expr, c))
        rewritten = z3bridge._for_claripy(expr)
        solver = z3.Solver()
        solver.add(rewritten != expr)
        self.assertEqual(solver.check(), z3.unsat)
        self.assertEqual(self._bv(expr).op, "If")


class GhidraArmPsrTests(unittest.TestCase):
    """cpsr and psr hold the flags Ghidra's ARM languages keep elsewhere.

    Ghidra tests and sets N, Z, C, V, Q and GE in registers of their own, and
    never updates its cpsr register from them, so cpsr used to read stale
    flags, and writing it didn't change the flags instructions use.
    """

    CODE = 0x1000
    N, Z, C, V = 1 << 31, 1 << 30, 1 << 29, 1 << 28
    GE = 0xF << 16

    def _emulator(self, cls, code, arch=platforms.Architecture.ARM_V7A):
        _ensure_pyghidra_started()
        emu = cls(platforms.Platform(arch, platforms.Byteorder.LITTLE))
        emu.map_memory(self.CODE, 0x1000)
        emu.write_memory_content(self.CODE, code)
        emu.write_register("pc", self.CODE)
        return emu

    def _classes(self):
        return (emulators.GhidraEmulator, emulators.GhidraSymbolicEmulator)

    def test_cpsr_reads_the_flags_instructions_set(self):
        cmp = (0xE1500001).to_bytes(4, "little")  # cmp r0, r1
        for cls in self._classes():
            for r0, r1, flags in (
                (1, 2, self.N),
                (2, 2, self.Z | self.C),
                (0x80000000, 1, self.C | self.V),
            ):
                emu = self._emulator(cls, cmp)
                emu.write_register("r0", r0)
                emu.write_register("r1", r1)
                emu.step_instruction()
                self.assertEqual(
                    emu.read_register("cpsr") & (self.N | self.Z | self.C | self.V),
                    flags,
                    (cls.__name__, r0, r1),
                )

    def test_writing_cpsr_sets_the_flags_instructions_test(self):
        moveq = (0x03A02007).to_bytes(4, "little")  # moveq r2, #7
        for cls in self._classes():
            for z, expected in ((0, 0), (self.Z, 7)):
                emu = self._emulator(cls, moveq)
                emu.write_register("cpsr", 0x10 | z)
                emu.write_register("r2", 0)
                emu.step_instruction()
                self.assertEqual(emu.read_register("r2"), expected, cls.__name__)

    def test_ge_bits_round_trip_and_reach_sel(self):
        # sel r2, r0, r1 takes each byte from r0 where its GE bit is set.
        sel = (0xE6802FB1).to_bytes(4, "little")
        for cls in self._classes():
            emu = self._emulator(cls, sel)
            emu.write_register("cpsr", 0x10 | (0b0101 << 16))
            self.assertEqual(emu.read_register("cpsr") & self.GE, 0b0101 << 16)
            emu.write_register("r0", 0xAAAAAAAA)
            emu.write_register("r1", 0xBBBBBBBB)
            emu.step_instruction()
            self.assertEqual(emu.read_register("r2"), 0xBBAABBAA, cls.__name__)

    def test_m_profile_psr(self):
        cmp = bytes.fromhex("8842")  # cmp r0, r1
        emu = self._emulator(
            emulators.GhidraEmulator, cmp, platforms.Architecture.ARM_V7M
        )
        emu.write_register("r0", 2)
        emu.write_register("r1", 2)
        emu.step_instruction()
        self.assertEqual(emu.read_register("psr") & (self.Z | self.C), self.Z | self.C)

    def test_label_binds_to_the_live_flags(self):
        # Labelling cpsr binds the label to its current value, which must
        # include the flags cmp set, not cpsr's stale ones.
        cmp = (0xE1500001).to_bytes(4, "little")
        emu = self._emulator(emulators.GhidraSymbolicEmulator, cmp)
        emu.write_register("r0", 2)
        emu.write_register("r1", 2)
        emu.step_instruction()
        emu.write_register_label("cpsr", "psr_in")
        solver = claripy.Solver()
        solver.add(emu._user_constraints)
        label = emu.read_register_symbolic("cpsr")
        self.assertEqual(
            set(solver.eval(label & (self.Z | self.C), 2)), {self.Z | self.C}
        )

    def test_flags_a_label_reaches_read_symbolically(self):
        # cmp's carry and overflow flags involve implications, which once
        # stopped the symbolic read.
        cmp = (0xE1500001).to_bytes(4, "little")
        emu = self._emulator(emulators.GhidraSymbolicEmulator, cmp)
        emu.write_register("r0", 2)
        emu.write_register("r1", 2)
        emu.write_register_label("r0", "x")
        emu.step_instruction()
        cpsr = emu.read_register_symbolic("cpsr")
        self.assertTrue(cpsr.symbolic)
        solver = claripy.Solver()
        solver.add(emu._symbolic_inputs["x"] == 2)
        self.assertEqual(
            set(solver.eval(cpsr & (self.Z | self.C), 2)), {self.Z | self.C}
        )


class _FakeArmFpEmulator:
    """Just enough emulator for the ARMv8 FP userops: the instruction's
    bytes, s/d/fpscr/cpsr registers, and Ghidra's TMode."""

    def __init__(self, insn: int, thumb: bool = False, **registers):
        if thumb:
            self.data = (insn >> 16).to_bytes(2, "little") + (insn & 0xFFFF).to_bytes(
                2, "little"
            )
        else:
            self.data = insn.to_bytes(4, "little")
        self.registers = {"pc": 0x1000, "fpscr": 0, **registers}
        self.sleigh = {"TMode": int(thumb)}

    def current_instruction_bytes(self):
        return self.data

    def read_sleigh_register(self, name):
        return self.sleigh[name]

    def read_register_content(self, name):
        return self.registers.get(name, 0)

    def write_register_content(self, name, value):
        self.registers[name] = value


def _f32(value):
    return int.from_bytes(struct.pack("<f", value), "little")


def _from_f32(bits):
    return struct.unpack("<f", bits.to_bytes(4, "little"))[0]


def _f32_lanes(*values):
    return sum(_f32(v) << (32 * i) for i, v in enumerate(values))


class ArmV8FpUseropTests(unittest.TestCase):
    """The ARMv8 AArch32 FP instructions Ghidra's emulator can't run.

    Ghidra's ARMv8 language decodes vsel and the scalar vrint instructions as
    cdp and cdp2, and lifts vcvt{a,n,p,m}, vmaxnm and vminnm to userops its
    emulator doesn't implement, so SmallWorld runs them. Encodings checked
    against Capstone, and results against Unicorn.
    """

    # FPRounding values, as SLEIGH passes them.
    TIEEVEN, POSINF, NEGINF, ZERO, TIEAWAY = range(5)
    DENORMAL = 0x00000001

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()
        from smallworld.emulators.ghidra.machdefs import userops

        cls.userops = userops

    def _cdp2(self, insn, thumb=False, **registers):
        emu = _FakeArmFpEmulator(insn, thumb, **registers)
        self.assertIsNone(self.userops.coprocessor_function2(emu, "cdp2", []))
        return emu

    def test_vrint_rounds_as_its_mode_says(self):
        # vrint{a,n,p,m}.f32 s0, s1
        cases = {
            0xFEB80A60: {2.5: 3.0, -2.5: -3.0, 1.5: 2.0, 2.4: 2.0},  # a: ties away
            0xFEB90A60: {2.5: 2.0, -2.5: -2.0, 1.5: 2.0, 3.5: 4.0},  # n: ties even
            0xFEBA0A60: {2.1: 3.0, -2.9: -2.0},  # p: up
            0xFEBB0A60: {2.9: 2.0, -2.1: -3.0},  # m: down
        }
        for insn, results in cases.items():
            for value, expected in results.items():
                emu = self._cdp2(insn, s1=_f32(value))
                self.assertEqual(
                    _from_f32(emu.registers["s0"]), expected, (insn, value)
                )

    def test_vrint_keeps_the_sign_of_zero_and_passes_specials(self):
        emu = self._cdp2(0xFEB80A60, s1=_f32(-0.3))  # vrinta.f32 s0, s1
        self.assertEqual(emu.registers["s0"], 0x80000000)
        emu = self._cdp2(0xFEB80A60, s1=_f32(float("-inf")))
        self.assertEqual(emu.registers["s0"], 0xFF800000)
        # A signalling NaN comes back quieted.
        emu = self._cdp2(0xFEB80A60, s1=0x7F800001)
        self.assertEqual(emu.registers["s0"], 0x7FC00001)

    def test_vrint_f64(self):
        emu = self._cdp2(
            0xFEB82B43, d3=int.from_bytes(struct.pack("<d", -7.5), "little")
        )  # vrinta.f64 d2, d3
        self.assertEqual(
            struct.unpack("<d", emu.registers["d2"].to_bytes(8, "little"))[0], -8.0
        )

    def test_vrint_r_z_x_round_by_fpscr_or_towards_zero(self):
        # vrintr.f32 and vrintx.f32 s0, s1 follow FPSCR.RMode; vrintz.f32
        # rounds towards zero whatever it says.
        vrintr, vrintx, vrintz = 0xEEB60A60, 0xEEB70A60, 0xEEB60AE0
        for insn, rmode, expected in (
            (vrintr, 0b00, 2.0),  # to nearest, ties to even
            (vrintr, 0b01, 3.0),  # up
            (vrintx, 0b10, 2.0),  # down
            (vrintz, 0b01, 2.0),
        ):
            emu = _FakeArmFpEmulator(insn, s1=_f32(2.5), fpscr=rmode << 22)
            self.userops.coprocessor_function(emu, "cdp", [])
            self.assertEqual(_from_f32(emu.registers["s0"]), expected, hex(insn))

    def test_flush_to_zero(self):
        # FPSCR.FZ reads a denormal as zero: vrintp.f32 s0, s1 would give 1.
        emu = self._cdp2(0xFEBA0A60, s1=self.DENORMAL)
        self.assertEqual(_from_f32(emu.registers["s0"]), 1.0)
        emu = self._cdp2(0xFEBA0A60, s1=self.DENORMAL, fpscr=1 << 24)
        self.assertEqual(emu.registers["s0"], 0)

    def test_vrint_default_nan(self):
        # FPSCR.DN replaces a NaN with the default NaN; without it the NaN is
        # only quieted. Expected values from Unicorn.
        nan32, nan64 = 0x7F800123, 0x7FF0000000000123
        for insn, function, source, dest, nan, quiet, default in (
            # vrinta.f32 s0, s1 and vrintz.f32 s0, s1
            (
                0xFEB80A60,
                "coprocessor_function2",
                "s1",
                "s0",
                nan32,
                0x7FC00123,
                0x7FC00000,
            ),
            (
                0xEEB60AE0,
                "coprocessor_function",
                "s1",
                "s0",
                nan32,
                0x7FC00123,
                0x7FC00000,
            ),
            # vrinta.f64 d0, d1 and vrintz.f64 d0, d1
            (
                0xFEB80B41,
                "coprocessor_function2",
                "d1",
                "d0",
                nan64,
                0x7FF8000000000123,
                0x7FF8000000000000,
            ),
            (
                0xEEB60BC1,
                "coprocessor_function",
                "d1",
                "d0",
                nan64,
                0x7FF8000000000123,
                0x7FF8000000000000,
            ),
        ):
            for dn, expected in ((0, quiet), (1, default)):
                with self.subTest(insn=hex(insn), dn=dn):
                    emu = _FakeArmFpEmulator(insn, fpscr=dn << 25, **{source: nan})
                    getattr(self.userops, function)(emu, "cdp", [])
                    self.assertEqual(emu.registers[dest], expected)

    def test_vcvt_rounds_and_saturates(self):
        emu = _FakeArmFpEmulator(0xFEBC2AC0)  # vcvta.s32.f32 s4, s0
        for value, rounding, expected in (
            (2.5, self.TIEAWAY, 3),
            (-2.5, self.TIEAWAY, -3),
            (2.5, self.TIEEVEN, 2),
            (3e10, self.TIEAWAY, 0x7FFFFFFF),
            (-3e10, self.TIEAWAY, -(1 << 31)),
            (float("nan"), self.TIEAWAY, 0),
        ):
            self.assertEqual(
                self.userops.float_to_signed_round(
                    emu, "vcvta", [_f32(value), rounding]
                ),
                expected & 0xFFFFFFFF,
                value,
            )
        emu = _FakeArmFpEmulator(0xFEFF0A41)  # vcvtm.u32.f32 s1, s2
        for value, expected in ((-0.5, 0), (2.9, 2), (5e9, 0xFFFFFFFF)):
            self.assertEqual(
                self.userops.float_to_unsigned_round(
                    emu, "vcvtm", [_f32(value), self.NEGINF]
                ),
                expected,
                value,
            )
        emu = _FakeArmFpEmulator(0xFEBF0B41)  # vcvtm.u32.f64 s0, d1
        double = int.from_bytes(struct.pack("<d", 7.9), "little")
        self.assertEqual(
            self.userops.float_to_unsigned_round(emu, "vcvtm", [double, self.NEGINF]),
            7,
        )

    def test_vector_vcvt_works_lane_by_lane_and_flushes(self):
        # vcvtp.u32.f32 q0, q1: up, saturating, a denormal read as zero.
        emu = _FakeArmFpEmulator(0xF3BB02C2)
        result = self.userops.vector_float_to_unsigned_round(
            emu,
            "vcvtp",
            [_f32_lanes(1.5, -3.0, 5e9, 0.0) | self.DENORMAL << 96, 1, self.POSINF],
        )
        self.assertEqual(result, 2 | 0 << 32 | 0xFFFFFFFF << 64 | 0 << 96)

    def test_vsel_follows_the_condition(self):
        # vsel{eq,vs,ge,gt}.f32 s3, s1, s2: s1 when the condition holds.
        n, m = _f32(1.0), _f32(2.0)
        N, Z, V = 1 << 31, 1 << 30, 1 << 28
        cases = [
            (0xFE401A81, Z, n),
            (0xFE401A81, 0, m),
            (0xFE501A81, V, n),
            (0xFE601A81, N | V, n),
            (0xFE601A81, N, m),
            (0xFE701A81, 0, n),
            (0xFE701A81, Z, m),
        ]
        for insn, cpsr, expected in cases:
            emu = _FakeArmFpEmulator(insn, s1=n, s2=m, cpsr=cpsr)
            self.userops.coprocessor_function2(emu, "cdp2", [])
            self.assertEqual(emu.registers["s3"], expected, (hex(insn), hex(cpsr)))

    def test_thumb_encoding(self):
        emu = self._cdp2(0xFEB80A40, thumb=True, s0=_f32(-2.5))  # vrinta.f32 s0, s0
        self.assertEqual(_from_f32(emu.registers["s0"]), -3.0)

    def test_other_coprocessor_instructions_are_refused(self):
        emu = _FakeArmFpEmulator(0xFE000E00)  # cdp2 p14, ...
        with self.assertRaises(exceptions.EmulationExecFailure):
            self.userops.coprocessor_function2(emu, "cdp2", [])
        emu = _FakeArmFpEmulator(0xEE000E00)  # cdp p14, ...
        with self.assertRaises(exceptions.EmulationExecFailure):
            self.userops.coprocessor_function(emu, "cdp", [])

    def _max(self, insn, a, b, thumb=False, **registers):
        emu = _FakeArmFpEmulator(insn, thumb, **registers)
        return self.userops.fp_max_num(emu, "vmaxnm", [a, b])

    def _min(self, insn, a, b, thumb=False, **registers):
        emu = _FakeArmFpEmulator(insn, thumb, **registers)
        return self.userops.fp_min_num(emu, "vminnm", [a, b])

    def test_maxnum_and_minnum(self):
        vmaxnm, vminnm = 0xFE801A20, 0xFE801A60  # v{max,min}nm.f32 s2, s0, s1
        qnan, snan = 0x7FC00000, 0x7F800001
        self.assertEqual(self._max(vmaxnm, _f32(1.0), _f32(2.0)), _f32(2.0))
        self.assertEqual(self._min(vminnm, _f32(1.0), _f32(2.0)), _f32(1.0))
        # A number beats a quiet NaN, in either position.
        self.assertEqual(self._max(vmaxnm, qnan, _f32(-1.0)), _f32(-1.0))
        self.assertEqual(self._min(vminnm, _f32(-1.0), qnan), _f32(-1.0))
        # +0 is the larger zero.
        self.assertEqual(self._max(vmaxnm, 0x80000000, 0), 0)
        self.assertEqual(self._min(vminnm, 0, 0x80000000), 0x80000000)
        # A signalling NaN propagates, quieted, unless FPSCR.DN asks for the
        # default NaN.
        self.assertEqual(self._max(vmaxnm, _f32(1.0), snan), 0x7FC00001)
        self.assertEqual(self._max(vmaxnm, _f32(1.0), snan, fpscr=1 << 25), qnan)

    def test_scalar_f16_maxnum_clears_the_upper_half(self):
        vmaxnm, vminnm = 0xFE801920, 0xFE801960  # v{max,min}nm.f16 s2, s0, s1
        one, two = 0x3C00, 0x4000
        # The upper halves of the operands mustn't reach the result.
        a, b = 0x12340000 | one, 0x56780000 | two
        self.assertEqual(self._max(vmaxnm, a, b), two)
        self.assertEqual(self._min(vminnm, a, b), one)

    def test_simd_maxnum_works_lane_by_lane(self):
        vmaxnm_d = 0xF3010F12  # vmaxnm.f32 d0, d1, d2
        self.assertEqual(
            self._max(vmaxnm_d, _f32_lanes(1.0, 5.0), _f32_lanes(3.0, -5.0)),
            _f32_lanes(3.0, 5.0),
        )
        # vminnm.f32 q0, q1, q2, in Thumb
        self.assertEqual(
            self._min(
                0xFF220F54,
                _f32_lanes(1.0, 5.0, -1.0, 0.0),
                _f32_lanes(3.0, -5.0, 2.0, -0.0),
                thumb=True,
            ),
            _f32_lanes(1.0, -5.0, -1.0, -0.0),
        )
        # Advanced SIMD always gives the default NaN for a signalling one, and
        # reads a denormal as zero.
        snan = 0x7F800001
        self.assertEqual(
            self._max(vmaxnm_d, _f32_lanes(1.0, -1.0), snan | self.DENORMAL << 32),
            0x7FC00000,
        )


class GhidraSymbolicRegisterLabelTests(unittest.TestCase):
    """write_register_label must preserve the register's concrete byte side.

    The concrete side drives linear execution and is what read_register_content
    returns; zeroing it (SW-013) made a register that was set concretely and
    then labeled dispatch/read as 0 (e.g. a fake return address to 0).
    """

    def _concrete_side(self, emu, name):
        import smallworld.emulators.ghidra.symbolic as ghidra_symbolic

        reg = emu.machdef.pcode_reg(name)
        pair = emu._thread.getState().getVar(
            reg, ghidra_symbolic.PcodeExecutorStatePiece.Reason.INSPECT
        )
        return emu._int_from_bytes(pair.getLeft())

    def test_label_preserves_concrete_register_value(self):
        emu = _ghidra_symbolic_amd64_emulator()
        emu.write_register("rbx", 0xCAFEBABE)
        emu.write_register_label("rbx", "rbx_label")
        # Pre-fix, the symbolic branch of write_register_content set the concrete
        # side to 0; it must retain the previously written value.
        self.assertEqual(self._concrete_side(emu, "rbx"), 0xCAFEBABE)


class UnicornInterruptHookTests(unittest.TestCase):
    """Per-interrupt hooks registered with hook_interrupt() must fire.

    The callback checked a private `interrupt_hook` dict that hook_interrupt()
    never wrote to (it uses the base-class `interrupt_hooks`), so a specific
    interrupt-number hook was silently ignored (SW-016) -- the machdef's
    default handler ran instead and raised "Unhandled interrupt".
    """

    def _run_with_hook(self, register):
        platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_memory(0x1000, b"\xcd\x03\x90\x90")  # int 0x3; nop; nop
        emu.write_register("rip", 0x1000)
        emu.add_exit_point(0x1004)
        fired = {"hit": False}

        def handler(_emu):
            fired["hit"] = True
            raise exceptions.EmulationStop()

        register(emu, handler)
        try:
            for _ in range(5):
                emu.step_instruction()
        except exceptions.EmulationStop:
            pass
        return fired["hit"]

    def test_specific_interrupt_hook_fires(self):
        self.assertTrue(self._run_with_hook(lambda emu, h: emu.hook_interrupt(3, h)))

    def test_catch_all_interrupt_hook_fires(self):
        # The global path always worked; keep it as a control.
        self.assertTrue(
            self._run_with_hook(lambda emu, h: emu.hook_interrupts(lambda e, n: h(e)))
        )


class AngrReadHookByteOrderTests(unittest.TestCase):
    """Range and all-reads read hooks must agree on byte order (SW-063).

    hook_memory_reads_symbolic's callback applied claripy.Reverse to the
    returned value while hook_memory_read_symbolic's did not, so returning the
    same replacement for the same address produced opposite byte order
    depending on which API installed the hook. The reversal belongs only in
    the concrete bytes->BV wrappers; a symbolic callback returns a BV already
    in platform order. Each variant here reads an 8-byte value the hook forces
    to 0x1122334455667788 and asserts the loaded register matches.
    """

    VALUE = 0x1122334455667788

    def _load_hooked_value(self, install_hook, *, concrete_backing=False):
        emu = emulators.AngrEmulator(_amd64_platform())
        # mov rax, [0x2000]; the instruction ends at 0x1008.
        emu.write_code(0x1000, bytes.fromhex("488B042500200000"))
        emu.map_memory(0x1000, 0x1000)
        emu.map_memory(0x2000, 0x1000)
        if concrete_backing:
            # A concrete read hook replaces an already-concrete read, so the
            # backing must be bound (else the load is symbolic before the hook).
            emu.write_memory_content(0x2000, b"\x00" * 8)
        install_hook(emu)
        emu.initialize()
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1008)
        try:
            emu.step_instruction()
        except exceptions.EmulationStop:
            pass
        return emu.read_register("rax")

    def test_range_symbolic_returns_platform_order(self):
        def install(emu):
            emu.hook_memory_read_symbolic(
                0x2000,
                0x2008,
                lambda e, a, s, x: (
                    claripy.BVV(self.VALUE, s * 8) if a == 0x2000 else None
                ),
            )

        self.assertEqual(self._load_hooked_value(install), self.VALUE)

    def test_all_reads_symbolic_returns_platform_order(self):
        # This is the variant SW-063 broke: it returned the byte-reversed value.
        def install(emu):
            emu.hook_memory_reads_symbolic(
                lambda e, a, s, x: (
                    claripy.BVV(self.VALUE, s * 8) if a == 0x2000 else None
                )
            )

        self.assertEqual(self._load_hooked_value(install), self.VALUE)

    def test_range_concrete_returns_platform_order(self):
        le = self.VALUE.to_bytes(8, "little")

        def install(emu):
            emu.hook_memory_read(
                0x2000, 0x2008, lambda e, a, s, v: le if a == 0x2000 else None
            )

        self.assertEqual(
            self._load_hooked_value(install, concrete_backing=True), self.VALUE
        )

    def test_all_reads_concrete_returns_platform_order(self):
        le = self.VALUE.to_bytes(8, "little")

        def install(emu):
            emu.hook_memory_reads(lambda e, a, s, v: le if a == 0x2000 else None)

        self.assertEqual(
            self._load_hooked_value(install, concrete_backing=True), self.VALUE
        )


class GhidraSymbolicReadHookByteOrderTests(unittest.TestCase):
    """The ghidra symbolic executor's read hooks must match AngrEmulator's.

    Companion to AngrReadHookByteOrderTests. SW-063 aligned angr's two symbolic
    read APIs to store a returned BV in platform order (no reversal) -- which is
    exactly what the ghidra symbolic executor already does. These tests pin that
    parity: every read-hook variant on both backends must load the same
    platform-order value, so the two implementations cannot silently drift.
    """

    VALUE = 0x1122334455667788

    def _load_hooked_value(self, install_hook, *, symbolic):
        emu = _ghidra_symbolic_amd64_emulator()
        emu.map_memory(0x1000, 0x1000)
        emu.map_memory(0x2000, 0x1000)
        # mov rax, [0x2000]
        emu.write_memory_content(0x1000, bytes.fromhex("488B042500200000"))
        if symbolic:
            # A symbolic read hook replaces a symbolic read; label the target so
            # the load is not a competing concrete zero (unwritten ghidra memory
            # reads as concrete 0, which would mask the symbolic replacement).
            emu.write_memory_label(0x2000, 8, "target")
        else:
            emu.write_memory_content(0x2000, b"\x00" * 8)
        install_hook(emu)
        emu.write_register("pc", 0x1000)
        try:
            emu.step_instruction()
        except exceptions.EmulationStop:
            pass
        if symbolic:
            return claripy.Solver().eval(emu.read_register_symbolic("rax"), 1)[0]
        return emu.read_register("rax")

    def test_range_symbolic_returns_platform_order(self):
        def install(emu):
            emu.hook_memory_read_symbolic(
                0x2000,
                0x2008,
                lambda e, a, s, x: (
                    claripy.BVV(self.VALUE, s * 8) if a == 0x2000 else None
                ),
            )

        self.assertEqual(self._load_hooked_value(install, symbolic=True), self.VALUE)

    def test_all_reads_symbolic_returns_platform_order(self):
        def install(emu):
            emu.hook_memory_reads_symbolic(
                lambda e, a, s, x: (
                    claripy.BVV(self.VALUE, s * 8) if a == 0x2000 else None
                )
            )

        self.assertEqual(self._load_hooked_value(install, symbolic=True), self.VALUE)

    def test_range_concrete_returns_platform_order(self):
        le = self.VALUE.to_bytes(8, "little")

        def install(emu):
            emu.hook_memory_read(
                0x2000, 0x2008, lambda e, a, s, v: le if a == 0x2000 else None
            )

        self.assertEqual(self._load_hooked_value(install, symbolic=False), self.VALUE)

    def test_all_reads_concrete_returns_platform_order(self):
        le = self.VALUE.to_bytes(8, "little")

        def install(emu):
            emu.hook_memory_reads(lambda e, a, s, v: le if a == 0x2000 else None)

        self.assertEqual(self._load_hooked_value(install, symbolic=False), self.VALUE)


try:
    from smallworld.emulators.panda.panda import PandaEmulator as _PandaEmulator

    _PANDA_AVAILABLE = True
except Exception:
    _PandaEmulator = None  # type: ignore[assignment,misc]
    _PANDA_AVAILABLE = False

_PANDA_PAGE = 0x1000


def _make_bare_panda_emulator():
    """Build a PandaEmulator without running __init__.

    A real PandaEmulator spawns a QEMU thread in __init__ and only one
    instance is safe per process, so tests construct the object via
    __new__ and populate only the attributes the methods under test use.
    """
    emu = _PandaEmulator.__new__(_PandaEmulator)
    emu.PAGE_SIZE = _PANDA_PAGE
    emu.platform = platforms.Platform(
        platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
    )
    emu.mapped_pages = utils.RangeCollection()
    emu.panda_thread = mock.Mock()
    return emu


def _panda_write_chunks(emu):
    """Return recorded (address, data) pairs from physical_memory_write."""
    calls = emu.panda_thread.panda.physical_memory_write.call_args_list
    return [(call.args[0], bytes(call.args[1])) for call in calls]


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaPageRangeForMemoryTests(unittest.TestCase):
    """_page_range_for_memory is the canonical address+size -> page range map."""

    def setUp(self):
        self.emu = _make_bare_panda_emulator()

    def test_sub_page_allocation_is_one_page(self):
        # 0x1100..0x1110 sits entirely inside page 1
        self.assertEqual(self.emu._page_range_for_memory(0x1100, 0x10), (1, 2))

    def test_allocation_spanning_boundary_is_two_pages(self):
        # 0x1F00..0x2100 straddles the page 1 / page 2 boundary
        self.assertEqual(self.emu._page_range_for_memory(0x1F00, 0x200), (1, 3))

    def test_page_aligned_address_and_size(self):
        self.assertEqual(self.emu._page_range_for_memory(0x4000, 0x2000), (4, 6))

    def test_aligned_single_byte_is_one_page(self):
        self.assertEqual(self.emu._page_range_for_memory(0x3000, 1), (3, 4))

    def test_allocation_ending_on_boundary_excludes_next_page(self):
        # 0x1800..0x2000 ends exactly at the page 2 boundary
        self.assertEqual(self.emu._page_range_for_memory(0x1800, 0x800), (1, 2))

    def test_non_positive_size_rejected(self):
        with self.assertRaises(ValueError):
            self.emu._page_range_for_memory(0x1000, 0)


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaMapMemoryTests(unittest.TestCase):
    """map_memory had a special case that mapped an extra page for
    allocations contained within a single page; it must now agree with
    _page_range_for_memory."""

    def setUp(self):
        self.emu = _make_bare_panda_emulator()
        self.panda_map = self.emu.panda_thread.panda.map_memory

    def test_sub_page_allocation_maps_single_page(self):
        # Old code produced a two-page region (1, 3) for this request
        self.emu.map_memory(0x1100, 0x10)
        self.assertEqual(self.emu.mapped_pages.ranges, [(1, 2)])
        self.panda_map.assert_called_once_with(f"{0x1000}", 0x1000, 0x1000)

    def test_page_aligned_small_allocation_maps_single_page(self):
        # Old code produced a two-page region (3, 5) for this request
        self.emu.map_memory(0x3000, 0x10)
        self.assertEqual(self.emu.mapped_pages.ranges, [(3, 4)])
        self.panda_map.assert_called_once_with(f"{0x3000}", 0x1000, 0x3000)

    def test_allocation_spanning_page_boundary(self):
        self.emu.map_memory(0x1F00, 0x200)
        self.assertEqual(self.emu.mapped_pages.ranges, [(1, 3)])
        self.panda_map.assert_called_once_with(f"{0x1000}", 0x2000, 0x1000)

    def test_page_aligned_address_and_size(self):
        self.emu.map_memory(0x4000, 0x2000)
        self.assertEqual(self.emu.mapped_pages.ranges, [(4, 6)])
        self.panda_map.assert_called_once_with(f"{0x4000}", 0x2000, 0x4000)

    def test_remap_within_mapped_page_maps_nothing_new(self):
        # Once page 1 is mapped, a sub-page request inside it must not
        # touch panda again (old code asked for page 2 as well).
        self.emu.map_memory(0x1000, 0x1000)
        self.panda_map.reset_mock()
        self.emu.map_memory(0x1100, 0x10)
        self.panda_map.assert_not_called()
        self.assertEqual(self.emu.mapped_pages.ranges, [(1, 2)])

    def test_map_memory_bookkeeping_matches_page_range_helper(self):
        for address, size in [
            (0x1100, 0x10),
            (0x1F00, 0x200),
            (0x4000, 0x2000),
            (0x7FFF, 1),
            (0x8000, 0x1001),
        ]:
            with self.subTest(address=hex(address), size=hex(size)):
                emu = _make_bare_panda_emulator()
                emu.map_memory(address, size)
                expected = emu._page_range_for_memory(address, size)
                self.assertEqual(emu.mapped_pages.ranges, [expected])


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaWriteMemoryContentTests(unittest.TestCase):
    """write_memory_content must split unaligned writes so the first chunk
    ends exactly at the next page boundary; the old code used
    ``address % PAGE_SIZE`` as the first chunk size instead of the number
    of bytes remaining in the page."""

    def setUp(self):
        self.emu = _make_bare_panda_emulator()

    def test_unaligned_first_chunk_ends_at_page_boundary(self):
        # Regression: address = page_base + 0x100, len(content) = PAGE_SIZE.
        # Old code's first chunk was 0x100 bytes; it must be 0xF00 bytes.
        address = 0x2100
        content = bytes(x & 0xFF for x in range(_PANDA_PAGE))
        self.emu.write_memory_content(address, content)

        chunks = _panda_write_chunks(self.emu)
        first_address, first_data = chunks[0]
        self.assertEqual(first_address, address)
        self.assertEqual(len(first_data), _PANDA_PAGE - 0x100)
        self.assertEqual(
            (first_address + len(first_data)) % _PANDA_PAGE,
            0,
            "first chunk of an unaligned write must end at a page boundary",
        )
        self.assertEqual(
            chunks, [(0x2100, content[0:0xF00]), (0x3000, content[0xF00:])]
        )

    def test_unaligned_multi_page_chunks_contiguous_and_page_bounded(self):
        address = 0x5234
        content = bytes((7 * x + 3) & 0xFF for x in range(0x2500))
        self.emu.write_memory_content(address, content)

        chunks = _panda_write_chunks(self.emu)
        self.assertGreater(len(chunks), 1)

        # First chunk starts at the requested address and ends on a boundary
        self.assertEqual(chunks[0][0], address)
        self.assertEqual((chunks[0][0] + len(chunks[0][1])) % _PANDA_PAGE, 0)

        expected_address = address
        for chunk_address, chunk_data in chunks:
            self.assertEqual(
                chunk_address,
                expected_address,
                "each chunk must start where the previous chunk ended",
            )
            # No chunk may cross a page boundary (QEMU may segfault if it does)
            first_page = chunk_address // _PANDA_PAGE
            last_page = (chunk_address + len(chunk_data) - 1) // _PANDA_PAGE
            self.assertEqual(
                first_page,
                last_page,
                f"chunk at {hex(chunk_address)} of size {hex(len(chunk_data))} "
                "crosses a page boundary",
            )
            expected_address += len(chunk_data)

        self.assertEqual(b"".join(data for _, data in chunks), content)

    def test_aligned_write_uses_page_sized_chunks(self):
        address = 0x4000
        content = bytes((3 * x + 1) & 0xFF for x in range(0x1800))
        self.emu.write_memory_content(address, content)

        chunks = _panda_write_chunks(self.emu)
        self.assertEqual(
            chunks,
            [(0x4000, content[0:0x1000]), (0x5000, content[0x1000:])],
        )

    def test_small_unaligned_write_is_single_chunk(self):
        address = 0x2100
        content = b"\xaa" * 0x20
        self.emu.write_memory_content(address, content)

        chunks = _panda_write_chunks(self.emu)
        self.assertEqual(chunks, [(address, content)])


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaMips64MmioBoundsTests(unittest.TestCase):
    """The MIPS64 MMIO guard rejects writes into the reserved [2**32, ...)
    space, but a write whose exclusive end lands exactly on 2**32 (last byte
    at 2**32 - 1) stays in normal memory and must be allowed (SW-147)."""

    def setUp(self):
        self.emu = _PandaEmulator.__new__(_PandaEmulator)
        self.emu.PAGE_SIZE = _PANDA_PAGE
        self.emu.platform = platforms.Platform(
            platforms.Architecture.MIPS64, platforms.Byteorder.BIG
        )
        self.emu.mapped_pages = utils.RangeCollection()
        self.emu.panda_thread = mock.Mock()

    def test_write_ending_exactly_at_2_32_is_allowed(self):
        address = 2**32 - 4
        self.emu.write_memory_content(address, b"\x00\x00\x00\x00")
        self.assertEqual(
            _panda_write_chunks(self.emu), [(address, b"\x00\x00\x00\x00")]
        )

    def test_write_ending_past_2_32_is_rejected(self):
        with self.assertRaises(exceptions.EmulationError):
            self.emu.write_memory_content(2**32 - 4, b"\x00" * 5)

    def test_write_starting_at_2_32_is_rejected(self):
        with self.assertRaises(exceptions.EmulationError):
            self.emu.write_memory_content(2**32, b"\x00\x00\x00\x00")


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaRegisterAccessExceptionTests(unittest.TestCase):
    """read/write_register_content must not swallow BaseException via a bare
    ``except:`` (SW-146). KeyboardInterrupt/SystemExit propagate; only ordinary
    errors are wrapped as AnalysisError."""

    def setUp(self):
        self.emu = _make_bare_panda_emulator()
        self.emu.cpu = mock.Mock()
        md = self.emu.panda_thread.machdef
        md.check_panda_reg.return_value = True
        md.is_state_register.return_value = False
        # "pc" maps to a distinct reg so a plain register name isn't mistaken
        # for the program counter and short-circuited.
        md.panda_reg.side_effect = lambda reg, *a, **k: (
            "PC_REG" if reg == "pc" else "r1"
        )

    def test_read_propagates_keyboardinterrupt(self):
        self.emu.panda_thread.panda.arch.get_reg.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.emu.read_register_content("r1")

    def test_read_wraps_ordinary_error(self):
        self.emu.panda_thread.panda.arch.get_reg.side_effect = RuntimeError("boom")
        with self.assertRaises(exceptions.AnalysisError):
            self.emu.read_register_content("r1")

    def test_write_propagates_keyboardinterrupt(self):
        self.emu.panda_thread.panda.arch.set_reg.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.emu.write_register_content("r1", 0x1234)

    def test_write_wraps_ordinary_error(self):
        self.emu.panda_thread.panda.arch.set_reg.side_effect = RuntimeError("boom")
        with self.assertRaises(exceptions.AnalysisError):
            self.emu.write_register_content("r1", 0x1234)


@unittest.skipUnless(_PANDA_AVAILABLE, "pandare2 not installed")
class PandaCurrentInstructionUndecodableTests(unittest.TestCase):
    """current_instruction returns None (not raises) when the bytes at pc don't
    decode (SW-148). The on_insn callback relies on the falsy return to skip
    undecodable instructions gracefully, so this pins that contract; the fix
    only makes the Optional return type honest."""

    def test_undecodable_bytes_return_none(self):
        emu = _make_bare_panda_emulator()
        emu.pc = 0x400000
        emu.read_memory = mock.Mock(return_value=b"\x00" * 15)
        emu.disassembler = mock.Mock()
        emu.disassembler.disasm.return_value = []
        self.assertIsNone(emu.current_instruction())


_FUZZFIX_UNICORNAFL_AVAILABLE = importlib.util.find_spec("unicornafl") is not None


def _fuzzfix_amd64_platform():
    return platforms.Platform(platforms.Architecture.X86_64, platforms.Byteorder.LITTLE)


class HelpersFuzzMemberIterationTests(unittest.TestCase):
    """``smallworld.helpers.fuzz`` iterates ``machine.members()`` directly.

    ``StatefulSet.members()`` returns a plain set. The pre-fix code called
    ``.items()`` on that set, raising ``AttributeError`` during member
    discovery -- before the fuzzer backend was ever reached. These tests
    drive ``helpers.fuzz`` end-to-end (with the downstream
    ``Machine.fuzz_with_file`` mocked out) and assert it gets all the way
    through CPU/code discovery and forwards the right exit points.
    """

    def _machine_with_bounds(self, bounds):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(_fuzzfix_amd64_platform())
        cpu.rip.set_content(0x1000)
        machine.add(cpu)
        code = state.memory.code.Executable.from_bytes(b"\x90" * 16, address=0x1000)
        # helpers.fuzz derives fuzzer exit points from the ends of the
        # Executable's bounds. Loader-backed Executables expose a
        # RangeCollection, whose iteration yields (start, end) tuples -- build
        # one here rather than range objects (which have a .stop the production
        # shape does not), so this exercises the real path.
        rc = utils.RangeCollection()
        for start, end in bounds:
            rc.add_range((start, end))
        code.bounds = rc
        machine.add(code)
        return machine

    def test_fuzz_reaches_downstream_with_exit_points_from_bounds(self):
        machine = self._machine_with_bounds([(0x1000, 0x1010)])

        def callback(emulator, input_bytes, persistent_round, data):
            return None

        with mock.patch.object(
            state.Machine, "fuzz_with_file", autospec=True
        ) as fuzz_with_file:
            with mock.patch.object(sys, "argv", ["harness.py", "/nonexistent/afl-in"]):
                helpers.fuzz(machine, callback, iterations=3)

        fuzz_with_file.assert_called_once()
        args = fuzz_with_file.call_args.args
        self.assertIs(args[0], machine)
        emulator = args[1]
        self.assertIsInstance(emulator, emulators.UnicornEmulator)
        self.assertEqual(emulator.get_exit_points(), {0x1010})
        self.assertIs(args[2], callback)
        self.assertEqual(args[3], "/nonexistent/afl-in")
        self.assertIsNone(args[4])  # crash_callback
        self.assertFalse(args[5])  # always_validate
        self.assertEqual(args[6], 3)  # iterations

    def test_fuzz_collects_exit_points_from_every_bound(self):
        # Non-adjacent ranges: a RangeCollection coalesces adjacent ones.
        machine = self._machine_with_bounds([(0x1000, 0x1008), (0x2000, 0x2010)])

        with mock.patch.object(
            state.Machine, "fuzz_with_file", autospec=True
        ) as fuzz_with_file:
            with mock.patch.object(sys, "argv", ["harness.py", "/nonexistent/afl-in"]):
                helpers.fuzz(machine, lambda *_args: None)

        fuzz_with_file.assert_called_once()
        emulator = fuzz_with_file.call_args.args[1]
        self.assertEqual(emulator.get_exit_points(), {0x1008, 0x2010})


@unittest.skipUnless(_FUZZFIX_UNICORNAFL_AVAILABLE, "unicornafl not installed")
class UnicornFuzzCustomCallbackTests(unittest.TestCase):
    """The fuzzing callback ``Machine._fuzz_with_unicorn`` hands
    ``uc_afl_fuzz_custom`` for microMIPS, whose start pc needs its ISA bit,
    must report what ``uc_afl_fuzz`` reports for the same run: a run a hook
    stopped is ``UC_ERR_OK``, a fault is its error. ``uc_afl_fuzz_custom`` is
    mocked out, and the callback it would have been given is driven
    directly."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
    )
    LW_V0_ZERO = bytes.fromhex("fc400000")  # lw v0, 0(zero): an unmapped read

    def _result(self, first_insn=bytes(4), setup=lambda emulator: None) -> int:
        import unicornafl

        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.PLATFORM)
        cpu.pc.set_content(0x1000)
        machine.add(cpu)
        machine.add(
            state.memory.code.Executable.from_bytes(
                first_insn + bytes(12), address=0x1000
            )
        )
        emulator = emulators.UnicornEmulator(self.PLATFORM)
        emulator.add_exit_point(0x1010)
        setup(emulator)

        with mock.patch.object(unicornafl, "uc_afl_fuzz_custom") as fuzz:
            machine.fuzz_with_file(emulator, lambda *_args: None, "/nonexistent")
        run = fuzz.call_args.kwargs["fuzzing_callback"]
        return run(emulator.engine, None)

    def test_clean_run(self):
        import unicorn

        self.assertEqual(self._result(), unicorn.UC_ERR_OK)

    def test_hook_stop_is_not_a_crash(self):
        import unicorn

        def stop(_emulator):
            raise exceptions.EmulationStop("stop")

        result = self._result(setup=lambda e: e.hook_instruction(0x1008, stop))
        self.assertEqual(result, unicorn.UC_ERR_OK)

    def test_leaving_a_bound_is_not_a_crash(self):
        import unicorn

        result = self._result(setup=lambda e: e.add_bound(0x1000, 0x1008))
        self.assertEqual(result, unicorn.UC_ERR_OK)

    def test_fault_reports_its_error(self):
        import unicorn

        result = self._result(first_insn=self.LW_V0_ZERO)
        self.assertEqual(result, unicorn.UC_ERR_READ_UNMAPPED)


@unittest.skipUnless(_FUZZFIX_UNICORNAFL_AVAILABLE, "unicornafl not installed")
class UnicornFuzzPersistentSnapshotTests(unittest.TestCase):
    """Persistent-mode state restoration in ``Machine._fuzz_with_unicorn``.

    With ``iterations > 1`` a single forked child runs many inputs
    back-to-back, so ``Machine.fuzz`` snapshots the post-``apply()`` state
    (unicorn register context, writable memory, and the Python ``__dict__``
    of Heap members) and the ``place_input_callback`` adapter restores it
    for every persistent round after the first. ``uc_afl_fuzz`` is mocked
    out; the adapter it would have been given is captured and driven
    directly, which is valid because the snapshot/restore logic runs
    entirely before/inside the adapter and never needs AFL or emulation.
    """

    CODE_ADDR = 0x1000
    DATA_ADDR = 0x4000
    HEAP_ADDR = 0x6000
    RAX_INITIAL = 0x11112222
    DATA_INITIAL = b"A" * 16

    def _build_machine(self, heap):
        platform = _fuzzfix_amd64_platform()
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        cpu.rip.set_content(self.CODE_ADDR)
        cpu.rax.set_content(self.RAX_INITIAL)
        machine.add(cpu)
        machine.add(
            state.memory.code.Executable.from_bytes(
                b"\x90" * 16, address=self.CODE_ADDR
            )
        )
        machine.add(
            state.memory.RawMemory.from_bytes(self.DATA_INITIAL, address=self.DATA_ADDR)
        )
        machine.add(heap)
        emulator = emulators.UnicornEmulator(platform)
        emulator.add_exit_point(self.CODE_ADDR + 16)
        return machine, emulator

    def _fuzz_with_mocked_afl(self, machine, emulator, callback, iterations):
        """Run Machine.fuzz with uc_afl_fuzz mocked; return its call kwargs."""
        with mock.patch("unicornafl.uc_afl_fuzz") as uc_afl_fuzz:
            with mock.patch.object(sys, "argv", ["harness.py", "/nonexistent/afl-in"]):
                machine.fuzz(emulator, callback, iterations=iterations)
        uc_afl_fuzz.assert_called_once()
        return uc_afl_fuzz.call_args.kwargs

    def test_iterations_and_input_file_reach_uc_afl_fuzz(self):
        heap = state.memory.heap.CheckedBumpAllocator(self.HEAP_ADDR, 0x1000, 0)
        machine, emulator = self._build_machine(heap)

        kwargs = self._fuzz_with_mocked_afl(machine, emulator, lambda *_a: None, 2)

        self.assertIs(kwargs["uc"], emulator.engine)
        self.assertEqual(kwargs["input_file"], "/nonexistent/afl-in")
        self.assertEqual(kwargs["persistent_iters"], 2)
        self.assertEqual(kwargs["exits"], {self.CODE_ADDR + 16})
        self.assertIsNone(kwargs["validate_crash_callback"])
        self.assertFalse(kwargs["always_validate"])

    def test_persistent_round_restores_register_memory_and_heap_state(self):
        heap = state.memory.heap.CheckedBumpAllocator(self.HEAP_ADDR, 0x1000, 0)
        machine, emulator = self._build_machine(heap)

        observations = {}

        def callback(emu, input_bytes, persistent_round, data):
            # The adapter must hand the user callback the SmallWorld
            # emulator, not the raw unicorn engine.
            self.assertIs(emu, emulator)
            if persistent_round == 0:
                # Round 0 runs on the freshly forked child; nothing may be
                # restored, so the mutation made after the snapshot (below)
                # must still be visible here.
                observations["round0_rax_before"] = emu.read_register_content("rax")
                emu.write_register_content("rax", 0xDEAD)
                emu.write_memory_content(self.DATA_ADDR, b"ZZZZ")
                observations["round0_alloc"] = heap.allocate_bytes(b"round0", "r0")
                return "round-0-token"
            observations["round1_rax"] = emu.read_register_content("rax")
            observations["round1_data"] = emu.read_memory(
                self.DATA_ADDR, len(self.DATA_INITIAL)
            )
            observations["round1_alloc"] = heap.allocate_bytes(b"round1", "r1")
            return "round-1-token"

        kwargs = self._fuzz_with_mocked_afl(machine, emulator, callback, 2)
        adapter = kwargs["place_input_callback"]

        # Mutate a register after the snapshot was taken. Round 0 must not
        # restore, so the callback has to observe this value.
        emulator.write_register_content("rax", 0x99999999)

        # Round 0: no restore, and the callback's return value is forwarded.
        self.assertEqual(adapter(emulator.engine, b"AAAA", 0, None), "round-0-token")
        self.assertEqual(observations["round0_rax_before"], 0x99999999)
        # The round-0 mutations really are in place before round 1 begins.
        self.assertEqual(emulator.read_register_content("rax"), 0xDEAD)
        self.assertEqual(emulator.read_memory(self.DATA_ADDR, 4), b"ZZZZ")

        # Round 1: everything a fuzz run mutated must be rolled back to the
        # post-apply snapshot before the input callback runs.
        self.assertEqual(adapter(emulator.engine, b"BBBB", 1, None), "round-1-token")
        self.assertEqual(observations["round1_rax"], self.RAX_INITIAL)
        self.assertEqual(observations["round1_data"], self.DATA_INITIAL)
        # The heap's Python-side bump offset was restored: re-allocating
        # yields the same address round 0 got on the fresh child.
        self.assertEqual(observations["round1_alloc"], observations["round0_alloc"])

    def test_single_iteration_does_not_snapshot_or_restore(self):
        heap = state.memory.heap.CheckedBumpAllocator(self.HEAP_ADDR, 0x1000, 0)
        machine, emulator = self._build_machine(heap)

        kwargs = self._fuzz_with_mocked_afl(machine, emulator, lambda *_a: None, 1)
        adapter = kwargs["place_input_callback"]

        self.assertEqual(kwargs["persistent_iters"], 1)
        # With no snapshot taken, a round > 0 must not attempt (or perform)
        # any restoration: state mutated earlier stays put.
        emulator.write_register_content("rax", 0xBEEF)
        adapter(emulator.engine, b"AAAA", 1, None)
        self.assertEqual(emulator.read_register_content("rax"), 0xBEEF)

    @unittest.expectedFailure
    def test_plain_bump_allocator_offset_restored_between_rounds(self):
        # KNOWN GAP: BumpAllocator derives its bump offset from the values
        # stored in its dict-part (Memory subclasses dict), but the snapshot
        # only saves/restores instance __dict__ attributes. A plain
        # BumpAllocator's round-0 allocations therefore still count toward
        # get_used() in round 1 and the re-allocation address drifts.
        # CheckedBumpAllocator keeps its offset in an instance attribute
        # (_current_free_offset) and is restored correctly (tested above).
        # If this test starts passing, the gap was fixed: promote it to a
        # regular test by removing the expectedFailure decorator.
        heap = state.memory.heap.BumpAllocator(self.HEAP_ADDR, 0x1000)
        machine, emulator = self._build_machine(heap)

        allocations = []

        def callback(emu, input_bytes, persistent_round, data):
            allocations.append(heap.allocate_bytes(b"chunk", None))
            return None

        kwargs = self._fuzz_with_mocked_afl(machine, emulator, callback, 2)
        adapter = kwargs["place_input_callback"]

        adapter(emulator.engine, b"AAAA", 0, None)
        adapter(emulator.engine, b"BBBB", 1, None)
        self.assertEqual(allocations[1], allocations[0])


def _analyses_amd64_platform():
    return platforms.Platform(platforms.Architecture.X86_64, platforms.Byteorder.LITTLE)


class _RecordingHinter(hinting.Hinter):
    """Hinter that records sent hints verbatim (no deepcopy, no logging).

    Overriding send() sidesteps Hinter.send's json/deepcopy of hint
    payloads (some carry capstone/ctypes objects that cannot be copied)
    while still exercising the analyses' ``self.hinter.send(...)`` calls.
    """

    def __init__(self):
        super().__init__()
        self.sent = []

    def send(self, hint):
        self.sent.append(hint)


def _disasm_one(code, address, cs_arch, cs_mode):
    md = capstone.Cs(cs_arch, cs_mode)
    md.detail = True
    insns = list(md.disasm(code, address))
    assert len(insns) == 1, f"expected 1 instruction, got {len(insns)}"
    return insns[0]


class CrashTriagePrinterUnsatOperandTests(unittest.TestCase):
    """print_diag_memory must print each unsat operand's OWN expression.

    The unsat loop bound its expression to a typo'd name (``epxr``), so
    print_expression received the leftover ``expr`` from the preceding
    unconstrained loop (or hit a NameError if that loop never ran).
    """

    def _make_printer(self):
        printer = CrashTriagePrinter(hinting.Hinter())
        recorder = mock.MagicMock()
        printer.print_expression = recorder
        return printer, recorder

    def test_unsat_operands_print_their_own_expressions(self):
        printer, recorder = self._make_printer()
        expr_unconstrained = object()
        expr_unsat_1 = object()
        expr_unsat_2 = object()
        diagnosis = SimpleNamespace(
            is_hook=False,
            unmapped_operands={},
            unconstrained_operands={"opA": expr_unconstrained},
            unsat_operands={"opB": expr_unsat_1, "opC": expr_unsat_2},
        )
        printer.print_diag_memory(0x1000, diagnosis)
        printed = [c.args[0] for c in recorder.call_args_list]
        self.assertEqual(len(printed), 3)
        self.assertIs(printed[0], expr_unconstrained)
        # The buggy version printed expr_unconstrained for both of these.
        self.assertIs(printed[1], expr_unsat_1)
        self.assertIs(printed[2], expr_unsat_2)

    def test_unsat_operands_with_no_unconstrained_operands(self):
        # With an empty unconstrained dict the buggy loop referenced a
        # never-bound name and raised NameError.
        printer, recorder = self._make_printer()
        expr_unsat = object()
        diagnosis = SimpleNamespace(
            is_hook=False,
            unmapped_operands={},
            unconstrained_operands={},
            unsat_operands={"opB": expr_unsat},
        )
        printer.print_diag_memory(0x1000, diagnosis)
        printed = [c.args[0] for c in recorder.call_args_list]
        self.assertEqual(len(printed), 1)
        self.assertIs(printed[0], expr_unsat)


class CrashTriageMemoryMessageTests(unittest.TestCase):
    """_get_early_hint labels write/fetch crashes correctly (SW-116).

    The MEM_WRITE and MEM_FETCH branches were copy-pasted from MEM_READ and
    still emitted the "read" message, mislabeling the crash for the user.
    """

    def _message_for(self, cause):
        from smallworld.analyses.crash_triage.crash_triage import (
            CrashResults,
            CrashTriage,
        )

        triage = CrashTriage(hinting.Hinter())
        crash = CrashResults(trace=[0x1000], cause=cause, mem_operands=None)
        return triage._get_early_hint(crash, None).message.lower()

    def test_write_crash_message_says_write(self):
        from smallworld.analyses.crash_triage.crash_triage import CrashCause

        msg = self._message_for(CrashCause.MEM_WRITE)
        self.assertIn("write", msg)
        self.assertNotIn("read", msg)

    def test_fetch_crash_message_says_fetch(self):
        from smallworld.analyses.crash_triage.crash_triage import CrashCause

        msg = self._message_for(CrashCause.MEM_FETCH)
        self.assertIn("fetch", msg)
        self.assertNotIn("read", msg)

    def test_read_crash_message_still_says_read(self):
        from smallworld.analyses.crash_triage.crash_triage import CrashCause

        self.assertIn("read", self._message_for(CrashCause.MEM_READ))


class CrashTriageReplayFailureTests(unittest.TestCase):
    """Crash triage reports angr failing to run an instruction during the
    replay as an early diagnosis, instead of failing itself.

    Unicorn runs m68k ``cas`` and crashes on the ``illegal`` after it; angr
    refuses ``cas``, whose p-code branches within itself.
    """

    # cas.l d1,d2,(a0); illegal
    CODE = bytes.fromhex("0ed00081" "4afc")

    def test_refused_instruction(self):
        from smallworld.analyses.crash_triage import hints
        from smallworld.analyses.crash_triage.crash_triage import CrashTriage

        platform = platforms.Platform(
            platforms.Architecture.M68K, platforms.Byteorder.BIG
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        cpu.pc.set(0x1000)
        cpu.a0.set(0x2000)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(self.CODE, address=0x1000))
        machine.add_bound(0x1000, 0x1000 + len(self.CODE))
        data = state.memory.RawMemory.from_bytes(bytes(4), 0x2000)
        machine.add(data)

        hinter = _RecordingHinter()
        CrashTriage(hinter).run(machine)

        self.assertEqual(len(hinter.sent), 1)
        hint = hinter.sent[0]
        self.assertIsInstance(hint, hints.TriageIllegal)
        self.assertEqual(
            hint.diagnosis,
            hints.DiagnosisEarlyFailure(
                index=0,
                failure="EmulationExecFailure",
                message="angr can't run this instruction: it branches within "
                "its own p-code",
            ),
        )


class PointerFinderPointerHintTests(unittest.TestCase):
    """find_the_pointer must put the found operand in PointerHint.pointer.

    The hint was built with ``pointer=r``: ``r`` is only bound by the
    *read* loop, so on the write path it was an unbound name (NameError).
    """

    def test_write_pointer_hint_carries_found_memory_operand(self):
        # aarch64 `str x1, [x0]`: a memory *write* whose write-set contains
        # a plain BSIDMemoryReferenceOperand (x86 uses a subclass, which
        # find_the_pointer's exact type check rejects).
        cs_insn = _disasm_one(
            b"\x01\x00\x00\xf9", 0x1000, capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
        )
        self.assertEqual(cs_insn.mnemonic, "str")

        hinter = _RecordingHinter()
        finder = PointerFinder(hinter)
        # find_the_pointer builds the hint as hinting.PointerHint(...), but
        # PointerHint is missing from smallworld.hinting's __all__ (a
        # separate latent export bug), so inject it for the duration.  This
        # test pins the fixed behavior: pointer=<found operand p>, not the
        # unbound loop variable r.
        with mock.patch.object(hinting, "PointerHint", PointerHint, create=True):
            finder.find_the_pointer(cs_insn, True)

        hints = [h for h in hinter.sent if isinstance(h, PointerHint)]
        self.assertEqual(len(hints), 1)
        hint = hints[0]
        self.assertEqual(hint.message, "Pointer Found")
        self.assertIsInstance(hint.pointer, BSIDMemoryReferenceOperand)
        self.assertEqual(hint.pointer.base, "x0")
        # The pointer must be the operand identified from the instruction's
        # write set, not some other leftover value.
        expected = [
            w for w in hint.instruction.writes if type(w) is BSIDMemoryReferenceOperand
        ]
        self.assertEqual(len(expected), 1)
        self.assertEqual(hint.pointer, expected[0])


class ColorizerSummaryMemoryUnavailableTests(unittest.TestCase):
    """The MemoryUnavailable summary hint must be built from hint.scale.

    The old code read ``hint.bscale`` (a field that does not exist ->
    AttributeError) and passed a ``num_micro_executions`` kwarg that
    MemoryUnavailableSummaryHint's dataclass does not accept (TypeError).
    """

    def _make_hint(self, scale=4, exec_id=7):
        h = MemoryUnavailableHint(
            message="mem-unavail",
            is_read=True,
            size=8,
            base_reg_name="rax",
            base_reg_val=0x1000,
            index_reg_name="rbx",
            index_reg_val=2,
            offset=0x10,
            scale=scale,
            address=0xDEAD0,
            pc=0x401000,
            instruction_num=3,
        )
        # ColorizerSummary.run() consumes colorizer-produced hints, which
        # carry exec_id and dynamic_value at runtime; the frozen dataclass
        # does not declare them, so emulate the colorizer by injecting.
        object.__setattr__(h, "exec_id", exec_id)
        object.__setattr__(h, "dynamic_value", 0)
        return h

    def test_summary_hint_uses_scale_field(self):
        hinter = _RecordingHinter()
        summary = ColorizerSummary(hinter)
        summary.collect_hints(self._make_hint(scale=4))
        summary.run(None)

        sent = [h for h in hinter.sent if isinstance(h, MemoryUnavailableSummaryHint)]
        self.assertEqual(len(sent), 1)
        out = sent[0]
        self.assertEqual(out.scale, 4)
        self.assertEqual(out.size, 8)
        self.assertEqual(out.base_reg_name, "rax")
        self.assertEqual(out.index_reg_name, "rbx")
        self.assertEqual(out.offset, 0x10)
        self.assertEqual(out.pc, 0x401000)
        self.assertEqual(out.count, 1)
        self.assertEqual(out.message, "mem-unavail-summary")


class WRGraphRecordAddressTests(unittest.TestCase):
    """WRGraph.record_address accumulates (ic, address) pairs on memory lvals."""

    def _mem_dvk(self, pc=0x1000, color=0):
        return MemLvalDvKey(
            pc=pc,
            size=8,
            read=True,
            new=True,
            color=color,
            bsid=BSIDMemoryReferenceOperand(
                segment=None, base="rax", index="rcx", scale=4, offset=8
            ),
        )

    def test_memory_dvk_accumulates_addresses(self):
        graph = WRGraph()
        dvk = self._mem_dvk()
        graph.record_address(dvk, 5, 0xDEAD0)
        graph.record_address(dvk, 6, 0xDEAD4)
        rwi = graph.get_or_add_rw_from_dvk(dvk)
        self.assertIsInstance(rwi.info, MemoryLvalInfo)
        self.assertEqual(rwi.info.addresses, [(5, 0xDEAD0), (6, 0xDEAD4)])

    def test_register_dvk_record_address_is_noop(self):
        graph = WRGraph()
        dvk = RegDvKey(pc=0x1000, size=8, read=True, new=True, color=0, name="rax")
        graph.record_address(dvk, 1, 0x1234)
        rwi = graph.get_or_add_rw_from_dvk(dvk)
        self.assertIsInstance(rwi.info, RegisterInfo)
        self.assertFalse(hasattr(rwi.info, "addresses"))

    def test_memory_lval_info_equality_and_hash_ignore_addresses(self):
        bsid = BSIDMemoryReferenceOperand(
            segment=None, base="rax", index=None, scale=1, offset=0
        )
        info_a = MemoryLvalInfo(
            color=1, is_new=True, bsid=bsid, size=8, addresses=[(0, 0x1000)]
        )
        info_b = MemoryLvalInfo(
            color=1, is_new=True, bsid=bsid, size=8, addresses=[(9, 0x9999)]
        )
        self.assertEqual(info_a, info_b)
        self.assertEqual(hash(info_a), hash(info_b))


class ColorizerReadWriteFirstObsGuardTests(unittest.TestCase):
    """run() must check colors against rawcolor2dvkey[exec_id], not the outer dict.

    The outer dict is keyed by exec_id, so any color whose value collided
    with an existing exec_id key was never registered as a first
    observation, and a later use of that color raised KeyError.
    """

    @staticmethod
    def _reg_hint(pc, reg, color, use, new, exec_id, instruction_num=0):
        return DynamicRegisterValueHint(
            message="drv",
            pc=pc,
            time=0,
            instruction_num=instruction_num,
            exec_id=exec_id,
            dynamic_value=0xAB,
            color=color,
            size=8,
            use=use,
            new=new,
            reg_name=reg,
        )

    def test_color_equal_to_exec_id_still_registered(self):
        colorizer = ColorizerReadWrite(hinting.Hinter())
        # exec_id 1 with color 1: on the buggy guard, color 1 hits the
        # outer dict's exec_id key and the first observation is skipped,
        # so the later use raises KeyError.
        colorizer.collect_hints(
            self._reg_hint(0x1000, "rax", color=1, use=True, new=True, exec_id=1)
        )
        colorizer.collect_hints(
            self._reg_hint(0x1004, "rbx", color=1, use=True, new=False, exec_id=1)
        )
        with mock.patch("builtins.open", mock.mock_open()):
            colorizer.run(None)

        self.assertIn(0x1000, colorizer.graph.wr_nodes)
        self.assertIn(0x1004, colorizer.graph.wr_nodes)
        edges = {
            (src.pc, dst.pc)
            for src, dsts in colorizer.graph.out_edges.items()
            for dst in dsts
        }
        self.assertEqual(edges, {(0x1000, 0x1004)})

    def test_new_memory_hint_records_concrete_address(self):
        colorizer = ColorizerReadWrite(hinting.Hinter())
        colorizer.collect_hints(
            DynamicMemoryValueHint(
                message="dmv",
                pc=0x2000,
                time=0,
                instruction_num=3,
                exec_id=0,
                dynamic_value=0xAA,
                color=9,
                size=8,
                use=True,
                new=True,
                address=0xBEEF0,
                segment="None",
                base="rbp",
                index="None",
                scale=1,
                offset=-8,
            )
        )
        with mock.patch("builtins.open", mock.mock_open()):
            colorizer.run(None)

        node = colorizer.graph.wr_nodes[0x2000]
        self.assertEqual(len(node.reads), 1)
        info = node.reads[0].info
        self.assertIsInstance(info, MemoryLvalInfo)
        self.assertEqual(info.addresses, [(3, 0xBEEF0)])


class DvkInfoMatchMemoryTests(unittest.TestCase):
    """dvk_info_match compares the new-value flag for memory lvals too (SW-054),
    not just for registers -- otherwise a read and write that differ only in
    `new` get wrongly deduped."""

    @staticmethod
    def _mem(new, is_new):
        bsid = object()  # shared instance so dvk.bsid == rw.info.bsid holds
        dvk = MemLvalDvKey(
            pc=0x1000, size=4, read=False, new=new, color=None, bsid=bsid
        )
        info = MemoryLvalInfo(color=None, is_new=is_new, bsid=bsid, size=4)
        return dvk, WriteInfo(info=info)

    def test_matches_when_new_flag_agrees(self):
        dvk, rw = self._mem(new=True, is_new=True)
        self.assertTrue(dvk_info_match(dvk, rw))

    def test_does_not_match_when_new_flag_differs(self):
        dvk, rw = self._mem(new=True, is_new=False)
        self.assertFalse(dvk_info_match(dvk, rw))


class ColorizerBigEndianStoreLoadTests(unittest.TestCase):
    """A value has the same colorizer color in a register and in memory, on
    both byte orders.

    The colorizer keys a register value by its integer value and a memory
    value by ``int.from_bytes(bytes, target_byteorder)`` (colorizer.py
    ``_concrete_val_to_color``). Interpreting memory in the target byte order
    is what lets a stored register value keep its color on a big-endian
    target; reading memory little-endian only would hash the value to
    byteswap(V) in memory, so a plain store would be misreported as creating a
    new value (write-def) instead of copying it (write-copy).

    Program (MIPS32), the same instructions in both byte orders:
        lui $t0, 0xABCD ; ori $t0, $t0, 0x1234 ; sw $t0, 0($sp) ; lw $t1, 0($sp)
    The store of $t0 must be recognized as a copy under both byte orders.
    """

    # lui $t0,0xABCD ; ori $t0,$t0,0x1234 ; sw $t0,0($sp) ; lw $t1,0($sp)  (BE)
    _CODE_BE = bytes.fromhex("3c08abcd" "35081234" "afa80000" "8fa90000")
    _VALUE = 0xABCD1234
    _SW_PC = 0x1008
    _SP = 0x12000  # inside the mapped stack (not the exclusive top)

    @staticmethod
    def _swap_words(b):
        return b"".join(b[i : i + 4][::-1] for i in range(0, len(b), 4))

    def _store_write_hint(self, byteorder, code_bytes):
        from smallworld.analyses.colorizer import Colorizer

        platform = platforms.Platform(platforms.Architecture.MIPS32, byteorder)
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(state.memory.code.Executable.from_bytes(code_bytes, address=0x1000))
        stack = state.memory.stack.Stack.for_platform(platform, 0x10000, 0x4000)
        machine.add(stack)
        cpu.sp.set(self._SP)
        cpu.pc.set(0x1000)
        machine.add(cpu)
        machine.add_exit_point(0x1010)

        hints: list = []
        hinter = hinting.Hinter()
        hinter.register(DynamicMemoryValueHint, lambda h: hints.append(h))
        Colorizer(hinter, num_insns=8, exec_id=0).run(machine)

        writes = [h for h in hints if h.pc == self._SW_PC and not h.use]
        self.assertEqual(
            len(writes), 1, f"expected exactly one store-write hint, got {writes}"
        )
        return writes[0]

    def _assert_store_is_a_copy(self, byteorder, code_bytes):
        h = self._store_write_hint(byteorder, code_bytes)
        self.assertFalse(
            h.new,
            "store of a known register value should be a write-copy, got "
            f"write-def with color 0x{h.color:x}",
        )
        self.assertEqual(h.color, self._VALUE)

    def test_le_store_of_register_value_is_a_copy(self):
        self._assert_store_is_a_copy(
            platforms.Byteorder.LITTLE, self._swap_words(self._CODE_BE)
        )

    def test_be_store_of_register_value_is_a_copy(self):
        # The big-endian case: the register value and its stored image must
        # share one color, so the store is a copy rather than a new value.
        self._assert_store_is_a_copy(platforms.Byteorder.BIG, self._CODE_BE)


class _FakeAngrMallocEmulator(emulators.AngrEmulator):
    """Just enough AngrEmulator surface for MallocModel.model().

    Subclasses the real AngrEmulator (model() type-checks with isinstance)
    but never initializes angr; every method model() touches is overridden.
    The capacity register holds a symbolic size that concretizes to 0.
    """

    def __init__(self, heap_addr):
        self._heap_addr = heap_addr
        self._capacity = claripy.BVS("len", 64, explicit_name=True)
        self.mem_writes = []
        self.reg_writes = []

    def get_extension(self, name):
        return None

    def read_register_symbolic(self, name):
        return self._capacity

    def eval_atmost(self, expr, most):
        return [0]

    def read_memory_content(self, address, size):
        if address == self._heap_addr:
            # heap end pointer
            return (self._heap_addr + 0x1000).to_bytes(8, "little")
        if address == self._heap_addr + 8:
            # heap next-alloc pointer
            return (self._heap_addr + 16).to_bytes(8, "little")
        raise AssertionError(f"unexpected read at {hex(address)}")

    def write_memory_content(self, address, content):
        self.mem_writes.append((address, content))

    def write_register_content(self, name, content):
        self.reg_writes.append((name, content))


class MallocModelZeroCountTests(unittest.TestCase):
    """A symbolic size that concretizes to 0 must not divide by zero.

    MallocModel.model computes ``length // n``; with n == 0 the old code
    raised ZeroDivisionError instead of taking the "don't track" path.
    """

    def test_zero_count_takes_dont_track_path(self):
        heap = _AnalysesBumpAllocator(0x10000, 0x1000)
        model = MallocModel(0x400000, heap, _analyses_amd64_platform(), None, None)
        # Bind the "len" length field to an 8-byte struct so the tracking
        # logic (and the n == 0 guard) is actually reached.
        model.bind_length_to_struct("len", "foo", [(4, "a"), (4, "b")])

        emu = _FakeAngrMallocEmulator(0x10000)
        model.model(emu)  # must not raise ZeroDivisionError

        # Allocation of 0 bytes still succeeds and returns the heap pointer.
        self.assertEqual(emu.reg_writes, [("rax", 0x10010)])


class MallocModelRegisterTests(unittest.TestCase):
    """MallocModel knows each supported ABI's size and result registers."""

    def test_ppc64_uses_r3(self):
        heap = _AnalysesBumpAllocator(0x10000, 0x1000)
        platform = platforms.Platform(
            platforms.Architecture.POWERPC64, platforms.Byteorder.BIG
        )
        model = MallocModel(0x400000, heap, platform, None, None)
        self.assertEqual((model.arg1_reg, model.ret_reg), ("r3", "r3"))


class _FieldDetectionProbe(field_analysis.FieldDetectionMixin):
    """Concrete FieldDetectionMixin: satisfies the abstract execute()."""

    def execute(self):
        pass


class FieldDetectionMemReadHintTests(unittest.TestCase):
    """mem_read_hook must emit the unknown-field hint via Hinter.send.

    The old code called ``self.hinter.self(hint)``; Hinter has no ``self``
    attribute, so every unknown-field read raised AttributeError.
    """

    def test_unknown_symbol_read_sends_hint_and_halts(self):
        hinter = _RecordingHinter()
        probe = _FieldDetectionProbe(hinter)
        self.assertTrue(probe.halt_on_hint)

        fda = field_analysis.FDAState()
        emu = SimpleNamespace(
            get_extension=lambda name: fda,
            read_register=lambda name: 0x401000,
            state=SimpleNamespace(
                _ip=SimpleNamespace(concrete_value=0x401000),
                scratch=SimpleNamespace(guards=[]),
            ),
        )
        expr = claripy.BVS("mystery", 64)

        with self.assertRaises(PathTerminationSignal):
            probe.mem_read_hook(emu, 0x2000, 8, expr)

        hints = [h for h in hinter.sent if isinstance(h, UnknownFieldHint)]
        self.assertEqual(len(hints), 1)
        hint = hints[0]
        self.assertEqual(hint.pc, 0x401000)
        self.assertEqual(hint.address, 0x2000)
        self.assertEqual(hint.size, 8)
        self.assertIn("mystery", hint.expr)


class GetCmpInfoTests(unittest.TestCase):
    """get_cmp_info returns a list of self-contained CmpEntry: each compared
    thing with the concrete value read from the live emulator."""

    def setUp(self):
        self.platform = _analyses_amd64_platform()
        self.emu = emulators.UnicornEmulator(self.platform)

    def _decode(self, code):
        return _disasm_one(code, 0x1000, capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def test_register_immediate_compare(self):
        # cmp rax, 5
        cs_insn = self._decode(b"\x48\x83\xf8\x05")
        self.assertEqual(cs_insn.mnemonic, "cmp")
        self.emu.write_register("rax", 0x1234)

        entries = trace_execution.get_cmp_info(self.platform, self.emu, cs_insn)
        self.assertEqual(len(entries), 2)
        self.assertIsInstance(entries[0].source, RegisterOperand)
        self.assertEqual(entries[0].source.name, "rax")
        self.assertEqual(entries[0].value, 0x1234)
        # An immediate is its own source AND value.
        self.assertEqual(entries[1], CmpEntry(source=5, value=5))

    def test_memory_operand_compare_reads_mapped_value(self):
        # cmp qword ptr [0x2000], rax
        cs_insn = self._decode(b"\x48\x39\x04\x25\x00\x20\x00\x00")
        self.assertEqual(cs_insn.mnemonic, "cmp")
        self.emu.map_memory(0x2000, 0x1000)
        self.emu.write_memory_content(
            0x2000, (0x1122334455667788).to_bytes(8, "little")
        )
        self.emu.write_register("rax", 99)

        entries = trace_execution.get_cmp_info(self.platform, self.emu, cs_insn)
        self.assertEqual(len(entries), 2)
        self.assertIsInstance(entries[0].source, BSIDMemoryReferenceOperand)
        self.assertEqual(entries[0].value, 0x1122334455667788)
        self.assertIsInstance(entries[1].source, RegisterOperand)
        self.assertEqual(entries[1].value, 99)

    def test_memory_operand_compare_unmapped_yields_none(self):
        # cmp qword ptr [0x6000], rax -- 0x6000 is not mapped
        cs_insn = self._decode(b"\x48\x39\x04\x25\x00\x60\x00\x00")
        self.assertEqual(cs_insn.mnemonic, "cmp")
        self.emu.write_register("rax", 7)

        entries = trace_execution.get_cmp_info(self.platform, self.emu, cs_insn)
        self.assertEqual(len(entries), 2)
        self.assertIsNone(entries[0].value)
        self.assertEqual(entries[1].value, 7)

    def test_arm_compare_filters_the_status_register(self):
        """Two fixes pinned together. get_cmp_info builds the instruction
        from its platform ARGUMENT (from_capstone picked an arbitrary
        ARM-mode subclass -- V7R, whose platform has no Ghidra language,
        silently downgrading ARM compares to the Capstone fallback), and
        the platform's status register is not a compared value: ARM
        data-processing reads the carry through the barrel shifter, so a
        plain cmp reads cpsr under the flags mapping."""
        arm = platforms.Platform(
            platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(arm)
        emu.write_register("r0", 11)
        emu.write_register("r1", 22)
        cs_insn = _disasm_one(
            bytes.fromhex("010050e1"),
            0x1000,
            capstone.CS_ARCH_ARM,
            capstone.CS_MODE_ARM,
        )  # cmp r0, r1
        entries = trace_execution.get_cmp_info(arm, emu, cs_insn)
        self.assertEqual(
            sorted((e.source.name, e.value) for e in entries),
            [("r0", 11), ("r1", 22)],
        )

    def test_dual_role_register_is_reported_as_compared(self):
        """`cmp rax, [rax]`: rax is both the address and one compared
        value. The analysis's role tracking (address_only_uses) tells the
        two apart, so rax is reported alongside the memory cell -- the
        imprecision the old read-set filter had to accept."""
        cs_insn = self._decode(b"\x48\x3b\x00")  # cmp rax, [rax]
        self.emu.write_register("rax", 0x2000)
        self.emu.map_memory(0x2000, 0x1000)
        entries = trace_execution.get_cmp_info(self.platform, self.emu, cs_insn)
        self.assertEqual(len(entries), 2)
        kinds = {type(e.source) for e in entries}
        self.assertEqual(kinds, {RegisterOperand, BSIDMemoryReferenceOperand})
        reg = next(e for e in entries if isinstance(e.source, RegisterOperand))
        self.assertEqual(reg.source.name, "rax")
        self.assertEqual(reg.value, 0x2000)

    def test_non_compare_returns_empty(self):
        # mov rax, 5
        cs_insn = self._decode(b"\x48\xc7\xc0\x05\x00\x00\x00")
        self.assertEqual(cs_insn.mnemonic, "mov")
        self.assertEqual(
            trace_execution.get_cmp_info(self.platform, self.emu, cs_insn), []
        )


class TraceElementCmpValuesTests(unittest.TestCase):
    """TraceElement.cmp_values: optional, excluded from __eq__ and repr."""

    @staticmethod
    def _element(**kwargs):
        return TraceElement(0x1000, 0, "cmp", "rax, 5", [], False, [5], **kwargs)

    def test_construct_without_cmp_values_defaults_empty(self):
        te = self._element()
        self.assertEqual(te.cmp_values, [])

    def test_equality_ignores_cmp_values(self):
        te_a = self._element(cmp_values=[0x1234, 5])
        te_b = self._element(cmp_values=[0x9999, None])
        self.assertEqual(te_a, te_b)

    def test_repr_excludes_cmp_values(self):
        te = self._element(cmp_values=[0x1234, 5])
        self.assertNotIn("cmp_values", repr(te))


class TraceExecutionUndecodableInsnTests(unittest.TestCase):
    """run() must stop with ER_FAIL when pc points at undecodable bytes.

    Previously get_insn indexed capstone's empty result (cs_insns[0]) and
    the IndexError escaped run(), aborting the whole analysis.
    """

    def test_undecodable_pc_yields_er_fail_hint(self):
        platform = _analyses_amd64_platform()
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        # 0x06 is not a valid opcode in 64-bit mode; capstone decodes
        # nothing, though the memory itself is mapped and readable.
        code = state.memory.RawMemory.from_bytes(b"\x06" * 16, 0x1000)
        machine.add(code)
        cpu.rip.set(0x1000)
        machine.add(cpu)
        machine.add_exit_point(0x1000 + 16)

        hinter = _RecordingHinter()
        analysis = trace_execution.TraceExecution(hinter, num_insns=4)
        analysis.run(machine)

        hints = [h for h in hinter.sent if isinstance(h, TraceExecutionHint)]
        self.assertEqual(len(hints), 1)
        hint = hints[0]
        self.assertEqual(hint.emu_result, TraceRes.ER_FAIL)
        self.assertEqual(hint.trace, [])
        self.assertIn("no decodable instruction", str(hint.exception))
        self.assertIn("0x1000", str(hint.exception))


BINARIES_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if not (BINARIES_TESTS_DIR / "pe").is_dir():
    # Running standalone next to a checkout; fall back to the repo layout.
    BINARIES_TESTS_DIR = BINARIES_TESTS_DIR.parent / "tests"

_TEST_BINARIES_BUILT = (BINARIES_TESTS_DIR / "pe" / "pe.amd64.pe").exists()
_BINARIES_SKIP_REASON = "compiled test binaries not present (nix build ./ci#tests)"

AMD64_PLATFORM = platforms.Platform(
    platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
)
I386_PLATFORM = platforms.Platform(
    platforms.Architecture.X86_32, platforms.Byteorder.LITTLE
)


def _build_two_text_relocatable() -> bytes:
    """Build a minimal ELF64 relocatable with two executable sections.

    Layout (section indices):
      0 NULL, 1 .text (16 bytes), 2 .text2 (16 bytes),
      3 .symtab (func1 -> .text+0, func2 -> .text2+0),
      4 .strtab, 5 .shstrtab

    Symbols in the second executable section only resolve correctly if
    the loader records each executable section's offset within the
    accumulated text buffer.
    """
    text1 = bytes(range(0xA0, 0xB0))  # 16 distinctive bytes
    text2 = bytes(range(0xC0, 0xD0))  # 16 different bytes

    strtab = b"\0func1\0func2\0"
    shstrtab = b"\0.text\0.text2\0.symtab\0.strtab\0.shstrtab\0"

    def sym(name_off, info, shndx, value, size):
        return struct.pack("<IBBHQQ", name_off, info, 0, shndx, value, size)

    STT_FUNC = 2
    STB_GLOBAL = 1
    symtab = b"".join(
        [
            sym(0, 0, 0, 0, 0),  # null symbol
            sym(1, (STB_GLOBAL << 4) | STT_FUNC, 1, 0, 16),  # func1
            sym(7, (STB_GLOBAL << 4) | STT_FUNC, 2, 0, 16),  # func2
        ]
    )

    ehsize = 64
    contents = [text1, text2, symtab, strtab, shstrtab]
    offsets = []
    pos = ehsize
    for content in contents:
        pos = (pos + 15) & ~15
        offsets.append(pos)
        pos += len(content)
    shoff = (pos + 15) & ~15

    SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 1, 2, 3
    SHF_ALLOC, SHF_EXECINSTR = 0x2, 0x4

    def shdr(name_off, typ, flags, offset, size, link, info, align, entsize):
        return struct.pack(
            "<IIQQQQIIQQ",
            name_off,
            typ,
            flags,
            0,
            offset,
            size,
            link,
            info,
            align,
            entsize,
        )

    shdrs = b"".join(
        [
            shdr(0, 0, 0, 0, 0, 0, 0, 0, 0),
            shdr(
                1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, offsets[0], 16, 0, 0, 16, 0
            ),
            shdr(
                7, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, offsets[1], 16, 0, 0, 16, 0
            ),
            shdr(14, SHT_SYMTAB, 0, offsets[2], len(symtab), 4, 1, 8, 24),
            shdr(22, SHT_STRTAB, 0, offsets[3], len(strtab), 0, 0, 1, 0),
            shdr(30, SHT_STRTAB, 0, offsets[4], len(shstrtab), 0, 0, 1, 0),
        ]
    )

    ET_REL, EM_X86_64 = 1, 62
    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        b"\x7fELF",
        2,  # ELFCLASS64
        1,  # ELFDATA2LSB
        1,  # EV_CURRENT
        0,  # ELFOSABI_NONE
        0,  # ABI version
        ET_REL,
        EM_X86_64,
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        shoff,
        0,  # e_flags
        ehsize,
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        6,  # e_shnum
        5,  # e_shstrndx
    )

    image = bytearray(ehdr)
    for content, offset in zip(contents, offsets):
        image.extend(b"\0" * (offset - len(image)))
        image.extend(content)
    image.extend(b"\0" * (shoff - len(image)))
    image.extend(shdrs)
    return bytes(image)


class ElfLoongArch32Tests(unittest.TestCase):
    """A 32-bit EM_LOONGARCH image loads as LoongArch32."""

    PATH = BINARIES_TESTS_DIR / "elf" / "elf.la32.elf"

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_loads_as_loongarch32(self):
        with self.PATH.open("rb") as f:
            code = Executable.from_elf(f)
        self.assertEqual(code.platform.architecture, platforms.Architecture.LOONGARCH32)
        self.assertEqual(code.entrypoint, code.get_symbol_value("_start"))


class LoongArch32ElfRelocatorTests(unittest.TestCase):
    """LoongArch32 relocations are word-sized; R_LARCH_64 is not one of them."""

    class _Elf(_FakeElf):
        # Serves REL addends, recording the width each read asked for.
        def __init__(self, address: int = 0, addend: int = 0):
            super().__init__(address)
            self.addend = addend
            self.read_sizes: list = []

        def read_int(self, address, size, byteorder):
            self.read_sizes.append(size)
            return self.addend

    def _value(self, type_, *, value=0, baseaddr=0, addend=0, is_rela=True, elf=None):
        rela = ElfRela(
            is_rela=is_rela,
            offset=0x2000,
            type=type_,
            symbol=_make_symbol(value=value, baseaddr=baseaddr),
            addend=addend,
        )
        return LoongArch32ElfRelocator()._compute_value(rela, elf or self._Elf())

    def test_r_larch_32(self):
        # R_LARCH_32 == 1: S + A, as a 32-bit word.
        self.assertEqual(
            self._value(1, value=0x1000, baseaddr=0x400000, addend=0x10),
            (0x401010).to_bytes(4, "little"),
        )

    def test_r_larch_jump_slot(self):
        # R_LARCH_JUMP_SLOT == 5: also S + A, as a 32-bit word.
        self.assertEqual(
            self._value(5, value=0x1000, baseaddr=0x400000),
            (0x401000).to_bytes(4, "little"),
        )

    def test_r_larch_relative_wraps_to_32_bits(self):
        # R_LARCH_RELATIVE == 3: B + A, reduced modulo 2**32.
        elf = self._Elf(address=0xFFFFFFF0)
        self.assertEqual(
            self._value(3, addend=0x20, elf=elf), (0x10).to_bytes(4, "little")
        )

    def test_rel_addends_are_read_as_words(self):
        for type_ in (1, 3, 5):
            with self.subTest(type=type_):
                elf = self._Elf(address=0x400000, addend=0x8)
                self._value(type_, is_rela=False, elf=elf)
                self.assertEqual(elf.read_sizes, [4])

    def test_r_larch_64_is_unsupported(self):
        # R_LARCH_64 == 2 has no meaning in a 32-bit image.
        with self.assertRaisesRegex(
            exceptions.ConfigurationError, "Valid, but unsupported"
        ):
            self._value(2)


class AngrV850UserOpTests(unittest.TestCase):
    """angr runs the V850 instructions whose p-code calls user operations:
    di, ei and the sync instructions do nothing more, halt stops emulation,
    and the saturating instructions clamp an overflowing result."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.V850, platforms.Byteorder.LITTLE
    )
    MOV_R7_R9 = "0748"  # mov r7, r9

    def _run(self, code: str, **regs: int):
        code_bytes = bytes.fromhex(code)
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(self.PLATFORM)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code_bytes, address=0x1000))
        cpu.pc.set(0x1000)
        for name in ("r6", "r7", "r8", "r9", "psw"):
            getattr(cpu, name).set(regs.get(name, 0))
        emulator = emulators.AngrEmulator(self.PLATFORM)
        emulator.add_exit_point(0x1000 + len(code_bytes))
        return machine.emulate(emulator).get_cpu()

    def test_satadd_clamps_positive_overflow(self):
        # satadd r6, r7; mov r7, r9: the next instruction sees the clamp.
        cpu = self._run("c638" + self.MOV_R7_R9, r6=1, r7=0x7FFFFFFF)
        self.assertEqual(cpu.r7.get(), 0x7FFFFFFF)
        self.assertEqual(cpu.r9.get(), 0x7FFFFFFF)
        self.assertEqual(cpu.psw.get() & 0x14, 0x14)  # SAT and OV

    def test_satadd_clamps_negative_overflow(self):
        cpu = self._run("c638", r6=0xFFFFFFFF, r7=0x80000000)
        self.assertEqual(cpu.r7.get(), 0x80000000)

    def test_satadd_without_overflow(self):
        cpu = self._run("c638", r6=3, r7=5)
        self.assertEqual(cpu.r7.get(), 8)
        self.assertEqual(cpu.psw.get() & 0x14, 0)

    def test_satadd_three_operands(self):
        cpu = self._run("e63fba43", r6=1, r7=0x7FFFFFFF)  # satadd r6, r7, r8
        self.assertEqual(cpu.r8.get(), 0x7FFFFFFF)
        self.assertEqual(cpu.r7.get(), 0x7FFFFFFF)

    def test_satadd_twice_in_one_block(self):
        cpu = self._run("c638c638", r6=1, r7=0x7FFFFFFE)
        self.assertEqual(cpu.r7.get(), 0x7FFFFFFF)

    def test_satsub_clamps(self):
        cpu = self._run("a638", r6=1, r7=0x80000000)  # satsub r6, r7
        self.assertEqual(cpu.r7.get(), 0x80000000)

    def test_di_and_ei(self):
        self.assertEqual(self._run("e0076001").psw.get(), 0x20)  # di sets ID
        self.assertEqual(self._run("e0876001", psw=0x20).psw.get(), 0)  # ei

    def test_synce(self):
        self.assertEqual(self._run("1d00").pc.get(), 0x1002)

    def test_halt_stops(self):
        cpu = self._run("e0072001" + self.MOV_R7_R9, r7=5)
        self.assertEqual(cpu.pc.get(), 0x1004)
        self.assertEqual(cpu.r9.get(), 0)


class V850ElfRelocatorTests(unittest.TestCase):
    """V850 GCC-ABI relocations patch the same bytes GNU ld does.

    The instructions and expected results come from a GNU as object linked
    with binutils 2.46's ld: code at 0x10000, ``value`` at 0x20000, ``far`` at
    0x48000 (a low halfword with bit 15 set, so ``hi()`` rounds up), ``near``
    at 0x1001a and ``helper`` at 0x1001c.
    """

    class _Elf:
        def __init__(self, address: int, code: bytes):
            self.address = address
            self.code = code

        def read_int(self, address, size, byteorder):
            start = address - self.address
            return int.from_bytes(self.code[start : start + size], byteorder.value)

    def _value(self, type_, offset, insn, symbol, addend=0, is_rela=True):
        rela = ElfRela(
            is_rela=is_rela,
            offset=offset,
            type=type_,
            symbol=_make_symbol(value=symbol, baseaddr=0),
            addend=addend,
        )
        return V850ElfRelocator()._compute_value(
            rela, self._Elf(offset, bytes.fromhex(insn))
        )

    def test_hi16_s_rounds_up(self):
        # movhi hi(far), r0, r6
        self.assertEqual(self._value(3, 0x10002, "0000", 0x47FF0, 0x10).hex(), "0500")

    def test_lo16(self):
        # movea lo(far), r6, r6
        self.assertEqual(self._value(5, 0x10006, "0000", 0x47FF0, 0x10).hex(), "0080")

    def test_hi16(self):
        # movhi hi0(value), r0, r8
        self.assertEqual(self._value(4, 0x1000A, "0000", 0x20000).hex(), "0200")

    def test_lo16_s1_keeps_bit_0(self):
        # ld.w lo(value)[r6], r7: bit 0 of the displacement field is opcode.
        self.assertEqual(self._value(37, 0x1000E, "0100", 0x20000).hex(), "0100")

    def test_22_pcrel(self):
        # jarl helper, lp
        self.assertEqual(self._value(2, 0x10010, "80ff0000", 0x1001C).hex(), "80ff0c00")

    def test_9_pcrel(self):
        # bne near
        self.assertEqual(self._value(1, 0x10014, "8a05", 0x1001A).hex(), "ba05")

    def test_abs32(self):
        # ptr: .word value
        self.assertEqual(self._value(6, 0x20004, "00000000", 0x20000).hex(), "00000200")

    def test_pcrel_out_of_range(self):
        with self.assertRaisesRegex(exceptions.ConfigurationError, "out of range"):
            self._value(1, 0x10014, "8a05", 0x10114)

    def test_lo16_s1_odd(self):
        with self.assertRaisesRegex(exceptions.ConfigurationError, "odd"):
            self._value(37, 0x1000E, "0100", 0x20001)

    def test_rel_refused(self):
        with self.assertRaisesRegex(exceptions.ConfigurationError, "REL relocation"):
            self._value(6, 0x20004, "00000000", 0x20000, is_rela=False)

    def test_unsupported_type(self):
        # R_V850_SDA_16_16_OFFSET needs __gp, which the loader does not provide.
        with self.assertRaisesRegex(exceptions.ConfigurationError, "unsupported"):
            self._value(9, 0x10002, "0000", 0x20000)

    def test_invalid_type(self):
        # R_V810_WLO, an EM_V800 relocation, is past the GCC ABI's table.
        with self.assertRaisesRegex(exceptions.ConfigurationError, "Invalid"):
            self._value(0x34, 0x10002, "0000", 0x20000)


class ElfV800Tests(unittest.TestCase):
    """The loader refuses EM_V800 (RH850 ABI) images. An EM_V850 one flagged
    as V850E3v5 loads as V850, with a warning that RH850-only instructions
    are not modelled."""

    PATH = BINARIES_TESTS_DIR / "exitpoint" / "exitpoint.v850.elf"

    def _image(self, flags: int, machine: int) -> io.BytesIO:
        image = bytearray(self.PATH.read_bytes())
        struct.pack_into("<H", image, 18, machine)  # e_machine
        struct.pack_into("<I", image, 36, flags)  # e_flags
        return io.BytesIO(bytes(image))

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_v800_refused(self):
        with self.assertRaisesRegex(exceptions.ConfigurationError, "EM_V800"):
            Executable.from_elf(self._image(0, machine=36))  # EM_V800

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_v850_flagged_rh850(self):
        image = self._image(0x60000000, machine=87)  # EM_V850, V850E3v5
        with self.assertLogs(level="WARNING") as logs:
            code = Executable.from_elf(image)
        self.assertEqual(code.platform.architecture, platforms.Architecture.V850)
        self.assertIn(
            "EM_V850 image flagged as V850E3v5 (RH850)", "\n".join(logs.output)
        )

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_v850_loads_as_v850(self):
        # The test binaries are built for V850E1 (core field 0x20000000).
        with self.assertNoLogs(level="WARNING"):
            with self.PATH.open("rb") as f:
                code = Executable.from_elf(f)
        self.assertEqual(code.platform.architecture, platforms.Architecture.V850)

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_v850_flagged_v850e2v3(self):
        # V850E2V3 is binutils' name for the V850E2M that SmallWorld models.
        image = bytearray(self.PATH.read_bytes())
        struct.pack_into("<I", image, 36, 0x40000000)  # e_flags
        with self.assertNoLogs(level="WARNING"):
            code = Executable.from_elf(io.BytesIO(bytes(image)))
        self.assertEqual(code.platform.architecture, platforms.Architecture.V850)


class ElfUnknownMachineTests(unittest.TestCase):
    """A machine type LIEF doesn't know is reported, not an AttributeError.

    LIEF gives such a type as a plain int rather than an ARCH. 0x9080 is
    EM_CYGNUS_V850, the number early Cygnus toolchains used for V850.
    """

    PATH = BINARIES_TESTS_DIR / "exitpoint" / "exitpoint.v850.elf"

    def _image(self) -> io.BytesIO:
        image = bytearray(self.PATH.read_bytes())
        struct.pack_into("<H", image, 18, 0x9080)  # e_machine
        return io.BytesIO(bytes(image))

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_refused(self):
        with self.assertRaisesRegex(
            exceptions.ConfigurationError, "Unknown value of e_machine: 0x9080"
        ):
            Executable.from_elf(self._image())

    @unittest.skipUnless(PATH.exists(), _BINARIES_SKIP_REASON)
    def test_loads_with_ignore_platform(self):
        platform = platforms.Platform(
            platforms.Architecture.V850, platforms.Byteorder.LITTLE
        )
        code = Executable.from_elf(
            self._image(), platform=platform, ignore_platform=True
        )
        self.assertEqual(code.platform, platform)


class MicroMIPSIsaModeTests(unittest.TestCase):
    """The isa_mode pseudo-register: Ghidra keeps it in the ISA_MODE decode
    context and an odd pc selects microMIPS; backends that run only microMIPS
    do not support it."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
    )

    def _ghidra(self):
        _ensure_pyghidra_started()
        return emulators.ghidra.GhidraEmulator(self.PLATFORM)

    def test_ghidra_starts_in_micromips(self):
        self.assertEqual(self._ghidra().read_register("isa_mode"), 1)

    def test_ghidra_isa_mode_round_trips(self):
        emu = self._ghidra()
        emu.write_register("isa_mode", 0)
        self.assertEqual(emu.read_register("isa_mode"), 0)
        emu.write_register("isa_mode", 1)
        self.assertEqual(emu.read_register("isa_mode"), 1)

    def test_ghidra_odd_pc_selects_micromips(self):
        emu = self._ghidra()
        emu.write_register("isa_mode", 0)
        emu.write_register("pc", 0x1001)
        self.assertEqual(emu.read_register("pc"), 0x1000)
        self.assertEqual(emu.read_register("isa_mode"), 1)

    def test_ghidra_even_pc_keeps_isa_mode(self):
        emu = self._ghidra()
        emu.write_register("isa_mode", 0)
        emu.write_register("pc", 0x1000)
        self.assertEqual(emu.read_register("isa_mode"), 0)

    def test_ghidra_isa_mode_out_of_range(self):
        emu = self._ghidra()
        for value in (2, -1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    emu.write_register("isa_mode", value)
        self.assertEqual(emu.read_register("isa_mode"), 1)

    def test_unicorn_isa_mode_unsupported(self):
        emu = emulators.UnicornEmulator(self.PLATFORM)
        with self.assertRaises(exceptions.UnsupportedRegisterError):
            emu.write_register("isa_mode", 0)

    def test_angr_isa_mode_unsupported(self):
        emu = emulators.AngrEmulator(self.PLATFORM)
        with self.assertRaises(exceptions.UnsupportedRegisterError):
            emu.write_register("isa_mode", 0)

    def test_ghidra_get_and_set_isa_mode(self):
        emu = self._ghidra()
        self.assertEqual(emu.get_isa_mode(), 1)
        emu.set_isa_mode(0)
        self.assertEqual(emu.get_isa_mode(), 0)
        self.assertEqual(emu.read_register("isa_mode"), 0)

    def test_single_isa_backends_refuse_set_isa_mode(self):
        for emu in (
            emulators.UnicornEmulator(self.PLATFORM),
            emulators.AngrEmulator(self.PLATFORM),
        ):
            with self.subTest(emulator=type(emu).__name__):
                with self.assertRaises(exceptions.UnsupportedRegisterError):
                    emu.set_isa_mode(0)

    def test_isa_mode_needs_two_instruction_sets(self):
        emu = emulators.UnicornEmulator(
            platforms.Platform(platforms.Architecture.MIPS32, platforms.Byteorder.BIG)
        )
        with self.assertRaises(exceptions.ConfigurationError):
            emu.get_isa_mode()
        with self.assertRaises(exceptions.ConfigurationError):
            emu.set_isa_mode(0)

    def test_model_hooks_the_even_address(self):
        class Nop(state.models.Model):
            name = "nop"
            platform = MicroMIPSIsaModeTests.PLATFORM
            abi = platforms.ABI.NONE

            def model(self, emulator):
                pass

        self.assertEqual(Nop(0x1001)._address, 0x1000)

    def test_unicorn_odd_pc_reads_back_even(self):
        emu = emulators.UnicornEmulator(self.PLATFORM)
        emu.write_register("pc", 0x1001)
        self.assertEqual(emu.read_register("pc"), 0x1000)

    def _angr(self, platform=None):
        emu = emulators.AngrEmulator(platform or self.PLATFORM)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, bytes.fromhex("30400005") + bytes(12))  # addiu v0,zero,5
        emu.write_register("v0", 0)
        return emu

    def test_angr_odd_pc_reads_back_even(self):
        # Written before initialization, which applies it, and after.
        emu = self._angr()
        emu.write_register("pc", 0x1001)
        emu.initialize()
        self.assertEqual(emu.read_register("pc"), 0x1000)
        emu.write_register("pc", 0x1003)
        self.assertEqual(emu.read_register("pc"), 0x1002)

    def test_angr_concrete_bv_pc_reads_back_even(self):
        emu = self._angr()
        emu.initialize()
        emu.write_register("pc", claripy.BVV(0x1001, 32))
        self.assertEqual(emu.read_register("pc"), 0x1000)

    def test_angr_runs_from_odd_pc(self):
        emu = self._angr()
        emu.write_register("pc", 0x1001)
        emu.add_exit_point(0x1004)
        emu.run()
        self.assertEqual(emu.read_register("v0"), 5)

    def test_angr_mips32_pc_unchanged(self):
        mips32 = platforms.Platform(
            platforms.Architecture.MIPS32, platforms.Byteorder.BIG
        )
        emu = self._angr(mips32)
        emu.write_register("pc", 0x1001)
        emu.initialize()
        self.assertEqual(emu.read_register("pc"), 0x1001)


class ArmIsaModeTests(unittest.TestCase):
    """get_isa_mode/set_isa_mode on ARM read and write cpsr's T bit, or the
    backend's own Thumb state where its registers don't reach it."""

    A_PROFILE = platforms.Platform(
        platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
    )
    CODE = 0x1000
    # movs r0, #42 twice, in Thumb; mov r0, #7 twice, in ARM.
    THUMB = (0x202A).to_bytes(2, "little") * 2
    ARM = (0xE3A00007).to_bytes(4, "little") * 2

    def _emulators(self):
        yield "unicorn", lambda p: emulators.UnicornEmulator(p)
        yield "angr", lambda p: emulators.AngrEmulator(p)

        def ghidra(p):
            _ensure_pyghidra_started()
            return emulators.GhidraEmulator(p)

        yield "ghidra", ghidra
        if _TRITON_AVAILABLE:
            yield "triton", lambda p: emulators.TritonEmulator(p)
        if _STYX_AVAILABLE:
            yield "styx", lambda p: emulators.StyxEmulator(p)

    def _run(self, emu, mode):
        code = self.THUMB if mode else self.ARM
        emu.map_memory(self.CODE, 0x1000)
        emu.write_code(self.CODE, code)
        emu.write_register("r0", 0)
        emu.write_register("pc", self.CODE)
        emu.set_isa_mode(mode)
        self.assertEqual(emu.get_isa_mode(), mode)
        emu.add_exit_point(self.CODE + len(code))
        emu.step()
        self.assertEqual(emu.read_register("r0"), 0x2A if mode else 7)
        self.assertEqual(emu.get_isa_mode(), mode)

    def test_mode_selects_the_instruction_set(self):
        for name, make in self._emulators():
            for mode in (1, 0):
                with self.subTest(emulator=name, mode=mode):
                    self._run(make(self.A_PROFILE), mode)

    def test_get_and_set_thumb_are_deprecated(self):
        emu = emulators.UnicornEmulator(self.A_PROFILE)
        with self.assertWarns(DeprecationWarning):
            emu.set_thumb(True)
        self.assertEqual(emu.get_isa_mode(), 1)
        with self.assertWarns(DeprecationWarning):
            self.assertIs(emu.get_thumb(), True)
        with self.assertWarns(DeprecationWarning):
            emu.set_thumb(False)
        self.assertEqual(emu.get_isa_mode(), 0)

    def test_m_profile_runs_only_thumb(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V7M, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(platform)
        self.assertEqual(emu.get_isa_mode(), 1)
        emu.set_isa_mode(1)
        with self.assertRaises(exceptions.ConfigurationError):
            emu.set_isa_mode(0)

    def test_armv4_has_no_thumb(self):
        platform = platforms.Platform(
            platforms.Architecture.ARM_V4, platforms.Byteorder.LITTLE
        )
        emu = emulators.UnicornEmulator(platform)
        with self.assertRaises(exceptions.ConfigurationError):
            emu.get_isa_mode()


class MicroMIPSSymbolicIsaModeTests(unittest.TestCase):
    """The isa_mode pseudo-register and an odd pc on the symbolic Ghidra
    emulator, which handles them as the concrete one does."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
    )

    def _emu(self):
        _ensure_pyghidra_started()
        return emulators.ghidra.GhidraSymbolicEmulator(self.PLATFORM)

    def test_starts_in_micromips(self):
        self.assertEqual(self._emu().read_register_content("isa_mode"), 1)

    def test_isa_mode_round_trips(self):
        emu = self._emu()
        emu.write_register_content("isa_mode", 0)
        self.assertEqual(emu.read_register_content("isa_mode"), 0)
        emu.write_register_content("isa_mode", 1)
        self.assertEqual(emu.read_register_content("isa_mode"), 1)

    def test_isa_mode_reads_as_concrete_bv(self):
        emu = self._emu()
        emu.write_register_content("isa_mode", 0)
        value = emu.read_register_symbolic("isa_mode")
        self.assertFalse(value.symbolic)
        self.assertEqual(value.concrete_value, 0)

    def test_symbolic_isa_mode_rejected(self):
        with self.assertRaises(exceptions.SymbolicValueError):
            self._emu().write_register_content("isa_mode", claripy.BVS("mode", 8))

    def test_odd_pc_selects_micromips(self):
        for value in (0x1001, claripy.BVV(0x1001, 32)):
            with self.subTest(value=value):
                emu = self._emu()
                emu.write_register_content("isa_mode", 0)
                emu.write_register_content("pc", value)
                self.assertEqual(emu.read_register_content("pc"), 0x1000)
                self.assertEqual(emu.read_register_content("isa_mode"), 1)

    def test_even_pc_keeps_isa_mode(self):
        emu = self._emu()
        emu.write_register_content("isa_mode", 0)
        emu.write_register_content("pc", 0x1000)
        self.assertEqual(emu.read_register_content("isa_mode"), 0)

    def test_runs_micromips_from_odd_pc(self):
        emu = self._emu()
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, bytes.fromhex("30400005") + bytes(12))
        emu.write_register_content("v0", 0)
        emu.write_register_content("pc", 0x1001)
        emu.step()
        self.assertEqual(emu.read_register_content("v0"), 5)


class MicroMIPSAngrMIPS32JumpTests(unittest.TestCase):
    """angr runs microMIPS only, so it warns, once, when the code jumps into
    standard MIPS32 code."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
    )
    LOGGER = "smallworld.emulators.angr.machdefs.micromips"

    # jr t9 with a nop in its delay slot, at 0x1000.
    JR_T9 = bytes.fromhex("00190f3c" "00000000") + bytes(24)

    def _run(self, code: bytes, registers, exit_point: int, target=None) -> None:
        emu = emulators.AngrEmulator(self.PLATFORM)
        emu.map_memory(0x1000, 0x2000)
        emu.write_code(0x1000, code)
        # 0x2000: addiu v0, zero, 5, unless given other code.
        emu.write_code(0x2000, target or bytes.fromhex("30400005") + bytes(12))
        for name, value in registers.items():
            emu.write_register(name, value)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(exit_point)
        emu.run()

    def test_jump_to_even_address_warns_once(self):
        # Two jumps to even addresses: 0x1000 to 0x2000, whose jr t8 goes back
        # to 0x1010.
        back = bytes.fromhex("00180f3c" "00000000") + bytes(8)
        with self.assertLogs(self.LOGGER, level="WARNING") as logs:
            self._run(self.JR_T9, {"t9": 0x2000, "t8": 0x1010}, 0x1014, back)
        self.assertEqual(len(logs.output), 1)

    def test_jump_to_odd_address_is_quiet(self):
        with self.assertNoLogs(self.LOGGER, level="WARNING"):
            self._run(self.JR_T9, {"t9": 0x2001, "v0": 0}, 0x2004)

    def test_return_to_exit_point_is_quiet(self):
        # jrc ra, to a harness's even exit address.
        code = bytes.fromhex("45bf") + bytes(14)
        with self.assertNoLogs(self.LOGGER, level="WARNING"):
            self._run(code, {"ra": 0x3000}, 0x3000)

    def test_calling_convention_is_o32(self):
        import angr

        cc = angr.calling_conventions.DEFAULT_CC["MIPS:BE:32:micro"]["Linux"]
        self.assertTrue(issubclass(cc, angr.calling_conventions.SimCCO32))
        self.assertEqual(cc.CALLER_SAVED_REGS, ["t9", "gp"])
        self.assertEqual(cc.FP_ARG_REGS, [])


class MicroMIPSAngrJalxTests(unittest.TestCase):
    """Decoding a jalx leaves sleigh's context saying standard MIPS32 starts
    at its target; angr's microMIPS engine must not keep decoding with it."""

    PLATFORM = platforms.Platform(
        platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
    )

    JALX = bytes.fromhex("f0000800")  # jalx 0x2000
    NOP16 = bytes.fromhex("0c00")

    @staticmethod
    def _addiu_v0(value: int) -> bytes:
        return bytes.fromhex("3040") + value.to_bytes(2, "big")

    def _image(self) -> bytes:
        image = bytearray(self.NOP16 * 0x1008)
        # 0x1000: jalx 0x2000, with a 16-bit nop in its delay slot.
        image[0:4] = self.JALX
        # 0x1ff8: a block that starts below the jalx target and runs into it.
        image[0x1000:0x1004] = self._addiu_v0(7)
        # 0x3000: microMIPS well above the jalx target.
        image[0x2000:0x2004] = self._addiu_v0(5)
        return bytes(image)

    def _emulator(self):
        image = self._image()
        emu = emulators.AngrEmulator(self.PLATFORM)
        emu.map_memory(0x1000, len(image))
        emu.write_code(0x1000, image)
        emu.write_register("v0", 0)
        return emu

    def _run(self, emu, start: int, stop: int) -> int:
        emu.write_register("pc", start)
        emu.add_exit_point(stop)
        emu.run()
        return emu.read_register("v0")

    def _lifter_context(self, emu):
        import angr

        arch = emu.proj.arch
        return angr.engines.pcode.lifter.PcodeLifter.get_lifter(arch).context

    def test_jalx_does_not_reach_a_later_emulator(self):
        self._run(self._emulator(), 0x1000, 0x2000)
        self.assertEqual(self._run(self._emulator(), 0x3000, 0x3004), 5)

    def test_jalx_target_decodes_as_micromips(self):
        self.assertEqual(self._run(self._emulator(), 0x1000, 0x2004), 7)

    def test_block_running_into_jalx_target(self):
        emu = self._emulator()
        emu.initialize()
        # Lift the jalx without running it; the factory bounds blocks by pc.
        emu.write_register("pc", 0x1000)
        emu.state.block(0x1000).vex
        self.assertEqual(self._run(emu, 0x1FF8, 0x2004), 7)

    def test_jalx_lifted_outside_the_engine(self):
        emu = self._emulator()
        emu.initialize()
        self._lifter_context(emu).translate(self.JALX + self.NOP16, 0x1000)
        self.assertEqual(self._run(emu, 0x3000, 0x3004), 5)


class MicroMIPSSysVModelTests(unittest.TestCase):
    """microMIPS uses MIPS32's o32 calling convention, so the System V C and
    POSIX models exist for it as for MIPS32, and behave the same."""

    BYTEORDERS = (platforms.Byteorder.BIG, platforms.Byteorder.LITTLE)

    @staticmethod
    def _platform(arch, byteorder):
        return platforms.Platform(arch, byteorder)

    def _micro(self, byteorder):
        return self._platform(platforms.Architecture.MIPS32_MICROMIPS, byteorder)

    def test_lookups(self):
        sysv = platforms.ABI.SYSTEMV
        for byteorder in self.BYTEORDERS:
            platform = self._micro(byteorder)
            with self.subTest(byteorder=byteorder.name):
                for name in ("strlen", "malloc", "printf", "open", "sigaction"):
                    model = state.models.Model.lookup(name, platform, sysv, 0x2000)
                    self.assertEqual(model.platform, platform)
                context = state.models.cstd.CStdCallingContext.for_platform_and_abi(
                    platform, sysv
                )
                self.assertNotIsInstance(context, state.models.Model)
                self.assertEqual(context.platform, platform)
                state.models.errno.ErrnoResolver.for_platform(platform, sysv)

    def _call_llabs(self, platform, value: int):
        # Calls the model directly, on registers set up as a caller would.
        emu = emulators.UnicornEmulator(platform)
        model = state.models.Model.lookup(
            "llabs", platform, platforms.ABI.SYSTEMV, 0x2000
        )
        for register in ("a0", "a1", "a2", "a3", "v0", "v1"):
            emu.write_register(register, 0)
        model.set_argument(0, emu, value)
        model.model(emu)
        return emu.read_register("v0"), emu.read_register("v1")

    def test_eight_byte_return_matches_mips32(self):
        value = -0x123456789  # llabs gives 0x123456789, spanning v0 and v1
        for byteorder in self.BYTEORDERS:
            with self.subTest(byteorder=byteorder.name):
                mips32 = self._platform(platforms.Architecture.MIPS32, byteorder)
                self.assertEqual(
                    self._call_llabs(self._micro(byteorder), value),
                    self._call_llabs(mips32, value),
                )

    def _run_strlen(self, platform, engine):
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        # jalr t9, with a 32-bit nop in its delay slot.
        code = bytes.fromhex("03f90f3c" "00000000")
        if platform.byteorder == platforms.Byteorder.LITTLE:
            code = b"".join(code[i : i + 2][::-1] for i in range(0, len(code), 2))
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        trampolines = state.memory.Memory(0x2000, 0x10)
        trampolines[0] = state.BytesValue(bytes(0x10), None)
        machine.add(trampolines)
        string = state.memory.Memory(0x3000, 0x10)
        string[0] = state.BytesValue(b"hello\0".ljust(0x10, b"\0"), None)
        machine.add(string)
        machine.add(
            state.models.Model.lookup("strlen", platform, platforms.ABI.SYSTEMV, 0x2000)
        )
        cpu.pc.set(0x1000)
        cpu.t9.set(0x2001)  # a pointer to microMIPS code
        cpu.a0.set(0x3000)
        cpu.v0.set(0)
        machine.add_exit_point(0x1008)
        return machine.emulate(engine(platform)).get_cpu()

    def test_strlen_model_runs(self):
        _ensure_pyghidra_started()
        engines = (
            emulators.UnicornEmulator,
            emulators.GhidraEmulator,
            emulators.AngrEmulator,
        )
        for byteorder in self.BYTEORDERS:
            for engine in engines:
                with self.subTest(byteorder=byteorder.name, engine=engine.__name__):
                    cpu = self._run_strlen(self._micro(byteorder), engine)
                    self.assertEqual(cpu.v0.get(), 5)
                    self.assertEqual(cpu.pc.get(), 0x1008)

    def test_model_pickles(self):
        platform = self._micro(platforms.Byteorder.BIG)
        model = state.models.Model.lookup(
            "strlen", platform, platforms.ABI.SYSTEMV, 0x2000
        )
        copied = pickle.loads(pickle.dumps(model))
        self.assertIs(type(copied), type(model))
        self.assertEqual(copied.platform, platform)


class UnicornDelaySlotFaultTests(unittest.TestCase):
    """Unicorn reports a branch's fetch fault as a read fault in its delay
    slot. Telling the two apart needs the instruction that ran before the
    fault, which on microMIPS can be 2 or 4 bytes long."""

    # Each case: (architecture, code as big-endian halfwords or words,
    # expected failure, offset of the pc it reports).
    CASES = {
        # The halfword 0x4599 inside this addiu decodes as jr16 $t9, and t9
        # is unmapped; the fault is still the lw's read of a0.
        "addiu_then_load": (
            platforms.Architecture.MIPS32_MICROMIPS,
            "31004599" "fc440000" "0c000c00",  # addiu t0,zero,0x4599; lw v0,0(a0)
            exceptions.EmulationReadUnmappedFailure,
            4,
        ),
        "jr": (
            platforms.Architecture.MIPS32_MICROMIPS,
            "00190f3c" "00000000" "0c000c00",  # jr t9; nop
            exceptions.EmulationFetchUnmappedFailure,
            0,
        ),
        "jr16": (
            platforms.Architecture.MIPS32_MICROMIPS,
            "0c00" "4599" "0c00" "0c000c00",  # nop16; jr16 t9; nop16
            exceptions.EmulationFetchUnmappedFailure,
            2,
        ),
        "mips32_jr": (
            platforms.Architecture.MIPS32,
            "03200008" "00000000" "00000000",  # jr t9; nop
            exceptions.EmulationFetchUnmappedFailure,
            0,
        ),
    }

    @staticmethod
    def _code(arch, hexcode: str, byteorder) -> bytes:
        code = bytes.fromhex(hexcode)
        if byteorder == platforms.Byteorder.BIG:
            return code
        # Little-endian microMIPS stores each halfword little-endian.
        unit = 2 if arch == platforms.Architecture.MIPS32_MICROMIPS else 4
        return b"".join(code[i : i + unit][::-1] for i in range(0, len(code), unit))

    def _fault(self, name: str, byteorder, step: bool):
        arch, hexcode, _, _ = self.CASES[name]
        code = self._code(arch, hexcode, byteorder)
        emu = emulators.UnicornEmulator(platforms.Platform(arch, byteorder))
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code + bytes(0x20))
        for register in ("t9", "a0", "v0", "t0"):
            emu.write_register(register, 0)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(code))
        with self.assertRaises(exceptions.EmulationError) as caught:
            if step:
                for _ in range(len(code)):
                    emu.step()
            else:
                emu.run()
        return caught.exception

    def test_faults(self):
        for name, (_, _, expected, offset) in self.CASES.items():
            for byteorder in (platforms.Byteorder.BIG, platforms.Byteorder.LITTLE):
                for step in (False, True):
                    with self.subTest(case=name, byteorder=byteorder.name, step=step):
                        fault = self._fault(name, byteorder, step)
                        self.assertIs(type(fault), expected)
                        self.assertEqual(fault.pc, 0x1000 + offset)


class ElfMicroMIPSSymbolTests(unittest.TestCase):
    """A microMIPS code symbol's value carries the ISA bit, whichever table it
    comes from, and so do relocated pointers to the code."""

    LINK_ELF = BINARIES_TESTS_DIR / "link_elf"
    LIB_BASE = 0x800000
    FOO = 0x10260  # foo's address in the library, as .symtab records it

    def _load(self, name: str, user_base=None) -> ElfExecutable:
        path = self.LINK_ELF / name
        if not path.exists():
            self.skipTest(f"{path} not built (run `make micromips` in tests/)")
        with path.open("rb") as f:
            return ElfExecutable(f, user_base=user_base)

    def _word(self, elf: ElfExecutable, symbol: str) -> int:
        return elf.read_int(elf.get_symbol_value(symbol), 4, elf.platform.byteorder)

    def test_symbol_tables_agree(self):
        for ext in ("micromips", "micromipsel"):
            with self.subTest(ext=ext):
                lib = self._load(f"micromips_lib.{ext}.so", self.LIB_BASE)
                # .dynsym has the ISA bit set and .symtab does not; both
                # load with it.
                self.assertEqual(
                    lib.get_symbol_value("foo"), self.LIB_BASE + self.FOO + 1
                )

    def test_pointer_has_isa_bit(self):
        for ext in ("micromips", "micromipsel"):
            with self.subTest(ext=ext):
                lib = self._load(f"micromips_lib.{ext}.so", self.LIB_BASE)
                self.assertEqual(
                    self._word(lib, "fooptr"), self.LIB_BASE + self.FOO + 1
                )

    def test_linked_import_has_isa_bit(self):
        for ext in ("micromips", "micromipsel"):
            with self.subTest(ext=ext):
                exe = self._load(f"micromips_import.{ext}.elf")
                lib = self._load(f"micromips_lib.{ext}.so", self.LIB_BASE)
                # Unresolved, the import stays null.
                self.assertEqual(self._word(exe, "fooref"), 0)
                exe.link_elf(lib)
                self.assertEqual(
                    self._word(exe, "fooref"), self.LIB_BASE + self.FOO + 1
                )

    def _relocate(self, type_: int, value: int) -> int:
        symbol = _make_symbol(value=value, baseaddr=0x400000)
        rela = ElfRela(is_rela=True, offset=0x2000, type=type_, symbol=symbol, addend=0)
        relocator = MIPSElfRelocator(
            platforms.Platform(
                platforms.Architecture.MIPS32_MICROMIPS, platforms.Byteorder.BIG
            )
        )
        value = relocator._compute_value(rela, _FakeElf())
        return int.from_bytes(value, "big")

    def test_relocations_keep_isa_bit(self):
        # R_MIPS_32, R_MIPS_REL32 and the GOT's R_MIPS_JUMP_SLOT.
        for type_ in (2, 3, 127):
            with self.subTest(type=type_):
                self.assertEqual(self._relocate(type_, 0x1001), 0x401001)
                self.assertEqual(self._relocate(type_, 0x1000), 0x401000)


class ElfMicroMIPSTests(unittest.TestCase):
    """EF_MIPS_MICROMIPS selects the microMIPS platform, whose entrypoint
    keeps the ISA bit; standard MIPS32 functions in such an image warn."""

    MICRO = BINARIES_TESTS_DIR / "elf" / "elf.micromips.elf"
    STANDARD = BINARIES_TESTS_DIR / "elf" / "elf.mips.elf"

    @unittest.skipUnless(MICRO.exists(), _BINARIES_SKIP_REASON)
    def test_static_image_has_no_got_to_miss(self):
        with self.assertNoLogs("smallworld.state.memory.elf.elf", level="ERROR"):
            with self.MICRO.open("rb") as f:
                Executable.from_elf(f)

    @unittest.skipUnless(MICRO.exists(), _BINARIES_SKIP_REASON)
    def test_micromips_image(self):
        with self.MICRO.open("rb") as f:
            code = Executable.from_elf(f)
        self.assertEqual(
            code.platform.architecture, platforms.Architecture.MIPS32_MICROMIPS
        )
        self.assertEqual(code.entrypoint, code.get_symbol_value("__start"))
        self.assertEqual(code.entrypoint & 1, 1)

    @unittest.skipUnless(STANDARD.exists(), _BINARIES_SKIP_REASON)
    def test_mips32_image(self):
        with self.STANDARD.open("rb") as f:
            code = Executable.from_elf(f)
        self.assertEqual(code.platform.architecture, platforms.Architecture.MIPS32)

    @unittest.skipUnless(STANDARD.exists(), _BINARIES_SKIP_REASON)
    def test_standard_function_in_micromips_image_warns(self):
        # Flag a standard MIPS32 image as microMIPS: __start lacks STO_MICROMIPS.
        image = bytearray(self.STANDARD.read_bytes())
        flags = struct.unpack_from(">I", image, 36)[0]
        struct.pack_into(">I", image, 36, flags | 0x02000000)  # EF_MIPS_MICROMIPS
        with self.assertLogs(level="WARNING") as logs:
            code = Executable.from_elf(io.BytesIO(bytes(image)))
        self.assertEqual(
            code.platform.architecture, platforms.Architecture.MIPS32_MICROMIPS
        )
        self.assertIn("standard MIPS32 functions", "\n".join(logs.output))
        self.assertIn("__start", "\n".join(logs.output))


def _build_bss_relocatable() -> bytes:
    """Build a minimal ELF64 relocatable with two .bss sections.

    Sections, in order: .text; .data (11 22 33 44); .bss (8 bytes), whose
    file offset points at .comment's ee bytes; .bss2 (64 bytes), whose file
    offset is 8 bytes from the end of the file; .data2 (55 66 77 88); then
    .comment and the symbol and string tables.  Symbols d, b, b2 and d2
    name the start of .data, .bss, .bss2 and .data2.
    """
    text = bytes(range(0xA0, 0xB0))
    data = bytes.fromhex("11223344")
    data2 = bytes.fromhex("55667788")
    comment = b"\xee" * 16

    strtab = b"\0d\0b\0b2\0d2\0"
    shstrtab = (
        b"\0.text\0.data\0.bss\0.bss2\0.data2\0.comment\0.symtab\0.strtab"
        b"\0.shstrtab\0"
    )

    def name(table, text):
        return table.index(b"\0" + text + b"\0") + 1

    STB_GLOBAL, STT_OBJECT = 1, 1

    def sym(sym_name, shndx):
        info = (STB_GLOBAL << 4) | STT_OBJECT
        return struct.pack("<IBBHQQ", name(strtab, sym_name), info, 0, shndx, 0, 4)

    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + b"".join(
        [sym(b"d", 2), sym(b"b", 3), sym(b"b2", 4), sym(b"d2", 5)]
    )

    ehsize = 64
    contents = [text, data, data2, comment, symtab, strtab, shstrtab]
    offsets = []
    pos = ehsize
    for content in contents:
        pos = (pos + 15) & ~15
        offsets.append(pos)
        pos += len(content)
    shoff = (pos + 15) & ~15
    shnum = 10
    end = shoff + shnum * 64

    SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_NOBITS = 1, 2, 3, 8
    SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
    WA = SHF_WRITE | SHF_ALLOC

    def shdr(sh_name, typ, flags, offset, size, link=0, info=0, align=1, entsize=0):
        return struct.pack(
            "<IIQQQQIIQQ",
            name(shstrtab, sh_name) if sh_name else 0,
            typ,
            flags,
            0,
            offset,
            size,
            link,
            info,
            align,
            entsize,
        )

    shdrs = b"".join(
        [
            shdr(b"", 0, 0, 0, 0, align=0),
            shdr(b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, offsets[0], 16),
            shdr(b".data", SHT_PROGBITS, WA, offsets[1], 4, align=4),
            shdr(b".bss", SHT_NOBITS, WA, offsets[3], 8, align=8),
            shdr(b".bss2", SHT_NOBITS, WA, end - 8, 64, align=8),
            shdr(b".data2", SHT_PROGBITS, WA, offsets[2], 4, align=4),
            shdr(b".comment", SHT_PROGBITS, 0, offsets[3], len(comment)),
            shdr(b".symtab", SHT_SYMTAB, 0, offsets[4], len(symtab), 8, 1, 8, 24),
            shdr(b".strtab", SHT_STRTAB, 0, offsets[5], len(strtab)),
            shdr(b".shstrtab", SHT_STRTAB, 0, offsets[6], len(shstrtab)),
        ]
    )

    ET_REL, EM_X86_64 = 1, 62
    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        b"\x7fELF",
        2,  # ELFCLASS64
        1,  # ELFDATA2LSB
        1,  # EV_CURRENT
        0,
        0,
        ET_REL,
        EM_X86_64,
        1,
        0,
        0,
        shoff,
        0,
        ehsize,
        0,
        0,
        64,
        shnum,
        shnum - 1,
    )
    image = bytearray(end)
    image[:ehsize] = ehdr
    for offset, content in zip(offsets, contents):
        image[offset : offset + len(content)] = content
    image[shoff:end] = shdrs
    return bytes(image)


class ElfShdrsNobitsTests(unittest.TestCase):
    """A relocatable object's .bss starts zeroed: its file offset is only
    where it would go, and the bytes there, if any, belong to something
    else."""

    BASE = 0x400000

    def setUp(self):
        self.code = Executable.from_elf(
            io.BytesIO(_build_bss_relocatable()),
            platform=AMD64_PLATFORM,
            address=self.BASE,
        )
        self.bytes = self.code.to_bytes()

    def _at(self, symbol, size):
        offset = self.code.get_symbol_value(symbol) - self.BASE
        return self.bytes[offset : offset + size]

    def test_bss_is_zeroed(self):
        self.assertEqual(self._at("b", 8), bytes(8))

    def test_bss_past_the_end_of_the_file_is_whole_and_zeroed(self):
        self.assertEqual(self._at("b2", 64), bytes(64))

    def test_data_after_bss_keeps_its_place(self):
        self.assertEqual(self._at("d", 4), bytes.fromhex("11223344"))
        self.assertEqual(self._at("d2", 4), bytes.fromhex("55667788"))
        self.assertEqual(
            self.code.get_symbol_value("d2") - self.code.get_symbol_value("b2"), 64
        )


class ElfShdrsTextOffsetTests(unittest.TestCase):
    """Section-header loading must record executable section offsets
    within the text buffer (not the data buffer's length at the time)."""

    BASE = 0x400000

    def _load(self):
        image = _build_two_text_relocatable()
        return Executable.from_elf(
            io.BytesIO(image), platform=AMD64_PLATFORM, address=self.BASE
        )

    def test_symbol_in_first_text_section(self):
        code = self._load()
        addr = code.get_symbol_value("func1")
        self.assertEqual(addr, self.BASE)
        data = code.to_bytes()
        self.assertEqual(
            data[addr - self.BASE : addr - self.BASE + 16], bytes(range(0xA0, 0xB0))
        )

    def test_symbol_in_second_text_section(self):
        code = self._load()
        addr = code.get_symbol_value("func2")
        self.assertEqual(addr, self.BASE + 16)
        data = code.to_bytes()
        self.assertEqual(
            data[addr - self.BASE : addr - self.BASE + 16], bytes(range(0xC0, 0xD0))
        )

    @unittest.skipUnless(_TEST_BINARIES_BUILT, _BINARIES_SKIP_REASON)
    def test_real_relocatable_object_main_symbol(self):
        path = BINARIES_TESTS_DIR / "static_rela" / "static_rela.amd64.o"
        elf = lief.ELF.parse(str(path))
        text = bytes(elf.get_section(".text").content)
        with path.open("rb") as f:
            code = Executable.from_elf(f, platform=AMD64_PLATFORM, address=self.BASE)
        addr = code.get_symbol_value("main")
        data = code.to_bytes()
        self.assertEqual(data[addr - self.BASE : addr - self.BASE + 16], text[:16])


class PowerPC64TocBaseTests(unittest.TestCase):
    """The relocator places an object's TOC 0x8000 past .got, .toc, then (as
    GNU ld does) the first writable section, so objects with neither still
    load; `.TOC.` is defined to it."""

    ADDRESS = 0x400000
    NAMES = {1: ".text", 3: ".data", 4: ".bss", 5: ".toc", 6: ".got"}
    OFFSETS = {1: 0x0, 3: 0x2000, 4: 0x2008, 5: 0x2010, 6: 0x2020}

    def _relocator(self, indexes, writable):
        relocator = PowerPC64ElfRelocator()
        relocator.prepare_object(
            types.SimpleNamespace(address=self.ADDRESS),
            {i: self.NAMES[i] for i in indexes},
            {i: self.OFFSETS[i] for i in indexes},
            set(writable),
        )
        return relocator

    def _base(self, indexes, writable):
        return self._relocator(indexes, writable).toc_base

    def test_got_then_toc(self):
        self.assertEqual(self._base([1, 3, 4, 5, 6], [3, 4, 5, 6]), 0x40A020)
        self.assertEqual(self._base([1, 3, 4, 5], [3, 4, 5]), 0x40A010)

    def test_first_writable_section_without_got_or_toc(self):
        # GNU ld's choice for GCC -O1 output with only .text and .data.
        self.assertEqual(self._base([1, 4, 3], [4, 3]), 0x40A000)

    def test_first_section_without_writable_ones(self):
        self.assertEqual(self._base([1], []), 0x408000)
        self.assertIsNone(self._base([], []))

    def test_dot_toc_is_the_toc_base(self):
        relocator = self._relocator([1, 3, 5], [3, 5])
        self.assertEqual(relocator.linker_symbol_value(".TOC."), 0x40A010)
        self.assertIsNone(relocator.linker_symbol_value("main"))

    def test_other_relocators_define_no_linker_symbols(self):
        relocator = AMD64ElfRelocator()
        relocator.prepare_object(
            types.SimpleNamespace(address=self.ADDRESS), {}, {}, set()
        )
        self.assertIsNone(relocator.linker_symbol_value(".TOC."))


class PowerPC64LocalEntryLoadTests(unittest.TestCase):
    """The loader keeps st_other whole, so a REL24 to an ELFv2 function can
    enter it at its local entry."""

    def test_the_loader_keeps_a_local_entry_offset(self):
        # static_rela.ppc64.o's main has `[<localentry>: 8]`.
        path = BINARIES_TESTS_DIR / "static_rela" / "static_rela.ppc64.o"
        if not path.exists():
            self.skipTest(_BINARIES_SKIP_REASON)
        with path.open("rb") as f:
            code = Executable.from_elf(
                f,
                platform=platforms.Platform(
                    platforms.Architecture.POWERPC64, platforms.Byteorder.BIG
                ),
                address=0x400000,
            )
        (main,) = code._get_symbols("main", dynamic=False)
        self.assertEqual(main.other & 0xE0, 0x60)
        self.assertEqual(main.visibility, 0)


@unittest.skipUnless(_TEST_BINARIES_BUILT, _BINARIES_SKIP_REASON)
class PEBaseRelocationTests(unittest.TestCase):
    """Base relocations must be applied to the section containing each
    relocation entry when a PE is loaded away from its preferred base."""

    def _relocated_value(self, path, platform, load_base, size):
        pe = lief.PE.parse(str(path))
        file_base = pe.optional_header.imagebase
        self.assertNotEqual(load_base, file_base)

        wanted = 10 if size == 8 else 3  # IMAGE_REL_BASED_DIR64 / HIGHLOW
        entry_rva = None
        for base_reloc in pe.relocations:
            for entry in base_reloc.entries:
                if entry.type.value == wanted:
                    entry_rva = entry.address
                    break
            if entry_rva is not None:
                break
        self.assertIsNotNone(entry_rva, "test PE has no matching relocation")

        original = None
        for section in pe.sections:
            start = section.virtual_address
            if start <= entry_rva < start + section.virtual_size:
                content = bytes(section.content)
                off = entry_rva - start
                original = int.from_bytes(content[off : off + size], "little")
                break
        self.assertIsNotNone(original, "relocation target not inside a section")

        with path.open("rb") as f:
            code = Executable.from_pe(f, platform=platform, address=load_base)
        data = code.to_bytes()
        loaded = int.from_bytes(data[entry_rva : entry_rva + size], "little")
        return original, loaded, load_base - file_base

    def test_amd64_dir64_relocation_applied(self):
        original, loaded, delta = self._relocated_value(
            BINARIES_TESTS_DIR / "pe" / "pe.amd64.pe", AMD64_PLATFORM, 0x10000, 8
        )
        self.assertEqual(loaded, original + delta)

    def test_i386_highlow_relocation_applied(self):
        original, loaded, delta = self._relocated_value(
            BINARIES_TESTS_DIR / "pe" / "pe.i386.pe", I386_PLATFORM, 0x10000000, 4
        )
        self.assertEqual(loaded, (original + delta) & 0xFFFFFFFF)


class PEMapSectionTests(unittest.TestCase):
    """PEExecutable._map_section maps the virtual size even when a section's raw
    (file) size exceeds its page-aligned virtual size (SW-089)."""

    class _Section:
        def __init__(self, offset, size, virtual_address, virtual_size):
            self.offset = offset
            self.size = size
            self.virtual_address = virtual_address
            self.virtual_size = virtual_size
            self.characteristics = 0

    @staticmethod
    def _pe():
        pe = PEExecutable.__new__(PEExecutable)
        state.memory.Memory.__init__(pe, 0x400000, 0x100000)
        pe._page_size = 0x1000
        pe.bounds = utils.RangeCollection()
        return pe

    def test_raw_larger_than_virtual_maps_virtual_size(self):
        pe = self._pe()
        # virtual_size 0x10 -> page-aligned 0x1000; raw size 0x2000 exceeds it.
        # The old code required exact equality and raised ConfigurationError.
        sect = self._Section(
            offset=0, size=0x2000, virtual_address=0x1000, virtual_size=0x10
        )
        pe._map_section(sect, b"\xaa" * 0x2000)
        self.assertEqual(len(pe[0x1000].to_bytes()), 0x1000)

    def test_raw_shorter_than_virtual_zero_pads(self):
        pe = self._pe()
        # Regression: a section shorter than its virtual size is still padded.
        sect = self._Section(
            offset=0, size=0x40, virtual_address=0x2000, virtual_size=0x800
        )
        pe._map_section(sect, b"\xbb" * 0x40)
        self.assertEqual(len(pe[0x2000].to_bytes()), 0x1000)


class MemoizingReplacementSolverTests(unittest.TestCase):
    """Regression tests for the hardened crash-triage replacement solver.

    angr's stock ``SolverReplacement`` walks ``claripy.replace_dict`` over every
    constraint and only memoizes subtrees where a replacement fires, so a branch
    guard built from a deeply-shared *non-replaced* symbol (a register or
    uninitialized value) costs time exponential in the sharing depth.  That is
    what hung ``square.msp430x.angr`` once ``REPLACEMENT_SOLVER`` was enabled.
    ``MemoizingReplacementSolver`` must stay linear while producing identical
    substitutions.  Each walk below is depth 20, which takes the stock solver
    minutes; the fix must finish well under a second.
    """

    # Generous ceiling: the stock solver needs minutes at these depths, the
    # memoizing one microseconds, so any regression to the old behaviour blows
    # far past this rather than flirting with it.
    _BUDGET_SECS = 2.0

    @staticmethod
    def _deep(base, n):
        # Each level references the running expression twice: O(n) distinct
        # nodes, but exponentially many unshared root-to-leaf paths.
        e = base
        for _ in range(n):
            e = (e + (e << 1)) ^ (e >> 1)
        return e

    def _solver(self):
        mem = claripy.BVS("memory_403000", 64, explicit_name=True)
        s = MemoizingReplacementSolver(auto_replace=False)
        s.add_replacement(mem, claripy.BVV(0xDEAD, 64))
        return s, mem

    def test_disjoint_guard_is_untouched_and_instant(self):
        s, _mem = self._solver()
        reg = claripy.BVS("r15", 64, explicit_name=True)
        guard = self._deep(reg, 20) == 0  # touches no replacement
        start = time.perf_counter()
        result = s._replacement(guard)
        elapsed = time.perf_counter() - start
        self.assertIs(result, guard)  # short-circuited to identity
        self.assertLess(elapsed, self._BUDGET_SECS)

    def test_mixed_guard_substitutes_and_stays_linear(self):
        s, mem = self._solver()
        reg = claripy.BVS("r15", 64, explicit_name=True)
        guard = (self._deep(reg, 20) + mem) == 0  # not disjoint -> forces the walk
        start = time.perf_counter()
        result = s._replacement(guard)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, self._BUDGET_SECS)
        self.assertNotIn("memory_403000", result.variables)  # label substituted
        self.assertIn("r15", result.variables)  # register preserved

    def test_result_matches_stock_replacement(self):
        # On a shallow (correctness-only) expression the memoizing walk must
        # produce exactly what claripy's own walk does.
        from claripy.solvers import SolverReplacement

        mem = claripy.BVS("memory_403000", 64, explicit_name=True)
        reg = claripy.BVS("r15", 64, explicit_name=True)
        val = claripy.BVV(0xDEAD, 64)
        expr = ((mem + reg) ^ (mem << 2)) == 0

        mine = MemoizingReplacementSolver(auto_replace=False)
        mine.add_replacement(mem, val)
        stock = SolverReplacement(auto_replace=False)
        stock.add_replacement(mem, val)

        self.assertTrue(
            mine._replacement(expr).structurally_match(stock._replacement(expr))
        )

    def test_survives_branch(self):
        # The replaced-variable set must carry across solver branching, or a
        # branched state would silently stop substituting (fast but wrong).
        s, mem = self._solver()
        branched = s.branch()
        reg = claripy.BVS("r15", 64, explicit_name=True)
        guard = (self._deep(reg, 20) + mem) == 0
        start = time.perf_counter()
        result = branched._replacement(guard)
        self.assertLess(time.perf_counter() - start, self._BUDGET_SECS)
        self.assertNotIn("memory_403000", result.variables)

    def test_emulator_installs_memoizing_solver_only_when_opted_in(self):
        platform = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )

        opt_in = emulators.AngrEmulator(platform, use_replacement_solver=True)
        opt_in._code.append((0x400000, b"\x90\x90"))
        opt_in.initialize()
        self.assertIsInstance(opt_in.state.solver._solver, MemoizingReplacementSolver)

        # A default emulator must not pay the replacement tax at all.
        default = emulators.AngrEmulator(platform)
        default._code.append((0x400000, b"\x90\x90"))
        default.initialize()
        self.assertNotIsInstance(
            default.state.solver._solver, MemoizingReplacementSolver
        )


class StrxfrmStrcollLocaleRefusalTests(unittest.TestCase):
    """strcoll/strxfrm model only the C/POSIX locale and refuse anything else.

    A different collation would need the target's locale data, which we can't
    observe under emulation. The old models faked it by mutating the host
    process locale; the hardened models raise instead. This path can't be
    reached from an integration .elf.c (the guest can't set ``self.locale``),
    so it is covered here.
    """

    def test_helper_accepts_c_locales(self):
        # Must not raise for any spelling of the C/POSIX locale.
        for loc in ("", "C", "POSIX", "C.UTF-8"):
            _require_c_locale("strxfrm", loc)

    def test_helper_refuses_other_locales(self):
        for loc in ("de_DE.UTF-8", "en_US", "ja_JP.eucJP"):
            with self.assertRaises(UnsupportedModelError):
                _require_c_locale("strxfrm", loc)

    def test_strcoll_model_refuses_non_c_locale(self):
        model = AMD64SysVStrcoll(0x1000)
        model.locale = "de_DE.UTF-8"
        # Refused before any argument is read, so a stub emulator suffices.
        with self.assertRaises(UnsupportedModelError):
            model.model(mock.MagicMock())

    def test_strxfrm_model_refuses_non_c_locale(self):
        model = AMD64SysVStrxfrm(0x1000)
        model.locale = "de_DE.UTF-8"
        with self.assertRaises(UnsupportedModelError):
            model.model(mock.MagicMock())


class EmulatorHygieneTests(unittest.TestCase):
    """Base-class hygiene in smallworld/emulators/emulator.py.

    SW-136: _exit_points must be an instance attribute only, never a misleading
    class-level shared set. SW-137: satisfiable() must not carry a mutable list
    default -- the None default holds across the base contract and all three
    concrete overrides that copy the signature.
    """

    @staticmethod
    def _satisfiable_default(cls):
        import inspect

        return (
            inspect.signature(cls.satisfiable).parameters["extra_constraints"].default
        )

    def test_exit_points_not_class_level(self):
        from smallworld.emulators.emulator import Emulator

        self.assertNotIn("_exit_points", vars(Emulator))

    def test_base_satisfiable_default_is_none(self):
        from smallworld.emulators.emulator import ConstrainedEmulator

        self.assertIsNone(self._satisfiable_default(ConstrainedEmulator))

    def test_angr_satisfiable_default_is_none(self):
        from smallworld.emulators.angr.angr import AngrEmulator

        self.assertIsNone(self._satisfiable_default(AngrEmulator))

    def test_triton_satisfiable_default_is_none(self):
        from smallworld.emulators.triton.symbolic import TritonSymbolicEmulator

        self.assertIsNone(self._satisfiable_default(TritonSymbolicEmulator))

    def test_ghidra_satisfiable_default_is_none(self):
        # The ghidra symbolic module imports a JVM-bridged z3 binding at load.
        _ensure_pyghidra_started()
        from smallworld.emulators.ghidra.symbolic import GhidraSymbolicEmulator

        self.assertIsNone(self._satisfiable_default(GhidraSymbolicEmulator))


class LoopDetectionStrandSplitTests(unittest.TestCase):
    """Every loop iteration's strand is captured, including consecutive and
    distinct iterations (SW-058).

    The loop head executes at the start of every iteration, so the back-edge
    occurrence that closes one strand is also the start of the next. The old
    code discarded that occurrence, so alternating/consecutive iterations were
    dropped. run() only reads self.traces (it ignores the machine), so the
    algorithm is driven directly with synthetic pc sequences.
    """

    def _run(self, *pc_sequences):
        from smallworld.analyses.loop_detection import LoopDetection

        hinter = _RecordingHinter()
        analysis = LoopDetection(hinter)
        analysis.traces = [
            SimpleNamespace(trace=[SimpleNamespace(pc=pc) for pc in seq])
            for seq in pc_sequences
        ]
        analysis.run(None)
        return hinter

    def _strands_for(self, hinter, head):
        from smallworld.hinting.hints import LoopHint

        hints = [h for h in hinter.sent if isinstance(h, LoopHint) and h.head == head]
        self.assertEqual(len(hints), 1)
        # Strand order and duplicate-collapsing are not significant; compare as
        # a set of tuples.
        return {tuple(s) for s in hints[0].strands}

    def test_distinct_iterations_are_all_captured(self):
        # head=0x10; two different iteration bodies (0x14, then 0x18). The old
        # code kept only the first and lost the [0x10, 0x18, 0x10] iteration.
        H, A, B = 0x10, 0x14, 0x18
        hinter = self._run([H, A, H, B, H])
        self.assertEqual(self._strands_for(hinter, H), {(H, A, H), (H, B, H)})

    def test_repeated_identical_iterations_dedupe_to_one(self):
        # Identical iterations still collapse to a single unique strand (the
        # fix must not over-produce).
        H, A, B = 0x10, 0x14, 0x18
        hinter = self._run([H, A, B, H, A, B, H])
        self.assertEqual(self._strands_for(hinter, H), {(H, A, B, H)})


class _FakeReadMemEmulator:
    """Minimal emulator with the real read_memory contract for the c99 helpers.

    read_memory returns bytes or *raises* on an unmapped/oversized read (never
    None), and get_memory_map reports the mapped ranges. Records every read
    size so a test can assert the speculative bulk read was clamped.
    """

    def __init__(self, ranges, data):
        self._ranges = list(ranges)  # [(start, end), ...]
        self._data = dict(data)  # {addr: byte value}
        self.read_sizes = []

    def get_memory_map(self):
        return list(self._ranges)

    def _fully_mapped(self, addr, size):
        return any(s <= addr and addr + size <= e for s, e in self._ranges)

    def read_memory(self, addr, size):
        self.read_sizes.append(size)
        if size and not self._fully_mapped(addr, size):
            raise Exception("unmapped read")
        return bytes(self._data.get(addr + i, 0) for i in range(size))


class C99StrncmpClampReadTests(unittest.TestCase):
    """strcmp/strncmp clamp their speculative bulk read to the mapped extent so
    a string near a segment boundary is not read MAX_STRLEN (64 KB) past its
    region (NEW-002). Results are unchanged; only the wasted, faulting
    over-read is removed. Asserted on read sizes, not on log output.
    """

    def test_strcmp_clamps_bulk_read_and_returns_equal(self):
        from smallworld.state.models.c99.utils import MAX_STRLEN, _emu_strncmp

        # One mapped page with "hi\0" at the start; a MAX_STRLEN read from here
        # would run 64 KB past the page end.
        emu = _FakeReadMemEmulator(
            [(0x1000, 0x2000)],
            {0x1000: ord("h"), 0x1001: ord("i"), 0x1002: 0},
        )
        # strcmp routes through _emu_strncmp with n == MAX_STRLEN.
        self.assertEqual(_emu_strncmp(emu, 0x1000, 0x1000, MAX_STRLEN), 0)
        self.assertNotIn(MAX_STRLEN, emu.read_sizes)
        self.assertLessEqual(max(emu.read_sizes), 0x1000)

    def test_strncmp_mismatch_result_correct_when_clamped(self):
        from smallworld.state.models.c99.utils import MAX_STRLEN, _emu_strncmp

        emu = _FakeReadMemEmulator(
            [(0x1000, 0x2000)],
            {
                0x1000: ord("h"),
                0x1001: ord("i"),
                0x1002: 0,
                0x1800: ord("h"),
                0x1801: ord("o"),
                0x1802: 0,
            },
        )
        # "hi" vs "ho": mismatch at index 1, 'i'(105) - 'o'(111) < 0.
        self.assertLess(_emu_strncmp(emu, 0x1000, 0x1800, MAX_STRLEN), 0)
        self.assertNotIn(MAX_STRLEN, emu.read_sizes)


class BinjaDatabaseBvCleanupTests(unittest.TestCase):
    """BinjaDatabase.__init__ must close the BinaryView on every error path
    (SW-082) and surface a missing platform definition as ConfigurationError
    (SW-168).

    binaryninja is unavailable, so the module is imported under a stub and
    load() is patched to return a fake BinaryView whose file.close we observe.
    """

    def _binja_module(self):
        # The package __init__ re-exports the BinjaDatabase *class* under the
        # same dotted name as the submodule, so `import ... as m` would bind the
        # class. import_module returns the actual module object.
        with mock.patch.dict(sys.modules, {"binaryninja": mock.MagicMock()}):
            return importlib.import_module(
                "smallworld.state.memory.binjadatabase.BinjaDatabase"
            )

    @staticmethod
    def _fake_bv():
        bv = mock.Mock()
        bv.entry_point = 0x1000
        return bv

    def test_bv_closed_when_platform_mismatch_raises(self):
        m = self._binja_module()
        bv = self._fake_bv()
        detected = platforms.Platform(
            platforms.Architecture.AARCH64, platforms.Byteorder.LITTLE
        )
        wanted = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        with (
            mock.patch.object(m, "load", return_value=bv),
            mock.patch.object(
                m.BinjaDatabase, "_platform_for_bv", return_value=detected
            ),
        ):
            with self.assertRaises(exceptions.ConfigurationError):
                m.BinjaDatabase("dummy.bndb", platform=wanted)
        bv.file.close.assert_called_once()

    def test_bv_closed_when_later_step_raises(self):
        # A failure after platform detection (here _determine_base) must still
        # close the BinaryView.
        m = self._binja_module()
        bv = self._fake_bv()
        with (
            mock.patch.object(m, "load", return_value=bv),
            mock.patch.object(
                m.BinjaDatabase, "_determine_base", side_effect=ValueError("boom")
            ),
        ):
            with self.assertRaises(ValueError):
                m.BinjaDatabase("dummy.bndb", ignore_platform=True)
        bv.file.close.assert_called_once()

    def test_missing_platform_def_becomes_configuration_error(self):
        m = self._binja_module()
        bv = self._fake_bv()
        detected = platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )
        with (
            mock.patch.object(m, "load", return_value=bv),
            mock.patch.object(
                m.BinjaDatabase, "_platform_for_bv", return_value=detected
            ),
            mock.patch.object(
                m.PlatformDef, "for_platform", side_effect=ValueError("no def")
            ),
        ):
            with self.assertRaises(exceptions.ConfigurationError):
                m.BinjaDatabase("dummy.bndb")
        # The BinaryView is still closed on this path too.
        bv.file.close.assert_called_once()


class VxWorksFunctionEndLookupTests(unittest.TestCase):
    """get_function_end must find the function even when a same-named
    non-function symbol (e.g. a data label) precedes it in the table.

    A single name can be shared by several symbols; the old lookup acted on the
    first match and raised if it happened to be a non-function, hiding the real
    function that appeared later. VXWorksImage's module imports the commercial
    ``binaryninja`` package at import time, so it is stubbed here; the method
    under test is pure Python over ``self._symbols``.
    """

    @staticmethod
    def _image(symbols):
        with mock.patch.dict(sys.modules, {"binaryninja": mock.MagicMock()}):
            from smallworld.state.memory.vxworks.vxworks import VXWorksImage
        img = VXWorksImage.__new__(VXWorksImage)
        img._symbols = symbols
        return img

    @staticmethod
    def _sym(name, func_end):
        return {
            "name": name,
            "full_name": name,
            "short_name": name,
            "func_end": func_end,
        }

    def test_returns_function_end_past_leading_data_label(self):
        # Data label (func_end=None) shares the name and comes first; the real
        # function follows. The end must still be found.
        img = self._image([self._sym("handler", None), self._sym("handler", 0x4020)])
        self.assertEqual(img.get_function_end("handler"), 0x4020)

    def test_unknown_name_raises(self):
        img = self._image([self._sym("handler", 0x4020)])
        with self.assertRaises(KeyError):
            img.get_function_end("nope")

    def test_only_non_function_matches_raises(self):
        img = self._image([self._sym("label", None)])
        with self.assertRaises(KeyError):
            img.get_function_end("label")


class FieldDetectionDescribeFieldTests(unittest.TestCase):
    """_describe_field always labels a tracked field with its declared label,
    so concrete or composite loaded values are labelled correctly instead of
    raising or reusing a prior field's label (SW-056). A single bound symbol is
    substituted with its binding for readability.
    """

    @staticmethod
    def _fda(bindings=None):
        return SimpleNamespace(fda_bindings=bindings or {})

    def _describe(self, fda, label, val):
        from smallworld.analyses.field_detection.field_analysis import _describe_field

        return _describe_field(fda, label, val)

    def test_concrete_value_keeps_declared_label(self):
        val = claripy.BVV(0, 64)  # zero variables
        label, out = self._describe(self._fda(), "msg.a", val)
        self.assertEqual(label, "msg.a")
        self.assertIs(out, val)

    def test_composite_value_keeps_declared_label(self):
        val = claripy.BVS("x", 64) + claripy.BVS("y", 64)  # two variables
        label, out = self._describe(self._fda(), "msg.b", val)
        self.assertEqual(label, "msg.b")
        self.assertIs(out, val)

    def test_single_bound_symbol_uses_declared_label_and_substitutes(self):
        var = claripy.BVS("msg.a_18_64", 64, explicit_name=True)
        binding = claripy.BVS("bound", 64, explicit_name=True)
        fda = self._fda({"msg.a_18_64": binding})
        label, out = self._describe(fda, "msg.a", var)
        # Declared label, not the variable name; value substituted with binding.
        self.assertEqual(label, "msg.a")
        self.assertIs(out, binding)

    def test_unknown_single_variable_keeps_value(self):
        var = claripy.BVS("mystery", 64, explicit_name=True)
        label, out = self._describe(self._fda(), "msg.c", var)
        self.assertEqual(label, "msg.c")
        self.assertIs(out, var)


class FieldDetectionHinterPlumbingTests(unittest.TestCase):
    """The field-detection analysis family must bind self.hinter through the
    MRO, and FieldDetectionFilter must be instantiable -- the plumbing SW-057
    left broken and that the DNS use cases depend on.
    """

    @staticmethod
    def _platform():
        return platforms.Platform(
            platforms.Architecture.X86_64, platforms.Byteorder.LITTLE
        )

    def test_field_detection_analysis_binds_hinter(self):
        from smallworld.analyses.field_detection import FieldDetectionAnalysis

        h = hinting.Hinter()
        a = FieldDetectionAnalysis(self._platform(), h)
        self.assertIs(a.hinter, h)

    def test_forced_field_detection_binds_hinter_and_trace(self):
        from smallworld.analyses.field_detection import ForcedFieldDetectionAnalysis

        h = hinting.Hinter()
        trace = [{"pc": 0x1000}]
        a = ForcedFieldDetectionAnalysis(self._platform(), trace, h)
        self.assertIs(a.hinter, h)
        self.assertEqual(a.trace, trace)

    def test_forced_execution_binds_hinter(self):
        from smallworld.analyses.forced_exec import ForcedExecution

        h = hinting.Hinter()
        a = ForcedExecution(self._platform(), [{"pc": 1}], h)
        self.assertIs(a.hinter, h)

    def test_field_detection_filter_is_instantiable(self):
        from smallworld.analyses.field_detection.field_analysis import (
            FieldDetectionFilter,
        )

        h = hinting.Hinter()
        f = FieldDetectionFilter(h)  # pre-fix: abstract run() -> TypeError
        self.assertIs(f.hinter, h)


class ForcedExecutionEarlyStopTests(unittest.TestCase):
    """execute() raises AnalysisError when the slice diverges before the trace
    is fully consumed, instead of silently dropping the rest (SW-117). A stop
    on the final entry is normal completion and must not raise.
    """

    class _FakeEmu:
        def __init__(self, stop_index):
            self.stop_index = stop_index  # entry whose step() stops, or None
            self._step = 0
            self.writes = []

        def write_register_content(self, reg, val):
            self.writes.append((reg, val))

        def step(self):
            i = self._step
            self._step += 1
            if self.stop_index is not None and i == self.stop_index:
                raise exceptions.EmulationStop()

    def _make(self, trace, stop_index):
        # ForcedExecution is the concrete subclass; bypass __init__ (which would
        # build a real AngrEmulator) and drive the inherited execute() directly.
        from smallworld.analyses.forced_exec.forced_exec import ForcedExecution

        analysis = ForcedExecution.__new__(ForcedExecution)
        analysis.trace = trace
        analysis.emulator = self._FakeEmu(stop_index)
        return analysis

    def test_early_divergence_raises(self):
        analysis = self._make([{"pc": 1}, {"pc": 2}, {"pc": 3}], stop_index=1)
        with self.assertRaises(exceptions.AnalysisError):
            analysis.execute()

    def test_stop_on_final_entry_is_completion(self):
        analysis = self._make([{"pc": 1}, {"pc": 2}, {"pc": 3}], stop_index=2)
        analysis.execute()  # must not raise

    def test_no_stop_completes(self):
        analysis = self._make([{"pc": 1}, {"pc": 2}], stop_index=None)
        analysis.execute()  # must not raise


class TrackerMemoryPpInspectTests(unittest.TestCase):
    """pp() loads with inspect=False so a SimInspect breakpoint can't re-enter
    defaulting/tracking mid-print -- the recursion the class warns about and
    that create_hint() already guards against (SW-135)."""

    def test_pp_load_passes_inspect_false(self):
        from smallworld.emulators.angr.memory.memtrack import TrackerMemoryMixin

        mixin = TrackerMemoryMixin.__new__(TrackerMemoryMixin)
        mixin.dirty = {0x1000: 4}
        mixin.id = "mem"  # non-reg -> name via hex(addr), so self.state is unused
        calls = []

        def fake_load(addr, size, **kwargs):
            calls.append((addr, size, kwargs))
            return 0

        mixin.load = fake_load
        mixin.pp(lambda line: None)

        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][2].get("inspect"), False)
        self.assertIs(calls[0][2].get("disable_actions"), True)


class SymbolicMemoryLabelInvariantTests(unittest.TestCase):
    """Every symbolic-capable emulator must uphold the memory-label invariant
    (SW-152): labelling mapped-but-unwritten memory leaves the label a free
    symbol (not pinned to a default 0), while labelling written memory pins it
    to the content.
    """

    ADDR = 0x4000
    # A byte-order-agnostic content value (0x0101...01), so "the label pinned
    # to the written content" holds regardless of each emulator's internal load
    # endianness -- the invariant under test is pinned-vs-free, not byte order.
    WRITTEN = 0x0101010101010101

    def _assert_invariant(self, make_emulator):
        # Unwritten -> the label stays a free symbol.
        emu = make_emulator()
        emu.write_memory_label(self.ADDR, 8, "buf")
        buf = claripy.BVS("buf", 64, explicit_name=True)
        self.assertTrue(
            emu.satisfiable([buf != 0]),
            "labelled unwritten memory must stay a free symbol, not pin to 0",
        )
        # Written first -> the label pins to the written content.
        emu = make_emulator()
        emu.write_memory_content(self.ADDR, self.WRITTEN.to_bytes(8, "little"))
        emu.write_memory_label(self.ADDR, 8, "buf2")
        buf2 = claripy.BVS("buf2", 64, explicit_name=True)
        self.assertTrue(emu.satisfiable([buf2 == self.WRITTEN]))
        self.assertFalse(emu.satisfiable([buf2 != self.WRITTEN]))

    def test_triton(self):
        def make():
            emu = emulators.TritonSymbolicEmulator(AMD64_PLATFORM)
            emu.map_memory(self.ADDR, 0x100)
            return emu

        self._assert_invariant(make)

    def test_angr(self):
        def make():
            emu = emulators.AngrEmulator(AMD64_PLATFORM)
            emu.map_memory(self.ADDR, 0x100)
            emu._code.append((0x400000, b"\x90\x90"))  # angr needs some code
            emu.initialize()
            return emu

        self._assert_invariant(make)

    def test_ghidra(self):
        def make():
            emu = _ghidra_symbolic_amd64_emulator()
            emu.map_memory(self.ADDR, 0x100)
            return emu

        self._assert_invariant(make)


class SymbolicMemoryReadByteOrderTests(unittest.TestCase):
    """read_memory_symbolic returns the byte SEQUENCE (first byte most
    significant) per the documented contract (state.py), not the platform-
    endianness integer. All symbolic emulators must agree; angr is the oracle.
    """

    ADDR = 0x6000
    DATA = b"\x11\x22\x33\x44\x55\x66\x77\x88"  # non-palindromic

    def _read_concrete(self, make):
        emu = make()
        emu.write_memory_content(self.ADDR, self.DATA)
        bv = emu.read_memory_symbolic(self.ADDR, len(self.DATA))
        self.assertFalse(bv.symbolic)
        self.assertEqual(bv.size(), len(self.DATA) * 8)
        return bv.concrete_value

    def _mk_angr(self):
        emu = emulators.AngrEmulator(AMD64_PLATFORM)
        emu.map_memory(self.ADDR, 0x100)
        emu._code.append((0x400000, b"\x90\x90"))
        emu.initialize()
        return emu

    def _mk_triton(self):
        emu = emulators.TritonSymbolicEmulator(AMD64_PLATFORM)
        emu.map_memory(self.ADDR, 0x100)
        return emu

    def _mk_ghidra(self):
        emu = _ghidra_symbolic_amd64_emulator()
        emu.map_memory(self.ADDR, 0x100)
        return emu

    def test_read_matches_angr_oracle(self):
        oracle = self._read_concrete(self._mk_angr)
        # Documented contract: bytes in memory order, first byte most significant.
        self.assertEqual(oracle, int.from_bytes(self.DATA, "big"))
        self.assertEqual(self._read_concrete(self._mk_triton), oracle)

    def _read_n(self, make, data):
        emu = make()
        emu.write_memory_content(self.ADDR, data)
        bv = emu.read_memory_symbolic(self.ADDR, len(data))
        self.assertFalse(bv.symbolic)
        return bv.concrete_value

    def test_read_chunked_size_matches_angr_oracle(self):
        # A 3-byte read is not a native Triton access size, so it exercises the
        # chunked (power-of-two) read path rather than getMemoryAst directly.
        data = b"\xaa\xbb\xcc"
        oracle = int.from_bytes(data, "big")
        self.assertEqual(self._read_n(self._mk_angr, data), oracle)
        self.assertEqual(self._read_n(self._mk_triton, data), oracle)

    def test_read_ghidra_matches_oracle(self):
        self.assertEqual(
            self._read_concrete(self._mk_ghidra), int.from_bytes(self.DATA, "big")
        )

    def _assert_labelled_read(self, make):
        # Writing content then labelling it must leave read_memory_symbolic
        # returning that same byte sequence -- the label pins to it, and the
        # write/read round-trip preserves byte order (not just the palindrome
        # case SymbolicMemoryLabelInvariantTests exercises).
        oracle = int.from_bytes(self.DATA, "big")
        emu = make()
        emu.write_memory_content(self.ADDR, self.DATA)
        emu.write_memory_label(self.ADDR, len(self.DATA), "buf")
        buf = emu.read_memory_symbolic(self.ADDR, len(self.DATA))
        self.assertTrue(buf.symbolic)
        self.assertTrue(emu.satisfiable([buf == oracle]))
        self.assertFalse(emu.satisfiable([buf != oracle]))

    def test_labelled_read_matches_angr_oracle(self):
        self._assert_labelled_read(self._mk_angr)
        self._assert_labelled_read(self._mk_triton)

    def test_labelled_read_ghidra_matches_oracle(self):
        self._assert_labelled_read(self._mk_ghidra)


class TritonFlagsWidthMaskTests(unittest.TestCase):
    """flags/eflags/rflags all map onto Triton's single 64-bit eflags register,
    so narrow reads must be masked to the requested register's width (SW-151).
    """

    def test_narrow_flag_reads_are_masked(self):
        emu = emulators.TritonEmulator(AMD64_PLATFORM)
        emu.write_register("rflags", 0x0000000100000202)
        self.assertEqual(emu.read_register("rflags"), 0x0000000100000202)
        self.assertEqual(emu.read_register("eflags"), 0x00000202)  # low 32 bits
        self.assertEqual(emu.read_register("flags"), 0x0202)  # low 16 bits


class HookableChainOverlappingTests(unittest.TestCase):
    """A memory access spanning several disjoint hooks yields every overlapping
    hook, so the Q* backends run (chain) all of them, matching ghidra/angr
    (SW-143). The old single-result path returned only the first."""

    @staticmethod
    def _noop(emu, addr, size, data):
        return None

    def test_iter_returns_all_overlapping_read_hooks(self):
        emu = emulators.UnicornEmulator(AMD64_PLATFORM)
        emu.hook_memory_read(0x1000, 0x1004, self._noop)
        emu.hook_memory_read(0x1008, 0x100C, self._noop)  # disjoint from first
        # [0x1002, 0x100A) straddles both hooked ranges -> both returned.
        self.assertEqual(len(emu.iter_memory_read_hooks(0x1002, 8)), 2)
        # An access inside only the first hook yields just that one.
        self.assertEqual(len(emu.iter_memory_read_hooks(0x1000, 2)), 1)
        # is_memory_read_hooked still returns a single (truthy) result.
        self.assertIsNotNone(emu.is_memory_read_hooked(0x1002, 8))

    def test_iter_returns_all_overlapping_write_hooks(self):
        emu = emulators.UnicornEmulator(AMD64_PLATFORM)
        emu.hook_memory_write(0x2000, 0x2004, self._noop)
        emu.hook_memory_write(0x2008, 0x200C, self._noop)  # disjoint from first
        self.assertEqual(len(emu.iter_memory_write_hooks(0x2002, 8)), 2)


class PrintfPointerTests(unittest.TestCase):
    class Varargs:
        pads_pointers = True

        def __init__(self, *widths: int):
            self.widths = list(widths)

        def get_next_argument(self, kind, emulator):
            return self.widths.pop(0)

        def format_next_pointer(self, emulator) -> str:
            return "0x1234"

    def format(self, spec: str, *widths: int, varargs_class=None) -> str:
        from smallworld.state.models.c99.fmt_print import handle_pointer, pointer_re

        match = pointer_re.match(spec)
        assert match is not None
        # Varargs stands in for a VariadicContext, and %p needs no emulator.
        varargs = typing.cast(typing.Any, (varargs_class or self.Varargs)(*widths))
        return handle_pointer("", varargs, match, typing.cast(typing.Any, None))

    def test_width_and_left_justification(self):
        self.assertEqual(self.format("%p"), "0x1234")
        self.assertEqual(self.format("%10p"), "    0x1234")
        self.assertEqual(self.format("%-10p"), "0x1234    ")
        self.assertEqual(self.format("%*p", 10), "    0x1234")

    def test_negative_star_width_left_justifies(self):
        # C: a negative width argument is a '-' flag and a positive width.
        self.assertEqual(self.format("%*p", -10), "0x1234    ")
        self.assertEqual(self.format("%-*p", -10), "0x1234    ")

    def test_unpadded_where_the_library_does_not_pad(self):
        # SDCC's printf ignores %p's width, though it still takes a '*' one.
        class Varargs(self.Varargs):
            pads_pointers = False

        self.assertEqual(self.format("%10p", varargs_class=Varargs), "0x1234")
        self.assertEqual(self.format("%-*p", 10, varargs_class=Varargs), "0x1234")


class MCS51MovxPagingTests(unittest.TestCase):
    """MOVX @Ri takes its page from the SFR xpage_sfr names, where mapped."""

    def run_movx(self, emulator_class, p2: typing.Optional[int]) -> int:
        from smallworld.platforms.defs.mcs51 import (
            MCS51_IDATA_BASE,
            MCS51_SFR_BASE,
            MCS51_XDATA_BASE,
        )

        platform = platforms.Platform(
            platforms.Architecture.MCS51, platforms.Byteorder.BIG
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        for register in ("pc", "acc", "b", "psw", "dptr", "r0"):
            getattr(cpu, register).set(0)
        cpu.sp.set(0x07)
        cpu.r0.set(0x10)
        machine.add(cpu)
        # movx a,@r0
        machine.add(state.memory.code.Executable.from_bytes(b"\xe2\x00", address=0))
        xdata = bytearray(0x200)
        xdata[0x010] = 0x42
        xdata[0x110] = 0x55
        machine.add(state.memory.RawMemory.from_bytes(bytes(xdata), MCS51_XDATA_BASE))
        machine.add(state.memory.RawMemory.from_bytes(bytes(0x100), MCS51_IDATA_BASE))
        if p2 is not None:
            sfrs = bytearray(0x100)
            sfrs[0xA0] = p2
            machine.add(state.memory.RawMemory.from_bytes(bytes(sfrs), MCS51_SFR_BASE))
        emulator = emulator_class(platform)
        emulator.add_exit_point(1)
        machine.emulate(emulator)
        return emulator.read_register("acc")

    def test_pages_through_p2(self):
        for emulator_class in (emulators.ghidra.GhidraEmulator, emulators.AngrEmulator):
            with self.subTest(emulator=emulator_class.__name__):
                self.assertEqual(self.run_movx(emulator_class, 1), 0x55)

    def test_unmapped_p2_reaches_the_first_page(self):
        # Neither backend reads the unmapped SFR: Ghidra would refuse, and
        # angr would make the page symbolic.
        for emulator_class in (emulators.ghidra.GhidraEmulator, emulators.AngrEmulator):
            with self.subTest(emulator=emulator_class.__name__):
                self.assertEqual(self.run_movx(emulator_class, None), 0x42)


class MCS51DerivedStateTests(unittest.TestCase):
    """Both backends keep R0-R7, parity, xpage and sfr_page current around
    hooks, interrupts and harness writes, and agree on them."""

    EMULATORS = (emulators.ghidra.GhidraEmulator, emulators.AngrEmulator)

    def build(
        self,
        emulator_class,
        code: bytes,
        sfrs: typing.Optional[typing.Dict[int, int]] = None,
        device: typing.Optional[str] = None,
        sfr_size: int = 0x1000,
        **registers: int,
    ):
        from smallworld.platforms.defs.mcs51 import (
            MCS51_IDATA_BASE,
            MCS51_SFR_BASE,
            MCS51_XDATA_BASE,
        )

        platform = platforms.Platform(
            platforms.Architecture.MCS51, platforms.Byteorder.BIG
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        for register in ("pc", "acc", "b", "psw", "dptr"):
            getattr(cpu, register).set(0)
        for n in range(8):
            getattr(cpu, f"r{n}").set(0)
        cpu.sp.set(0x07)
        for register, value in registers.items():
            getattr(cpu, register).set(value)
        machine.add(cpu)
        if device is not None:
            machine.add(state.cpus.MCS51Device(device))
        machine.add(state.memory.code.Executable.from_bytes(code, address=0))
        machine.add(state.memory.RawMemory.from_bytes(bytes(0x100), MCS51_IDATA_BASE))
        machine.add(state.memory.RawMemory.from_bytes(bytes(0x1000), MCS51_XDATA_BASE))
        if sfrs is not None:
            content = bytearray(sfr_size)
            for sfr, value in sfrs.items():
                content[sfr] = value
            machine.add(
                state.memory.RawMemory.from_bytes(bytes(content), MCS51_SFR_BASE)
            )
        emulator = emulator_class(platform)
        machine.apply(emulator)
        return emulator

    def test_instruction_hooks_see_and_set_the_bank(self):
        from smallworld.platforms.defs.mcs51 import MCS51_IDATA_BASE

        # mov 0x08,#0x55; mov psw,#0x08; nop; mov a,r0; nop
        code = b"\x75\x08\x55\x75\xd0\x08\x00\xe8\x00"
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(emulator_class, code)
                seen = []
                # Bank 1 is selected by the time the nop runs...
                emulator.hook_instruction(
                    6, lambda emu: seen.append(emu.read_register("r0"))
                )
                # ...and what a hook writes to it, the instruction reads.
                emulator.hook_instruction(
                    7, lambda emu: emu.write_memory(MCS51_IDATA_BASE + 8, b"\x77")
                )
                emulator.add_exit_point(8)
                try:
                    emulator.run()
                except exceptions.EmulationExitpoint:
                    pass
                self.assertEqual(seen, [0x55])
                self.assertEqual(emulator.read_register("acc"), 0x77)

    def test_an_instruction_hook_sets_parity(self):
        # nop; mov c,psw.0 (the parity flag)
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(emulator_class, b"\x00\xa2\xd0\x00")
                emulator.hook_instruction(1, lambda emu: emu.write_register("acc", 1))
                emulator.step()
                emulator.step()
                self.assertEqual(emulator.read_register("psw"), 0x81)

    def test_an_interrupts_push_into_the_bank(self):
        # With bank 1 selected and SP at 0x07, timer 0's interrupt pushes the
        # return address over R0 and R1.  The vector reads R0, then returns.
        code = bytearray(0x50)
        code[0x0B:0x0D] = b"\xe8\x32"  # mov a,r0; reti
        code[0x42:0x44] = b"\x00\x00"
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class,
                    bytes(code),
                    sfrs={0xA8: 0x82, 0x88: 0x20},  # IE: EA, ET0; TCON: TF0
                    pc=0x42,
                    psw=0x08,
                )
                emulator.add_exit_point(0x44)
                # A return to a clobbered address of 0 would loop for ever.
                emulator.add_exit_point(0x00)
                try:
                    emulator.run()
                except exceptions.EmulationExitpoint:
                    pass
                self.assertEqual(emulator.read_register("acc"), 0x42)
                self.assertEqual(emulator.read_register("pc"), 0x44)

    def test_a_hook_raises_an_interrupt_at_the_next_instruction(self):
        from smallworld.platforms.defs.mcs51 import (
            MCS51_SFR_BASE,
            MCS51Interrupt,
            mcs51_raise_interrupt,
        )

        # mov sbuf,a; inc r7; inc r7; inc r7; nop...  The serial interrupt's
        # handler copies R7 into R5, notes it ran in R4, and returns.
        code = bytearray(0x30)
        code[0x00:0x05] = b"\xf5\x99\x0f\x0f\x0f"
        code[0x23:0x2A] = b"\x8f\x05\x7c\x01\xc2\x98\x32"
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class, bytes(code), sfrs={0xA8: 0x90}  # IE: EA, ES
                )
                emulator.hook_memory_write(
                    MCS51_SFR_BASE + 0x99,
                    MCS51_SFR_BASE + 0x9A,
                    lambda emu, address, size, data: mcs51_raise_interrupt(
                        emu, MCS51Interrupt.SERIAL
                    ),
                )
                emulator.add_exit_point(0x08)
                try:
                    emulator.run()
                except exceptions.EmulationExitpoint:
                    pass
                self.assertEqual(emulator.read_register("r4"), 1)
                self.assertEqual(emulator.read_register("r5"), 0)

    def test_angr_ends_blocks_only_where_hooks_run(self):
        from smallworld.platforms.defs.mcs51 import MCS51_SFR_BASE

        # nop; nop; nop; nop; mov sbuf,a; nop; nop; nop.  A hook on SBUF
        # ends a block after the instruction that writes it, and an
        # instruction hook ends one before its instruction; elsewhere,
        # blocks run whole.
        code = b"\x00\x00\x00\x00\xf5\x99\x00\x00\x00"
        emulator = self.build(emulators.AngrEmulator, code, sfrs={})
        emulator.hook_memory_write(
            MCS51_SFR_BASE + 0x99,
            MCS51_SFR_BASE + 0x9A,
            lambda emu, address, size, data: None,
        )
        emulator.step_block()
        self.assertEqual(emulator.read_register("pc"), 6)

        emulator = self.build(emulators.AngrEmulator, code, sfrs={})
        emulator.hook_instruction(2, lambda emu: None)
        emulator.step_block()
        self.assertEqual(emulator.read_register("pc"), 2)
        emulator.step_block()
        self.assertEqual(emulator.read_register("pc"), 3)

    def test_xpage_follows_its_sfr_after_a_write(self):
        from smallworld.platforms.defs.mcs51 import MCS51_XDATA_BASE

        # nop; mov r0,#0x10; movx a,@r0
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class, b"\x00\x78\x10\xe2\x00", sfrs={0xA0: 0}
                )
                emulator.write_memory(MCS51_XDATA_BASE + 0x010, b"\x11")
                emulator.write_memory(MCS51_XDATA_BASE + 0x510, b"\x77")
                emulator.step()
                emulator.write_register("xpage", 5)
                emulator.step()
                emulator.step()
                self.assertEqual(emulator.read_register("acc"), 0x11)

    def test_sfr_page_is_current_after_a_step(self):
        # mov sfrpage,#0x0f
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class, b"\x75\x84\x0f\x00", sfrs={}, device="C8051F040"
                )
                emulator.step()
                self.assertEqual(emulator.read_register("sfr_page"), 0x0F)

    def test_efm8bb2_paged_sfrs_follow_the_page(self):
        from smallworld.platforms.defs.mcs51 import (
            MCS51_EFM8BB2_SFR_PAGING,
            MCS51_SFR_BASE,
        )

        # mov sfrpage,#0x10; nop; nop; nop; nop
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class,
                    b"\x75\xa7\x10\x00\x00\x00\x00",
                    sfrs={},
                    device="EFM8BB21F16G",
                    sfr_size=0x2100,
                )
                emulator.step()
                emulator.step()
                masks = (
                    emulator.read_register("sfr_paged_lo"),
                    emulator.read_register("sfr_paged_hi"),
                )
                self.assertEqual(masks, MCS51_EFM8BB2_SFR_PAGING.paged_masks(0x10))
                # A harness's write to SFRPAGE moves them too.
                emulator.write_memory(MCS51_SFR_BASE + 0xA7, b"\x20")
                emulator.step()
                masks = (
                    emulator.read_register("sfr_paged_lo"),
                    emulator.read_register("sfr_paged_hi"),
                )
                self.assertEqual(masks, MCS51_EFM8BB2_SFR_PAGING.paged_masks(0x20))

    def test_efm8bb2_sfrstack_shows_the_level_sfrpgcn_selects(self):
        from smallworld.platforms.defs.mcs51 import MCS51_SFR_BASE

        # mov sfrpage,#0x10; mov sfrpgcn,#0x21; mov sfrpgcn,#0x01; nop; nop
        code = b"\x75\xa7\x10\x75\xcf\x21\x75\xcf\x01\x00\x00"
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class,
                    code,
                    sfrs={0x1002: 0x5A},
                    device="EFM8BB21F16G",
                    sfr_size=0x2100,
                )
                sfrstack = MCS51_SFR_BASE + 0x10D7
                emulator.step()
                emulator.step()
                self.assertEqual(emulator.read_memory(sfrstack, 1), b"\x5a")
                emulator.step()
                self.assertEqual(emulator.read_memory(sfrstack, 1), b"\x10")

    def test_unmapped_sfr_paging_is_warned_of_once(self):
        # SFR pages 0-0x0F mapped: the EFM8BB2's hidden page stack levels,
        # SFRPGCN and SFRSTACK, on page 0x10, are not.
        for emulator_class in self.EMULATORS:
            with self.subTest(emulator=emulator_class.__name__):
                emulator = self.build(
                    emulator_class,
                    b"\x00\x00\x00\x00",
                    sfrs={},
                    device="EFM8BB21F16G",
                )
                with self.assertLogs("smallworld.emulators", "WARNING") as logs:
                    emulator.step()
                    emulator.step()
                warnings = [
                    record.getMessage()
                    for record in logs.records
                    if "SFR paging is not modeled" in record.getMessage()
                ]
                self.assertEqual(len(warnings), 1)
                self.assertIn("0x1001", warnings[0])
                self.assertIn("0x10d7", warnings[0])

    def test_angr_refuses_symbolic_interrupt_state(self):
        import claripy

        # mov tcon,a; sjmp $+2; nop
        emulator = self.build(
            emulators.AngrEmulator, b"\xf5\x88\x80\x00\x00\x00", sfrs={0xA8: 0x82}
        )
        emulator.write_register_content("acc", claripy.BVS("acc", 8))
        with self.assertRaises(exceptions.SymbolicValueError):
            for _ in range(4):
                emulator.step()

    def test_the_symbolic_ghidra_emulator_refuses_the_8051(self):
        with self.assertRaises(exceptions.ConfigurationError):
            emulators.GhidraSymbolicEmulator(
                platforms.Platform(
                    platforms.Architecture.MCS51, platforms.Byteorder.BIG
                )
            )


class MCS51SDCCModelTests(unittest.TestCase):
    """C models under SDCC's default convention, on a plain memory."""

    class Emulator:
        def __init__(self):
            self.registers: typing.Dict[str, int] = {"sp": 0x40, "xpage": 0}
            self.memory = bytearray(0x30000)

        def read_register(self, name: str) -> int:
            return self.registers.get(name, 0)

        def write_register(self, name: str, value: int) -> None:
            self.registers[name] = value

        def read_memory(self, address: int, size: int) -> bytes:
            return bytes(self.memory[address : address + size])

        def write_memory(self, address: int, content: bytes) -> None:
            self.memory[address : address + len(content)] = content

        def set_pointer(self, pointer: bytes) -> None:
            # The first argument, in DPL, DPH and B.
            for register, byte in zip(("dpl", "dph", "b"), pointer):
                self.registers[register] = byte

        def returned(self) -> bytes:
            return bytes(self.registers[r] for r in ("dpl", "dph", "b"))

    XDATA = b"\x00"
    PDATA = b"\x60"

    def call(self, model_class, emulator, first: bytes, second: bytes) -> bytes:
        from smallworld.platforms.defs.mcs51 import MCS51_XDATA_BASE

        model = model_class(0x100)
        model.parameter_addresses = [MCS51_XDATA_BASE + 0x800]
        emulator.set_pointer(first)
        emulator.write_memory(MCS51_XDATA_BASE + 0x800, second)
        model.model(emulator)
        return emulator.returned()

    def test_a_returned_pointer_takes_its_arguments_tag(self):
        from smallworld.platforms.defs.mcs51 import MCS51_XDATA_BASE
        from smallworld.state.models.mcs51.sdcc import MCS51SDCCStrcpy

        # pdata and XDATA share page 0, as in SDCC's medium model.
        emulator = self.Emulator()
        emulator.write_memory(MCS51_XDATA_BASE + 0x01, b"hi\0")
        emulator.write_memory(MCS51_XDATA_BASE + 0x40, b"hi\0")
        self.assertEqual(
            self.call(
                MCS51SDCCStrcpy,
                emulator,
                b"\x40\x00" + self.XDATA,
                b"\x01\x00" + self.PDATA,
            ),
            b"\x40\x00" + self.XDATA,
        )
        self.assertEqual(
            self.call(
                MCS51SDCCStrcpy,
                emulator,
                b"\x01\x00" + self.PDATA,
                b"\x40\x00" + self.XDATA,
            ),
            b"\x01\x00" + self.PDATA,
        )

    def test_strtok_keeps_its_strings_tag(self):
        from smallworld.platforms.defs.mcs51 import MCS51_XDATA_BASE
        from smallworld.state.models.mcs51.sdcc import MCS51SDCCStrtok

        emulator = self.Emulator()
        emulator.write_memory(MCS51_XDATA_BASE + 0x01, b"a,b\0")
        emulator.write_memory(MCS51_XDATA_BASE + 0x40, b",\0")
        model = MCS51SDCCStrtok(0x100)
        model.parameter_addresses = [MCS51_XDATA_BASE + 0x800]
        emulator.write_memory(MCS51_XDATA_BASE + 0x800, b"\x40\x00" + self.XDATA)
        emulator.set_pointer(b"\x01\x00" + self.PDATA)
        model.model(emulator)
        self.assertEqual(emulator.returned(), b"\x01\x00" + self.PDATA)
        emulator.set_pointer(b"\x00\x00\x00")
        model.model(emulator)
        self.assertEqual(emulator.returned(), b"\x03\x00" + self.PDATA)

    def test_percent_n_prints_n_as_sdcc_does(self):
        from smallworld.platforms.defs.mcs51 import (
            MCS51_IDATA_BASE,
            MCS51_XDATA_BASE,
        )
        from smallworld.state.models.mcs51.sdcc import MCS51SDCCSprintf

        # sprintf(buf, "a%n%d", 7): SDCC's printf has no %n, so it prints the
        # letter and takes no argument.  Variadic, so every argument is on
        # the stack, below the return address.
        emulator = self.Emulator()
        emulator.write_memory(MCS51_XDATA_BASE + 0x100, b"a%n%d\0")
        sp = emulator.registers["sp"]
        for offset, pointer in ((4, 0x200), (7, 0x100)):
            emulator.write_memory(
                MCS51_IDATA_BASE + sp - offset,
                pointer.to_bytes(2, "little") + self.XDATA,
            )
        emulator.write_memory(MCS51_IDATA_BASE + sp - 9, b"\x07\x00")
        MCS51SDCCSprintf(0x100).model(emulator)
        self.assertEqual(emulator.read_memory(MCS51_XDATA_BASE + 0x200, 4), b"aN7\0")


class AVR8Tests(unittest.TestCase):
    """The AVR8's byte-addressed pc, return addresses and ELF detection."""

    platform = platforms.Platform(
        platforms.Architecture.AVR8, platforms.Byteorder.LITTLE
    )

    def test_ghidra_pc_is_a_byte_address(self):
        # Ghidra's language holds a word address in PC.
        emu = emulators.GhidraEmulator(self.platform)
        emu.write_register("pc", 0x1234)
        self.assertEqual(emu.read_register("pc"), 0x1234)
        self.assertEqual(emu.read_sleigh_register("PC"), 0x91A)

    def test_ghidra_odd_pc_is_refused(self):
        emu = emulators.GhidraEmulator(self.platform)
        with self.assertRaises(exceptions.ConfigurationError):
            emu.write_register("pc", 0x1235)

    def test_register_file_is_mapped(self):
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        for emu in (
            emulators.GhidraEmulator(self.platform),
            emulators.AngrEmulator(self.platform),
        ):
            mapped = utils.RangeCollection()
            for region in emu.get_memory_map():
                mapped.add_range(region)
            self.assertFalse(
                mapped.get_missing_ranges((AVR8_DATA_BASE, AVR8_DATA_BASE + 0x20))
            )
            self.assertTrue(mapped.contains_value(AVR8_DATA_BASE + 0x5F))

    def test_registers_are_data_memory(self):
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        emu = emulators.GhidraEmulator(self.platform)
        emu.write_register("z", 0x1234)
        self.assertEqual(emu.read_register("r30"), 0x34)
        self.assertEqual(emu.read_register("zh"), 0x12)
        self.assertEqual(emu.read_memory(AVR8_DATA_BASE + 30, 2), b"\x34\x12")

    def test_return_address(self):
        from smallworld.platforms.defs.avr8 import (
            AVR8_DATA_BASE,
            avr8_return_address,
        )

        # A call to the word address 0x0123: pushed low byte first, so it
        # lies in memory high byte first.
        emu = emulators.GhidraEmulator(self.platform)
        emu.map_memory(AVR8_DATA_BASE + 0x100, 0x100)
        emu.write_memory(AVR8_DATA_BASE + 0x1FE, b"\x01\x23")
        emu.write_register("sp", 0x1FD)
        self.assertEqual(avr8_return_address(emu), 0x246)
        self.assertEqual(emu.read_register("sp"), 0x1FD)
        self.assertEqual(avr8_return_address(emu, pop=True), 0x246)
        self.assertEqual(emu.read_register("sp"), 0x1FF)

    def test_stack_pushes_return_address_as_call_does(self):
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        stack = state.memory.stack.Stack.for_platform(
            self.platform, AVR8_DATA_BASE + 0x100, 0x100
        )
        self.assertEqual(stack.get_pointer(), AVR8_DATA_BASE + 0x1FF)
        stack.push_return_address(0x246)
        self.assertEqual(stack.get_pointer(), AVR8_DATA_BASE + 0x1FD)
        self.assertEqual(stack.to_bytes()[-2:], b"\x01\x23")
        with self.assertRaises(exceptions.ConfigurationError):
            state.memory.stack.Stack.for_platform(self.platform, 0x100, 0x100)
        # Nor may it overlap the general registers.
        with self.assertRaises(exceptions.ConfigurationError):
            state.memory.stack.Stack.for_platform(
                self.platform, AVR8_DATA_BASE + 0x10, 0x100
            )

    def test_memory_over_the_register_file_is_refused(self):
        # The CPU is applied before memory, so memory over r0-r31 would
        # replace the registers the harness set.
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        def machine(data_start: int) -> state.Machine:
            machine = state.Machine()
            cpu = state.cpus.CPU.for_platform(self.platform)
            cpu.pc.set(0x1000)
            cpu.r25r24.set(0x1234)
            machine.add(cpu)
            machine.add(state.memory.code.Executable.from_bytes(b"\0\0", 0x1000))  # nop
            machine.add(
                state.memory.RawMemory.from_bytes(
                    b"\0" * (AVR8_DATA_BASE + 0x900 - data_start), data_start
                )
            )
            machine.add_exit_point(0x1002)
            return machine

        for make in (emulators.GhidraEmulator, emulators.AngrEmulator):
            with self.subTest(make.__name__):
                with self.assertRaises(exceptions.ConfigurationError):
                    machine(AVR8_DATA_BASE).emulate(make(self.platform))
                final = machine(AVR8_DATA_BASE + 0x20).emulate(make(self.platform))
                self.assertEqual(final.get_cpu().r25r24.get(), 0x1234)

                emu = make(self.platform)
                with self.assertRaises(exceptions.ConfigurationError):
                    emu.write_memory(AVR8_DATA_BASE + 0x1F, b"\0\0")
                # SREG's byte holds no register: the flags are elsewhere.
                emu.write_memory(AVR8_DATA_BASE + 0x5F, b"\0")

    def test_program_memory_ends_at_64_kib(self):
        # The supported cores have at most 64 KiB of flash.
        emu = emulators.GhidraEmulator(self.platform)
        emu.map_memory(0, 0x10000)
        emu.write_memory(0xFFFE, b"\x01\x02")
        self.assertEqual(emu.read_memory(0xFFFE, 2), b"\x01\x02")
        with self.assertRaises(exceptions.ConfigurationError):
            emu.write_memory(0x10000, b"\x01\x02")

    def test_angr_labels_reach_registers_in_data_memory(self):
        # The general registers live in data memory and sreg in the flags, so
        # a label has to be stored there for instructions to see it; before
        # and after the emulator builds its state.
        inc_r24 = b"\x83\x95"
        for early in (True, False):
            for name, value, label in (
                ("r24", 0x10, "arg"),
                ("r25r24", 0x1210, "pair"),
                ("sreg", 0x01, "flags"),
            ):
                emu = emulators.AngrEmulator(self.platform)
                emu.map_memory(0, 0x1000)
                emu.write_code(0, inc_r24)
                emu.write_register("pc", 0)
                emu.write_register(name, value)
                if not early:
                    emu.initialize()
                emu.write_register_label(name, label)
                emu.add_exit_point(len(inc_r24))
                emu.run()
                result = emu.read_register_symbolic(name)
                self.assertIn(label, str(result), name)
                expected = value if name == "sreg" else value + 1
                if name == "sreg":
                    # inc leaves C alone.
                    result = result & 0x01
                self.assertEqual(emu.state.solver.eval(result), expected, name)

    def test_angr_label_refused_on_a_register_that_cannot_hold_one(self):
        # cpsr is built from the flags and the pc's Thumb bit; a label there
        # would make the pc symbolic.
        emu = emulators.AngrEmulator(
            platforms.Platform(
                platforms.Architecture.ARM_V7A, platforms.Byteorder.LITTLE
            )
        )
        with self.assertRaises(exceptions.UnsupportedRegisterError):
            emu.write_register_label("cpsr", "psr")

    def test_angr_skip_check_left_by_another_emulator(self):
        # The language once had the instruction after a skip instruction
        # check a SKIP flag, marked by context that angr's lifter kept for
        # every AVR8 emulator in the process: one emulator ran cpse at 0x6,
        # so another's ldi at 0x8 got the check too.
        nop = b"\x00\x00"
        cpse_r16_r17 = b"\x01\x13"
        ldi_r18_0x42 = b"\x22\xe4"
        for code in (nop * 3 + cpse_r16_r17 + nop, nop * 4 + ldi_r18_0x42):
            emu = emulators.AngrEmulator(self.platform)
            emu.map_memory(0, 0x1000)
            emu.write_code(0, code)
            emu.write_register("pc", 0)
            emu.add_exit_point(len(code))
            emu.run()
        self.assertEqual(emu.read_register("pc"), 0xA)
        self.assertEqual(emu.read_register("r18"), 0x42)

    def _skip_emulators(self, code):
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        for cls in (emulators.GhidraEmulator, emulators.AngrEmulator):
            emu = cls(self.platform)
            emu.map_memory(0, 0x1000)
            emu.map_memory(AVR8_DATA_BASE + 0x20, 0x200)
            emu.write_code(0, code)
            emu.write_memory(AVR8_DATA_BASE + 0x100, b"\x00")
            for name in ("r9", "r16", "r17", "r18", "r20"):
                emu.write_register(name, 0)
            emu.write_register("pc", 0)
            yield emu

    def test_skipped_instruction_is_never_reached(self):
        # The hardware goes from a skip instruction straight past the one it
        # skips, so neither an exit point nor a hook there sees it: ldi r16,
        # 7; ldi r17, 7; ldi r18, 0; cpse r16, r17; ldi r18, 0x99 (skipped);
        # mov r9, r18.
        code = bytes.fromhex("07e017e020e00113" "29e9" "922e")
        for emu in self._skip_emulators(code):
            hooked = []
            emu.add_exit_point(0x8)
            emu.add_exit_point(len(code))
            emu.hook_instruction(0x8, lambda e: hooked.append(0x8))
            emu.run()
            name = type(emu).__name__
            self.assertEqual(emu.read_register("pc"), len(code), name)
            self.assertEqual(hooked, [], name)
            self.assertEqual(emu.read_register("r9"), 0, name)

    def test_skip_over_a_two_word_instruction(self):
        # sbrs r16, 0 skips the whole of sts 0x0100, r16 (4 bytes), to
        # ldi r20, 0x77: ldi r16, 0x5b; sbrs r16, 0; sts 0x0100, r16;
        # ldi r20, 0x77.
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        code = bytes.fromhex("0be500ff" "00930001" "47e7")
        for emu in self._skip_emulators(code):
            pcs = []
            for address in range(0, len(code), 2):
                emu.hook_instruction(
                    address, lambda e, address=address: pcs.append(address)
                )
            emu.add_exit_point(len(code))
            emu.run()
            name = type(emu).__name__
            self.assertEqual(pcs, [0x0, 0x2, 0x8], name)
            self.assertEqual(emu.read_memory(AVR8_DATA_BASE + 0x100, 1), b"\x00")
            self.assertEqual(emu.read_register("r20"), 0x77, name)

    def test_angr_skip_at_the_block_limit(self):
        # angr lifts a block from at most 400 bytes, and to decode a skip
        # instruction pypcode must decode the one after it, to know where
        # the skip goes.  cpse at byte 398 and sts at 400-403 put that
        # instruction past the bytes; read as zeros, it would be a 2-byte
        # nop, and the skip would land inside the sts.
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        cpse_r16_r16 = bytes.fromhex("0013")
        code = (
            bytes.fromhex("0be5")
            + b"\x00\x00" * 198
            + cpse_r16_r16
            + bytes.fromhex("00930001")
            + bytes.fromhex("47e7")
        )
        emu = emulators.AngrEmulator(self.platform)
        emu.map_memory(0, 0x1000)
        emu.map_memory(AVR8_DATA_BASE + 0x20, 0x200)
        emu.write_code(0, code)
        emu.write_memory(AVR8_DATA_BASE + 0x100, b"\x00")
        emu.write_register("r20", 0)
        emu.write_register("pc", 0)
        emu.add_exit_point(len(code))
        emu.run()
        self.assertEqual(emu.read_register("pc"), len(code))
        self.assertEqual(emu.read_memory(AVR8_DATA_BASE + 0x100, 1), b"\x00")
        self.assertEqual(emu.read_register("r20"), 0x77)

    def test_elf_keeps_eeprom_and_fuses_aside(self):
        # GNU's tools put EEPROM at 0x810000 and fuses at 0x820000, past data
        # memory; the loader keeps them aside instead of mapping them.
        from smallworld.platforms.defs.avr8 import AVR8_NON_MEMORY_BASE

        path = os.path.join(os.path.dirname(__file__), "elf", "elf.avr8.elf")
        with open(path, "rb") as f:
            with self.assertLogs("smallworld.state.memory.elf.elf", "WARNING") as logs:
                exe = state.memory.code.Executable.from_elf(f, platform=self.platform)
        self.assertEqual(
            exe.unloaded_segments,
            {".eeprom": (0x810000, b"\x07"), ".fuse": (0x820000, b"\xff\xde\xfd")},
        )
        self.assertEqual(len(logs.records), 2)
        self.assertFalse(exe.bounds.contains_value(AVR8_NON_MEMORY_BASE))
        for emu in (
            emulators.GhidraEmulator(self.platform),
            emulators.AngrEmulator(self.platform),
        ):
            machine = state.Machine()
            machine.add(exe)
            machine.apply(emu)

    def test_elf_base_is_its_lowest_segment(self):
        # .text is at address 0 but not at file offset 0, which LIEF's image
        # base (the lowest p_vaddr - p_offset) wraps around on: the base came
        # from .data instead, and the code sat at a negative offset.
        path = os.path.join(os.path.dirname(__file__), "elf", "elf.avr8.elf")
        with open(path, "rb") as f:
            exe = state.memory.code.Executable.from_elf(f, platform=self.platform)
        self.assertEqual(exe.address, 0)
        self.assertEqual(min(exe), 0)
        self.assertEqual(exe.get_capacity(), 0x30)
        # The image is linked for fixed addresses, though its base is 0.
        with open(path, "rb") as f:
            exe = state.memory.code.Executable.from_elf(
                f, platform=self.platform, address=0
            )
        self.assertEqual(exe.address, 0)
        with open(path, "rb") as f:
            with self.assertRaises(exceptions.ConfigurationError):
                state.memory.code.Executable.from_elf(
                    f, platform=self.platform, address=0x1000
                )

    def _object(self, name):
        path = os.path.join(os.path.dirname(__file__), "elf", name)
        with open(path, "rb") as f:
            return state.memory.code.Executable.from_elf(
                f, platform=self.platform, address=0x1000
            )

    def test_object_relocations_match_avr_ld(self):
        # Every relocation avr-as emits, against the values the command in
        # relocations.avr8.o.s gives avr-ld; avr-ld wrote these bytes.
        exe = self._object("relocations.avr8.o")
        for name, value in (
            ("d", 0x800123),
            ("f", 0x1040),
            ("q", 0x15),
            ("port", 0x1F),
        ):
            exe.update_symbol_value(name, value)
        linked = bytes.fromhex(
            "03e201e000e800e00ded0eef0fe70fef00e208e000e000ee07ef0fef00e208e0"
            "05e18d8945968fb3f99a0e94200808c039f42301200820081523018023018000"
            "e3f07f00"
        )
        self.assertEqual(exe.read_bytes(0x1000, len(linked)), linked)

    def test_object_data_goes_in_data_memory(self):
        # A load or store reaches only data memory; .rodata is there too, as
        # avr-gcc keeps it in RAM, but PROGMEM data stays with the code.
        from smallworld.platforms.defs.avr8 import AVR8_OBJECT_DATA_ADDRESS

        exe = self._object("globals.avr8.o")
        table = exe.get_symbol_value("table")
        counter = exe.get_symbol_value("counter")
        buf = exe.get_symbol_value("buf")
        self.assertEqual(table, AVR8_OBJECT_DATA_ADDRESS)
        self.assertGreater(counter, table)
        self.assertGreater(buf, counter)
        self.assertLess(exe.get_symbol_value("bias"), 0x10000)
        self.assertEqual(exe.read_bytes(table, 3), b"\x10\x20\x30")
        self.assertEqual(exe.read_bytes(counter, 2), b"\x05\x00")
        self.assertEqual(exe.read_bytes(buf, 4), bytes(4))

    def test_object_reaches_its_globals(self):
        from smallworld.platforms.defs.avr8 import AVR8_DATA_BASE

        for cls in (emulators.GhidraEmulator, emulators.AngrEmulator):
            exe = self._object("globals.avr8.o")
            machine = state.Machine()
            cpu = state.cpus.CPU.for_platform(self.platform)
            machine.add(cpu)
            machine.add(exe)
            stack = state.memory.stack.Stack.for_platform(
                self.platform, AVR8_DATA_BASE + 0x800, 0x100
            )
            stack.push_return_address(0x2000)
            machine.add(stack)
            cpu.sp.set(stack.get_pointer() - AVR8_DATA_BASE)
            cpu.pc.set(exe.get_symbol_value("bump"))
            cpu.r25r24.set(7)
            cpu.r1r0.set(0)
            emu = cls(self.platform)
            emu.add_exit_point(0x2000)
            final = machine.emulate(emu).get_cpu()
            # counter = 5 + 7; table[2] = 0x30; bias = 1.
            self.assertEqual(final.r25r24.get(), 12 + 0x30 + 1, cls.__name__)
            counter = exe.get_symbol_value("counter")
            self.assertEqual(emu.read_memory(counter, 2), b"\x0c\x00", cls.__name__)
            buf = exe.get_symbol_value("buf")
            self.assertEqual(emu.read_memory(buf, 1), b"\x0c", cls.__name__)

    def test_elf_core_families(self):
        from smallworld.state.memory.elf.elf import _avr_architecture

        def elf(family):
            return SimpleNamespace(header=SimpleNamespace(processor_flag=family))

        # GNU's tools add 0x80, EF_AVR_LINKRELAX_PREPARED, to e_flags for
        # objects assembled with --mlink-relax; it is not part of the family.
        relax = 0x80
        for family in (1, 2, 25, 3, 35, 4, 5):
            for flags in (family, family | relax):
                self.assertEqual(
                    _avr_architecture(elf(flags), None), platforms.Architecture.AVR8
                )
        # ELPM, a 22-bit pc, AVRtiny and XMEGA.
        for family in (31, 51, 6, 100, 102):
            for flags in (family, family | relax):
                with self.assertRaises(exceptions.ConfigurationError):
                    _avr_architecture(elf(flags), None)


class MCS51SharedHelperTests(unittest.TestCase):
    """The 8051 helpers both emulators' machine definitions share."""

    def test_decimal_adjust_agrees_on_integers_and_claripy(self):
        # The Ghidra backend runs DA A on integers, the angr backend on
        # claripy values; both must give the same result for every input.
        import claripy

        from smallworld.platforms.defs.mcs51 import (
            MCS51Operations,
            mcs51_decimal_adjust,
        )

        symbolic = MCS51Operations(claripy.If, claripy.Or, claripy.And, claripy.UGT)
        solver = claripy.Solver()
        for acc in range(0x100):
            for carry in (False, True):
                for aux_carry in (False, True):
                    concrete = mcs51_decimal_adjust(acc, carry, aux_carry)
                    value, flag = mcs51_decimal_adjust(
                        claripy.BVV(acc, 9),
                        claripy.BoolV(carry),
                        claripy.BoolV(aux_carry),
                        symbolic,
                    )
                    self.assertEqual(
                        (solver.eval(value, 1)[0] & 0xFF, solver.is_true(flag)),
                        (concrete[0] & 0xFF, bool(concrete[1])),
                        f"acc={acc:#x} carry={carry} aux_carry={aux_carry}",
                    )

    def test_decimal_adjust(self):
        from smallworld.platforms.defs.mcs51 import mcs51_decimal_adjust

        # 0x19 + 0x28 = 0x41, which DA A makes 0x47; 0x99 + 0x01 = 0x9A,
        # which it makes 0x00 with a carry.
        self.assertEqual(mcs51_decimal_adjust(0x41, False, True), (0x47, False))
        acc, carry = mcs51_decimal_adjust(0x9A, False, False)
        self.assertEqual((acc & 0xFF, carry), (0x00, True))

    def test_take_interrupt_wraps_the_stack_and_clears_flags(self):
        from smallworld.platforms.defs.mcs51 import (
            MCS51Interrupt,
            mcs51_take_interrupt,
        )

        idata: typing.Dict[int, int] = {}
        sfrs = {0x88: 0xFF}
        source = MCS51Interrupt.TIMER0
        sp, paged = mcs51_take_interrupt(
            source,
            0x1234,
            0xFF,
            idata.__setitem__,
            sfrs.__getitem__,
            sfrs.__setitem__,
        )
        # Pushed low byte first, wrapping from 0xFF to 0.
        self.assertEqual((sp, paged), (0x01, False))
        self.assertEqual(idata, {0x00: 0x34, 0x01: 0x12})
        self.assertEqual(sfrs[0x88], 0xFF & ~source.cleared)


class AngrPcodeFloatTests(unittest.TestCase):
    """SmallWorld's floating-point p-code behaviors for angr."""

    @staticmethod
    def _behavior(name):
        from pypcode import OpCode

        from smallworld.emulators.angr.machdefs.pcode_float import FLOAT_BEHAVIORS

        return FLOAT_BEHAVIORS.get_behavior_for_opcode(getattr(OpCode, name))

    @staticmethod
    def _f(value, size=8):
        fmt = {4: "<f", 8: "<d"}[size]
        return int.from_bytes(struct.pack(fmt, value), "little")

    @staticmethod
    def _unf(bits, size=8):
        fmt = {4: "<f", 8: "<d"}[size]
        return struct.unpack(fmt, bits.to_bytes(size, "little"))[0]

    def _unary(self, name, size_out, size_in, value):
        result = self._behavior(name).evaluate_unary(
            size_out, size_in, claripy.BVV(value, size_in * 8)
        )
        return result.concrete_value

    def _binary(self, name, size_out, size_in, a, b):
        result = self._behavior(name).evaluate_binary(
            size_out, size_in, claripy.BVV(a, size_in * 8), claripy.BVV(b, size_in * 8)
        )
        return result.concrete_value

    def test_add_single(self):
        self.assertEqual(
            self._binary("FLOAT_ADD", 4, 4, self._f(2.2, 4), self._f(1.1, 4)),
            0x40533334,
        )

    def test_divide_by_zero(self):
        self.assertEqual(
            self._unf(self._binary("FLOAT_DIV", 8, 8, self._f(-1.0), self._f(0.0))),
            -math.inf,
        )
        # 0/0 is the canonical NaN.
        self.assertEqual(
            self._binary("FLOAT_DIV", 8, 8, self._f(0.0), self._f(0.0)),
            0x7FF8000000000000,
        )

    def test_comparisons_follow_ieee(self):
        nan, one = self._f(math.nan), self._f(1.0)
        for name in ("FLOAT_EQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL"):
            self.assertEqual(self._binary(name, 1, 8, one, nan), 0, name)
            self.assertEqual(self._binary(name, 1, 8, nan, nan), 0, name)
        self.assertEqual(self._binary("FLOAT_NOTEQUAL", 1, 8, nan, nan), 1)
        self.assertEqual(
            self._binary("FLOAT_EQUAL", 1, 8, self._f(-0.0), self._f(0.0)), 1
        )

    def test_round_ties_up_exactly(self):
        for value, expected in (
            (2.5, 3.0),
            (-2.5, -2.0),
            (0.49999999999999994, 0.0),
            (-0.5, 0.0),
            (2.0**52 + 1, 2.0**52 + 1),
        ):
            result = self._unf(self._unary("FLOAT_ROUND", 8, 8, self._f(value)))
            self.assertEqual(result, expected, value)
        # A zero result is +0.0.
        self.assertEqual(self._unary("FLOAT_ROUND", 8, 8, self._f(-0.25)), 0)

    def test_ceil_floor_keep_sign_of_zero(self):
        self.assertEqual(self._unary("FLOAT_CEIL", 8, 8, self._f(-0.5)), self._f(-0.0))
        self.assertEqual(self._unary("FLOAT_FLOOR", 8, 8, self._f(-0.0)), self._f(-0.0))
        self.assertEqual(
            self._unf(self._unary("FLOAT_FLOOR", 4, 4, self._f(-3.7, 4)), 4), -4.0
        )

    def test_trunc(self):
        self.assertEqual(self._unary("FLOAT_TRUNC", 4, 8, self._f(-7.9)), 0xFFFFFFF9)
        self.assertEqual(self._unary("FLOAT_TRUNC", 4, 8, self._f(math.nan)), 0)
        # Out of range, it saturates to the output's signed range.
        self.assertEqual(self._unary("FLOAT_TRUNC", 4, 8, self._f(1e20)), 0x7FFFFFFF)
        self.assertEqual(self._unary("FLOAT_TRUNC", 1, 8, self._f(-128.9)), 0x80)
        self.assertEqual(
            self._unary("FLOAT_TRUNC", 4, 4, self._f(-math.inf, 4)), 0x80000000
        )
        self.assertEqual(self._unary("FLOAT_TRUNC", 8, 8, self._f(math.inf)), 2**63 - 1)

    def test_neg_abs_change_only_sign(self):
        nan = 0x7FA00001
        self.assertEqual(self._unary("FLOAT_NEG", 4, 4, nan), 0xFFA00001)
        self.assertEqual(self._unary("FLOAT_ABS", 4, 4, 0xFFA00001), nan)
        self.assertEqual(self._unary("FLOAT_NEG", 8, 8, self._f(0.0)), 1 << 63)

    def test_int2float_rounds_once(self):
        # Rounded to double first, 2**60 + 2**36 + 1 becomes a tie in single
        # precision and rounds down; rounded once, it rounds up.
        value = (1 << 60) + (1 << 36) + 1
        self.assertEqual(
            self._unf(self._unary("FLOAT_INT2FLOAT", 4, 8, value), 4),
            float((1 << 60) + (1 << 37)),
        )
        self.assertEqual(
            self._unf(self._unary("FLOAT_INT2FLOAT", 8, 4, 0xFFFFFFFB)), -5.0
        )

    def test_symbolic_solve(self):
        x = claripy.BVS("x", 32)
        total = self._behavior("FLOAT_ADD").evaluate_binary(
            4, 4, x, claripy.BVV(self._f(1.0, 4), 32)
        )
        solver = claripy.Solver()
        solver.add(total == self._f(3.5, 4))
        self.assertEqual(self._unf(solver.eval(x, 1)[0], 4), 2.5)

    def test_symbolic_round(self):
        x = claripy.BVS("x", 64)
        result = self._behavior("FLOAT_ROUND").evaluate_unary(8, 8, x)
        solver = claripy.Solver()
        solver.add(x == self._f(-2.5))
        self.assertEqual(self._unf(solver.eval(result, 1)[0]), -2.0)

    def _solve(self, name, size_out, size_in, *values):
        # Pinning the operands with == lets angr evaluate the result through
        # claripy's constant folding, not just Z3.
        import angr

        state = angr.SimState(arch="AMD64")
        operands = []
        for value in values:
            x = state.solver.BVS("x", size_in * 8)
            state.solver.add(x == value)
            operands.append(x)
        behavior = self._behavior(name)
        if len(operands) == 1:
            result = behavior.evaluate_unary(size_out, size_in, *operands)
        else:
            result = behavior.evaluate_binary(size_out, size_in, *operands)
        return state.solver.eval_upto(result, 2)

    def test_symbolic_divide_by_zero(self):
        zero, negative_zero = self._f(0.0), self._f(-0.0)
        self.assertEqual(
            self._solve("FLOAT_DIV", 8, 8, zero, zero), [0x7FF8000000000000]
        )
        self.assertEqual(
            self._solve("FLOAT_DIV", 8, 8, self._f(math.nan), zero),
            [0x7FF8000000000000],
        )
        self.assertEqual(
            self._solve("FLOAT_DIV", 8, 8, self._f(math.inf), negative_zero),
            [self._f(-math.inf)],
        )

    def test_symbolic_int2float_rounds_once(self):
        value = (1 << 60) + (1 << 36) + 1
        self.assertEqual(
            self._solve("FLOAT_INT2FLOAT", 4, 8, value),
            [self._f(float((1 << 60) + (1 << 37)), 4)],
        )
        self.assertEqual(
            self._solve("FLOAT_INT2FLOAT", 4, 8, -value & (2**64 - 1)),
            [self._f(-float((1 << 60) + (1 << 37)), 4)],
        )

    def test_symbolic_trunc_saturates(self):
        self.assertEqual(self._solve("FLOAT_TRUNC", 4, 8, self._f(-1e20)), [0x80000000])
        self.assertEqual(self._solve("FLOAT_TRUNC", 4, 8, self._f(math.nan)), [0])

    def test_symbolic_matches_concrete(self):
        # Pinning the operands to a range, not with ==, makes Z3 solve them
        # rather than claripy fold them.
        import angr

        unary = ["FLOAT_NEG", "FLOAT_ABS", "FLOAT_SQRT", "FLOAT_CEIL"]
        unary += ["FLOAT_FLOOR", "FLOAT_ROUND", "FLOAT_NAN"]
        binary = ["FLOAT_ADD", "FLOAT_SUB", "FLOAT_MULT", "FLOAT_DIV"]
        binary += ["FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL"]
        cases = []
        for size in (4, 8):
            values = [self._f(v, size) for v in (-2.5, -0.0, math.nan)]
            # Z3 takes seconds over these in double precision; one value each.
            slow = {"FLOAT_SQRT", "FLOAT_ROUND"} if size == 8 else set()
            cases += [
                (name, 1 if name == "FLOAT_NAN" else size, size, (v,))
                for name in unary
                for v in (values[:1] if name in slow else values)
            ]
            pairs = list(zip(values, values[1:] + values[:1]))
            cases += [
                (name, 1 if "EQUAL" in name or "LESS" in name else size, size, p)
                for name in binary
                for p in pairs
            ]
            cases += [("FLOAT_TRUNC", 4, size, (v,)) for v in values]
            cases += [("FLOAT_FLOAT2FLOAT", 12 - size, size, (v,)) for v in values]
        # test_symbolic_int2float_rounds_once covers single precision, which
        # Z3 takes seconds over.
        cases += [
            ("FLOAT_INT2FLOAT", 8, 8, (v,))
            for v in (2**64 - 5, (1 << 60) + (1 << 36) + 1)
        ]

        for name, size_out, size_in, values in cases:
            behavior = self._behavior(name)
            state = angr.SimState(arch="AMD64")
            operands = []
            for value in values:
                x = state.solver.BVS("x", size_in * 8)
                state.solver.add(x.UGE(value), x.ULE(value))
                operands.append(x)
            if len(values) == 1:
                symbolic = behavior.evaluate_unary(size_out, size_in, *operands)
                concrete = self._unary(name, size_out, size_in, *values)
            else:
                symbolic = behavior.evaluate_binary(size_out, size_in, *operands)
                concrete = self._binary(name, size_out, size_in, *values)
            self.assertEqual(
                state.solver.eval_upto(symbolic, 2),
                [concrete],
                (name, size_out, size_in, [hex(v) for v in values]),
            )

    def test_symbolic_half_precision_refused(self):
        x = claripy.BVS("x", 16)
        with self.assertRaises(exceptions.EmulationError):
            self._behavior("FLOAT_ADD").evaluate_binary(2, 2, x, x)

    def test_unsupported_format(self):
        with self.assertRaises(exceptions.EmulationError):
            self._binary("FLOAT_ADD", 10, 10, 1, 1)

    def test_every_pcode_machine_runs_floats(self):
        # Each p-code machine's engine must keep the float behaviors.
        from smallworld.emulators.angr.machdefs import machdef
        from smallworld.emulators.angr.machdefs.pcode_float import FloatPcodeEngine

        pending = [machdef.GhidraMachineDef]
        while pending:
            cls = pending.pop()
            pending += cls.__subclasses__()
            with self.subTest(machdef=cls.__name__):
                self.assertTrue(issubclass(cls.angr_engine, FloatPcodeEngine))


class AngrPcodeFloatGhidraDifferentialTests(unittest.TestCase):
    """angr's floating-point p-code behaviors agree with the arithmetic Ghidra's
    emulator runs, except where Ghidra's departs from IEEE 754 or leaves a
    result IEEE 754 does not define."""

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()

    def test_against_ghidra(self):
        import fractions
        import random

        import jpype
        from ghidra.pcode.exec import BytesPcodeArithmetic
        from ghidra.program.model.pcode import PcodeOp
        from pypcode import OpCode

        from smallworld.emulators.angr.machdefs.pcode_float import FLOAT_BEHAVIORS

        # PcodeEmulator's arithmetic. For operands of at most 8 bytes it
        # calls OpBehavior's long overloads, which differ from the BigInteger
        # ones.
        arithmetic = BytesPcodeArithmetic.LITTLE_ENDIAN
        formats = {2: "<e", 4: "<f", 8: "<d"}

        def encode(value, size):
            try:
                packed = struct.pack(formats[size], value)
            except OverflowError:
                packed = struct.pack(formats[size], math.copysign(math.inf, value))
            return int.from_bytes(packed, "little")

        def decode(bits, size):
            return struct.unpack(formats[size], bits.to_bytes(size, "little"))[0]

        def ghidra(name, size_out, size_in, operands):
            code = getattr(PcodeOp, name)
            arrays = [
                jpype.JArray(jpype.JByte)(
                    [b - 256 if b > 127 else b for b in v.to_bytes(size_in, "little")]
                )
                for v in operands
            ]
            if len(arrays) == 1:
                result = arithmetic.unaryOp(code, size_out, size_in, arrays[0])
            else:
                result = arithmetic.binaryOp(
                    code, size_out, size_in, arrays[0], size_in, arrays[1]
                )
            return int.from_bytes(bytes(b & 0xFF for b in result), "little")

        comparisons = {
            "FLOAT_EQUAL",
            "FLOAT_NOTEQUAL",
            "FLOAT_LESS",
            "FLOAT_LESSEQUAL",
        }

        def deliberate(name, size_out, size_in, operands, ours, theirs):
            """Whether a mismatch is one support.rst documents."""
            if name == "FLOAT_TRUNC":
                # Out of range; IEEE 754 leaves the result open.
                x = decode(operands[0], size_in)
                bound = 2.0 ** (size_out * 8 - 1)
                return not -bound <= x < bound
            if name in comparisons or name == "FLOAT_NAN":
                return False
            if name == "FLOAT_INT2FLOAT":
                # Ghidra rounds through a double.
                value = operands[0] - (operands[0] >> (size_in * 8 - 1) << size_in * 8)
                return abs(value) >= 1 << 53 and theirs == encode(
                    float(value), size_out
                )
            if math.isnan(decode(ours, size_out)):
                # NaN results differ in their bits, and Ghidra's FLOAT_NEG
                # and FLOAT_ABS do not keep a NaN's payload.
                return math.isnan(decode(theirs, size_out))
            if name in ("FLOAT_MULT", "FLOAT_DIV", "FLOAT_FLOAT2FLOAT"):
                # Ghidra flushes half- and single-precision results between
                # half the least subnormal and the least subnormal to zero.
                magnitude = (1 << size_out * 8 - 1) - 1
                return (
                    size_out < 8 and theirs & magnitude == 0 and ours & magnitude == 1
                )
            if name == "FLOAT_ROUND":
                # Ghidra computes floor(x + 0.5) in floating point.
                x = decode(operands[0], size_in)
                exact = math.floor(fractions.Fraction(x) + fractions.Fraction(1, 2))
                return math.floor(x + 0.5) != exact
            return False

        rng = random.Random(1)
        edge = [0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.5, -2.5, 3.7, -3.7, 1e-310]
        edge += [1e300, -1e300, 1e20, 2.0**52 + 1, 0.49999999999999994]
        edge += [2.0**-150 * (1 + 2.0**-20), 2.0**-25 * (1 + 2.0**-20)]
        edge += [2.0**31, -(2.0**31) - 0.5, 127.9, -128.9, math.inf, -math.inf]
        edge += [math.nan]
        unary = ["FLOAT_NEG", "FLOAT_ABS", "FLOAT_SQRT", "FLOAT_CEIL"]
        unary += ["FLOAT_FLOOR", "FLOAT_ROUND", "FLOAT_NAN"]
        binary = ["FLOAT_ADD", "FLOAT_SUB", "FLOAT_MULT", "FLOAT_DIV"]
        binary += sorted(comparisons)

        cases = [
            # A subnormal product Ghidra flushes to zero.
            ("FLOAT_MULT", 4, 4, (0x1, 0x3F000001)),
            # Rounded through a double, this rounds down.
            ("FLOAT_INT2FLOAT", 4, 8, ((1 << 60) + (1 << 36) + 1,)),
            # Signalling NaNs.
            ("FLOAT_NEG", 4, 4, (0x7FA00001,)),
            ("FLOAT_ADD", 4, 4, (0x7FA00001, encode(1.0, 4))),
        ]
        for size in (2, 4, 8):
            values = [encode(v, size) for v in edge]
            values += [rng.getrandbits(size * 8) for _ in range(20)]
            for name in unary:
                out = 1 if name == "FLOAT_NAN" else size
                cases += [(name, out, size, (v,)) for v in values]
            for name in binary:
                out = 1 if name in comparisons else size
                pairs = list(zip(values, rng.sample(values, len(values))))
                pairs += [(v, v) for v in values]
                cases += [(name, out, size, pair) for pair in pairs]
            for out in (1, 2, 4, 8):
                cases += [("FLOAT_TRUNC", out, size, (v,)) for v in values]
            for other in (2, 4, 8):
                if other != size:
                    cases += [("FLOAT_FLOAT2FLOAT", other, size, (v,)) for v in values]
            for width in (1, 2, 4, 8):
                ints = [0, 1, (1 << width * 8) - 1, 1 << (width * 8 - 1)]
                ints += [rng.getrandbits(width * 8) for _ in range(4)]
                cases += [("FLOAT_INT2FLOAT", size, width, (v,)) for v in ints]

        mismatches = []
        for name, size_out, size_in, operands in cases:
            expected = ghidra(name, size_out, size_in, operands)

            ours = FLOAT_BEHAVIORS.get_behavior_for_opcode(getattr(OpCode, name))
            bvs = [claripy.BVV(v, size_in * 8) for v in operands]
            if len(bvs) == 1:
                actual = ours.evaluate_unary(size_out, size_in, *bvs)
            else:
                actual = ours.evaluate_binary(size_out, size_in, *bvs)
            actual = actual.concrete_value

            if actual != expected and not deliberate(
                name, size_out, size_in, operands, actual, expected
            ):
                mismatches.append(
                    (name, size_out, size_in, [hex(v) for v in operands], hex(actual))
                )
        self.assertEqual(mismatches, [])


class _XtensaAccess:
    """An `XtensaAccess` over plain dicts, for the Xtensa helpers' tests."""

    def __init__(self, platform_def):
        self.registers: typing.Dict[str, int] = {}
        self.memory: typing.Dict[int, int] = {}
        self.platform_def = platform_def

    def has(self, name):
        return name in self.platform_def.registers

    def read(self, name):
        return self.registers.get(name, 0)

    def write(self, name, value):
        size = self.platform_def.registers[name].size
        self.registers[name] = value & ((1 << (8 * size)) - 1)

    def load(self, address):
        return self.memory[address & 0xFFFFFFFF]

    def store(self, address, value):
        self.memory[address & 0xFFFFFFFF] = value & 0xFFFFFFFF

    def concrete(self, value, what):
        return value


class XtensaTests(unittest.TestCase):
    """The Xtensa processor models: their option sets and registers, and
    the Xtensa helpers both emulators share."""

    def setUp(self):
        from smallworld.platforms.defs import xtensa

        self.xtensa = xtensa

    def _access(self, platform_def=None):
        return _XtensaAccess(platform_def or self.xtensa.XtensaESP32)

    def test_generic_xtensa_registers_unchanged(self):
        names = set(self.xtensa.Xtensa.registers)
        self.assertEqual(names, {f"a{i}" for i in range(16)} | {"sp", "pc", "sar"})

    def test_processor_registers_follow_options(self):
        esp32 = self.xtensa.XtensaESP32.registers
        esp8266 = self.xtensa.XtensaESP8266.registers
        for name in (
            "f15",
            "b15",
            "acchi",
            "windowstart",
            "ar63",
            "lcount",
            "epc7",
            "f64r_hi",
        ):
            self.assertIn(name, esp32)
            self.assertNotIn(name, esp8266)
        self.assertIn("litbase", esp8266)
        self.assertNotIn("litbase", esp32)
        self.assertEqual(esp32["b0"].size, 1)
        # Ghidra's language doesn't name the dfpaccel user registers.
        self.assertEqual(self.xtensa.xtensa_sleigh_register("f64s"), "user236")

    def test_esp32_cpu_resets_window_state(self):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        cpu = state.cpus.CPU.for_platform(platform)
        self.assertEqual(cpu.windowbase.get(), 0)
        self.assertEqual(cpu.windowstart.get(), 1)

    def test_windows_survive_spills(self):
        """A call8 chain deeper than the 64 physical registers hold comes
        back with every frame's registers."""
        access = self._access()
        top = 0x10000
        access.write("a1", top)
        access.write("windowstart", 1)
        # The outermost frame's caller's stack pointer, for its spill.
        access.store(top - 12, top + 64)

        def marker(depth, i):
            return depth << 8 | i

        depth_count = 20
        for depth in range(depth_count):
            for i in range(2, 8):
                access.write(f"a{i}", marker(depth, i))
            access.write("a8", 0x80000000 | depth)
            stack_pointer = access.read("a1")
            self.xtensa.xtensa_window_entry(access, 2)
            access.write("a1", stack_pointer - 32)
        self.assertNotEqual(access.memory, {top - 12: top + 64})
        for depth in reversed(range(depth_count)):
            self.xtensa.xtensa_window_return(access)
            for i in range(2, 8):
                self.assertEqual(access.read(f"a{i}"), marker(depth, i))
            self.assertEqual(access.read("a8"), 0x80000000 | depth)
        self.assertEqual(access.read("a1"), top)
        self.assertEqual(access.read("windowbase"), 0)
        self.assertEqual(access.read("windowstart"), 1)

    def test_retw_after_call0_is_illegal(self):
        access = self._access()
        access.write("a0", 0x1234)
        with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
            self.xtensa.xtensa_window_return(access)

    def test_windows_need_windowed_core(self):
        access = self._access(self.xtensa.XtensaESP8266)
        with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
            self.xtensa.xtensa_window_entry(access, 2)

    def test_special_registers(self):
        access = self._access()
        self.xtensa.xtensa_write_special(access, 4, 0x8005)  # BR
        self.assertEqual(access.read("b0"), 1)
        self.assertEqual(access.read("b2"), 1)
        self.assertEqual(access.read("b15"), 1)
        self.assertEqual(self.xtensa.xtensa_read_special(access, 4), 0x8005)
        access.write("acchi", 0x80)
        self.assertEqual(self.xtensa.xtensa_read_special(access, 17), 0xFFFFFF80)
        # MMID and CONFIGID0 take writes to no effect; MMID can't be read,
        # CONFIGID1 can't be written, and CONFIGID0 has no XSR.
        access.write("configid0", 0xC2BCFFFE)
        self.xtensa.xtensa_write_special(access, 89, 5)  # MMID
        self.xtensa.xtensa_write_special(access, 176, 5)  # CONFIGID0
        self.assertEqual(self.xtensa.xtensa_read_special(access, 176), 0xC2BCFFFE)
        for illegal in (
            lambda: self.xtensa.xtensa_read_special(access, 89),
            lambda: self.xtensa.xtensa_write_special(access, 208, 5),
            lambda: self.xtensa.xtensa_exchange_special(access, 176, 5),
        ):
            with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
                illegal()
        # EXPSTATE, an ESP32 user register with no SLEIGH name of its own.
        self.xtensa.xtensa_write_user(access, 230, 0x5A5)
        self.assertEqual(self.xtensa.xtensa_read_user(access, 230), 0x5A5)
        self.assertEqual(self.xtensa.xtensa_sleigh_register("expstate"), "user230")
        # WSR keeps only a register's fields' bits.
        self.xtensa.xtensa_write_special(access, 3, 0x41)  # SAR
        self.assertEqual(self.xtensa.xtensa_read_special(access, 3), 1)
        self.xtensa.xtensa_write_special(access, 230, 0xFFFFFFFF)  # PS
        self.assertEqual(self.xtensa.xtensa_read_special(access, 230), 0x70F3F)
        # INTSET raises only software interrupts (7, not the level-triggered
        # 1 and 2), and INTCLEAR clears only software and edge-triggered ones.
        self.xtensa.xtensa_write_special(access, 226, 0x86)  # INTSET
        self.assertEqual(self.xtensa.xtensa_read_special(access, 226), 0x80)
        access.write("interrupt", 0x482)  # 1 level, 7 software, 10 edge
        self.xtensa.xtensa_write_special(access, 227, 0x482)  # INTCLEAR
        self.assertEqual(self.xtensa.xtensa_read_special(access, 226), 2)
        with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
            self.xtensa.xtensa_write_special(access, 235, 1)  # PRID
        with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
            self.xtensa.xtensa_read_special(access, 6)
        with self.assertRaises(self.xtensa.XtensaIllegalInstruction):
            # LITBASE: the ESP32 has no Extended L32R option.
            self.xtensa.xtensa_read_special(access, 5)
        self.assertEqual(self.xtensa.xtensa_read_user(access, 231), 0)

    def test_loop_back(self):
        access = self._access()
        access.write("lbeg", 0x100)
        access.write("lend", 0x110)
        access.write("lcount", 2)
        loop_back = self.xtensa.xtensa_loop_back
        self.assertEqual(loop_back(access, 0x110, 0x110, False, False), 0x100)
        self.assertEqual(access.read("lcount"), 1)
        # A branch to LEND, LOOP itself, and an exception handler don't loop.
        self.assertIsNone(loop_back(access, 0x110, 0x10D, False, False))
        self.assertIsNone(loop_back(access, 0x110, 0x110, True, False))
        self.assertIsNone(loop_back(access, 0x110, 0x110, False, True))
        access.write("lcount", 0)
        self.assertIsNone(loop_back(access, 0x110, 0x110, False, False))

    def test_registers_are_in_ghidra_language(self):
        import pypcode

        sleigh = set(pypcode.Context("Xtensa:LE:32:default").registers)
        for platform_def in (self.xtensa.XtensaESP32, self.xtensa.XtensaESP8266):
            for name in platform_def.option_registers:
                self.assertIn(self.xtensa.xtensa_sleigh_register(name), sleigh, name)


class XtensaAngrInstructionHookTests(unittest.TestCase):
    """An instruction hook runs before its instruction, which sees what the
    hook wrote, also when SmallWorld runs the instruction in Python."""

    def test_entry_sees_hook(self):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        # entry a1, 32
        emu.write_code(0x1000, bytes.fromhex("364100"))
        for name, value in (
            ("ps", 0),
            ("windowbase", 0),
            ("windowstart", 1),
            ("sp", 0x8800),
            ("pc", 0x1000),
        ):
            emu.write_register(name, value)

        def hook(emu):
            emu.write_register("sp", 0x9000)
            # PS.CALLINC = 1, as a call4 would leave it.
            emu.write_register("ps", 1 << 16)

        emu.hook_instruction(0x1000, hook)
        emu.add_exit_point(0x1003)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        self.assertEqual(emu.read_register("windowbase"), 1)
        self.assertEqual(emu.read_register("sp"), 0x9000 - 32)


class XtensaAngrConditionalMoveTests(unittest.TestCase):
    """A conditional move with a symbolic condition gives a symbolic result
    on angr, which follows no branch for it."""

    def test_symbolic_condition(self):
        import claripy

        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        # moveqz a2, a3, a4; movt a5, a6, b0; a4 and b0 are left symbolic.
        emu.write_code(0x1000, bytes.fromhex("402383" "0056d3"))
        for name, value in (("a2", 0x22), ("a3", 0x33), ("a5", 0x55), ("a6", 0x66)):
            emu.write_register(name, value)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1006)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        a4 = emu.read_register_symbolic("a4")
        b0 = emu.read_register_symbolic("b0")
        # A Boolean register holds 0 or 1.
        for result, moves, stays, moved, kept in (
            ("a2", a4 == 0, a4 != 0, 0x33, 0x22),
            ("a5", b0 == 1, b0 == 0, 0x66, 0x55),
        ):
            with self.subTest(result=result):
                value = emu.read_register_symbolic(result)
                self.assertTrue(value.symbolic)
                solver = claripy.Solver()
                self.assertEqual(
                    solver.eval(value, 2, extra_constraints=[moves]), (moved,)
                )
                self.assertEqual(
                    solver.eval(value, 2, extra_constraints=[stays]), (kept,)
                )


class XtensaGhidraSymbolicLoopTests(unittest.TestCase):
    """The symbolic Ghidra emulator closes zero-overhead loops, as the
    concrete one does, through the machine definition's before_instruction."""

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()

    def test_loop_runs_count_times(self):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        # movi a3, 0; movi a5, 5; loop a5, 1f; addi a3, a3, 1; 1: mov a2, a3
        code = bytes.fromhex("32a000" "52a005" "768502" "32c301" "302320")
        emu = emulators.GhidraSymbolicEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.write_register("pc", 0x1000)
        emu.write_register("ps", 0)
        emu.add_exit_point(0x1000 + len(code))
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        self.assertEqual(emu.read_register("a2"), 5)


class XtensaGhidraSymbolicWindowTests(unittest.TestCase):
    """The symbolic Ghidra emulator rotates register windows holding
    labelled values, moving them whole: expression and concrete bytes."""

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()

    def test_label_survives_spill_and_fill(self):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        # The outermost frame puts its caller's stack pointer 12 bytes below
        # its own, as spilling it needs, and call8s deep, which calls itself
        # 6 times: 7 frames, deep enough that the outermost frame is spilled
        # and, on the way back, filled.
        #     addi a3, a1, 64; addi a4, a1, -16; s32i a3, a4, 4
        #     movi a10, 6; call8 deep; movi a2, 0x55
        #     .align 4
        # deep:
        #     entry a1, 32; beqz a2, 1f; addi a10, a2, -1; call8 deep
        #     add a2, a2, a10
        # 1:  retw
        code = bytes.fromhex(
            "32c140"
            "42c1f0"
            "326401"
            "a2a006"
            "250100"
            "22a055"
            "f02000"
            "f02000"
            "f02000"
            "f02000"
            "3df0"
            "364100"
            "168200"
            "a2c2ff"
            "65ffff"
            "a02280"
            "900000"
        )
        emu = emulators.GhidraSymbolicEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.map_memory(0x8000, 0x8000)
        for name, value in (
            ("ps", 0),
            ("windowbase", 0),
            ("windowstart", 1),
            ("sp", 0xFF00),
            ("a6", 0x66),
            ("pc", 0x1000),
        ):
            emu.write_register(name, value)
        emu.write_register_label("a6", "secret")
        emu.add_exit_point(0x1012)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        self.assertEqual(emu.read_register("a2"), 0x55)
        self.assertEqual(emu.read_register("windowbase"), 0)
        self.assertIn("secret", emu.read_register_symbolic("a6").variables)
        raw = emu.read_register_raw("a6")
        self.assertTrue(raw.symbolic)
        self.assertEqual(raw.concrete, (0x66).to_bytes(4, "little"))


class XtensaGhidraSymbolicSelfReturnTests(unittest.TestCase):
    """The symbolic Ghidra emulator runs a retw that returns to an identical
    retw at the same address, rather than taking it as a halt."""

    @classmethod
    def setUpClass(cls):
        _ensure_pyghidra_started()

    def test_call8_directly_before_retw(self):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        #     movi a10, 3; call8 deep; movi a2, 0x55
        #     .align 4
        # deep:
        #     entry a1, 32; beqz a2, 1f; addi a10, a2, -1; call8 deep
        # 1:  retw
        code = bytes.fromhex(
            "a2a003"
            "e50000"
            "22a055"
            "f02000"
            "f02000"
            "00"
            "364100"
            "165200"
            "a2c2ff"
            "65ffff"
            "900000"
        )
        emu = emulators.GhidraSymbolicEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.map_memory(0x8000, 0x8000)
        for name, value in (
            ("ps", 0),
            ("windowbase", 0),
            ("windowstart", 1),
            ("sp", 0xFF00),
            ("pc", 0x1000),
        ):
            emu.write_register(name, value)
        emu.add_exit_point(0x1009)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        self.assertEqual(emu.read_register("pc"), 0x1009)
        self.assertEqual(emu.read_register("a2"), 0x55)
        self.assertEqual(emu.read_register("windowbase"), 0)


class XtensaLoopEndTests(unittest.TestCase):
    """A zero-overhead loop closes as its last instruction ends, so an
    emulator stopping at LEND, an exit point or the edge of a bound, stops
    only once the loop has run."""

    # movi a2, 0; movi a3, 5; loop a3, 1f; addi a2, a2, 1; addi a2, a2, 1; 1:
    CODE = bytes.fromhex("22a000" "32a005" "768305" "22c201" "22c201")

    def _run(self, emulator_class):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        emu = emulator_class(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, self.CODE)
        emu.write_register("pc", 0x1000)
        emu.write_register("ps", 0)
        # LEND is the end of the code, and of the bound.
        emu.add_bound(0x1000, 0x1000 + len(self.CODE))
        emu.add_exit_point(0x1100)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        self.assertEqual(emu.read_register("a2"), 10)
        self.assertEqual(emu.read_register("lcount"), 0)

    def test_angr(self):
        self._run(emulators.AngrEmulator)

    def test_ghidra(self):
        _ensure_pyghidra_started()
        self._run(emulators.GhidraEmulator)


class XtensaAngrFetchTests(unittest.TestCase):
    """angr reads the instructions it runs in Python as fetches, which memory
    read hooks don't see, as on Ghidra."""

    # movi a2, 7; wsr a2, sar; rsr a3, sar; nsau a4, a3; add a2, a3, a4
    CODE = bytes.fromhex("22a007" "200313" "300303" "40f340" "402380")

    def _run(self, start, end, hook):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, self.CODE)
        emu.write_register("pc", 0x1000)
        emu.hook_memory_read(start, end, hook)
        emu.add_exit_point(0x1000 + len(self.CODE))
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        return emu

    def test_read_hooks_miss_fetches(self):
        calls = []
        emu = self._run(
            0x1000, 0x1000 + len(self.CODE), lambda *args: calls.append(args)
        )
        self.assertEqual(calls, [])
        self.assertEqual(emu.read_register("a2"), 7 + 29)

    def test_read_hooks_cannot_change_decoding(self):
        # Zeros would decode as RSR of special register 0, LBEG.
        emu = self._run(0x1006, 0x1009, lambda emu, address, size, data: bytes(size))
        self.assertEqual(emu.read_register("a3"), 7)


class XtensaAngrL32rTests(unittest.TestCase):
    """L32R loads its literal on angr without the harness setting LITBASE,
    which the language reads on every core: PC-relative from reset, and from
    LITBASE once the harness enables Extended L32R where the core has it."""

    # A literal, then l32r a2 of it: the PC-relative literal 4 bytes before
    # the instruction's word, or, with Extended L32R, 4 bytes before LITBASE.
    CODE = bytes.fromhex("78563412" "21ffff")

    def _run(self, arch, litbase=None):
        platform = platforms.Platform(arch, platforms.Byteorder.LITTLE)
        emu = emulators.AngrEmulator(platform)
        emu.map_memory(0x1000, 0x2000)
        emu.write_code(0x1000, self.CODE)
        emu.write_memory(0x1FFC, (0xCAFEF00D).to_bytes(4, "little"))
        emu.write_register("pc", 0x1004)
        if litbase is not None:
            emu.write_register("litbase", litbase)
        emu.add_exit_point(0x1000 + len(self.CODE))
        emu.run()
        return emu.read_register("a2")

    def test_pc_relative_from_reset(self):
        for arch in (
            platforms.Architecture.XTENSA,
            platforms.Architecture.XTENSA_ESP8266,
            platforms.Architecture.XTENSA_ESP32,
        ):
            with self.subTest(arch=arch):
                self.assertEqual(self._run(arch), 0x12345678)

    def test_extended(self):
        self.assertEqual(
            self._run(platforms.Architecture.XTENSA_ESP8266, litbase=0x2001),
            0xCAFEF00D,
        )


class XtensaEntryTests(unittest.TestCase):
    """ENTRY sets the callee's as from the caller's as, and only a0-a3."""

    def _run(self, emulator_class, code):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        emu = emulator_class(platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        for name, value in (
            # PS.CALLINC = 1, as a call4 would leave it.
            ("ps", 1 << 16),
            ("windowbase", 0),
            ("windowstart", 1),
            ("sp", 0x8000),
            ("a2", 0x5000),
            ("pc", 0x1000),
        ):
            emu.write_register(name, value)
        emu.add_exit_point(0x1003)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        return emu

    def _check(self, emulator_class):
        # entry a2, 32
        emu = self._run(emulator_class, bytes.fromhex("364200"))
        self.assertEqual(emu.read_register("windowbase"), 1)
        self.assertEqual(emu.read_register("a2"), 0x5000 - 32)
        # entry a4, 32: no ENTRY sets a register above a3.
        with self.assertRaises(exceptions.EmulationExecInvalidFailure):
            self._run(emulator_class, bytes.fromhex("364400"))

    def test_angr(self):
        self._check(emulators.AngrEmulator)

    def test_ghidra(self):
        _ensure_pyghidra_started()
        self._check(emulators.GhidraEmulator)


class XtensaHarnessEntryTests(unittest.TestCase):
    """A harness can start at a windowed function's ENTRY with the CPU's
    defaults, on either engine: PS starts at 0, so ENTRY rotates by
    nothing."""

    def _run(self, emulator_class):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        # entry a1, 32; movi a2, 7
        code = bytes.fromhex("364100" "22a007")
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        cpu.pc.set(0x1000)
        cpu.sp.set(0x8000)
        emu = emulator_class(platform)
        emu.add_exit_point(0x1006)
        result = machine.emulate(emu).get_cpu()
        self.assertEqual(result.windowbase.get(), 0)
        self.assertEqual(result.sp.get(), 0x8000 - 32)
        self.assertEqual(result.a2.get(), 7)

    def test_angr(self):
        self._run(emulators.AngrEmulator)

    def test_ghidra(self):
        _ensure_pyghidra_started()
        self._run(emulators.GhidraEmulator)


class XtensaHighReturnAddressTests(unittest.TestCase):
    """A windowed call keeps bits 0-29 of its return address in the callee's
    a0, under the window increment in bits 30-31, and RETW takes bits 30-31
    back from its own address. The families load at 0x1000, so this runs at
    0x70001000, where bits 28, 29 and 30 are set; ESP32 IRAM, at 0x4008xxxx,
    has bit 30."""

    def _run(self, emulator_class):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        # call8 0x70001008; movi a2, 7; nop.n;
        # 0x70001008: entry a1, 32; mov a3, a0; retw
        code = bytes.fromhex("650000" "22a007" "3df0" "364100" "003020" "900000")
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x70001000))
        cpu.pc.set(0x70001000)
        cpu.sp.set(0x8000)
        emu = emulator_class(platform)
        emu.add_exit_point(0x70001006)
        result = machine.emulate(emu).get_cpu()
        # The callee's a3 is the caller's a11: the callee's a0, CALLINC 2
        # over the return address's bits 0-29.
        self.assertEqual(result.a11.get(), 0x80000000 | 0x30001003)
        # RETW returned to 0x70001003, which set a2.
        self.assertEqual(result.a2.get(), 7)
        self.assertEqual(result.windowbase.get(), 0)
        self.assertEqual(result.sp.get(), 0x8000)

    def test_angr(self):
        self._run(emulators.AngrEmulator)

    def test_ghidra(self):
        _ensure_pyghidra_started()
        self._run(emulators.GhidraEmulator)


class XtensaPatchedLanguageTests(unittest.TestCase):
    """Fixes to the Xtensa language that no conformance family reaches, on
    both engines."""

    def _run(self, emulator_class, code, start=0x1000, ps=0):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        cpu.pc.set(start)
        cpu.ps.set(ps)
        emu = emulator_class(platform)
        emu.add_exit_point(0x1000 + len(code))
        return machine.emulate(emu).get_cpu()

    def _call0_keeps_ps(self, emulator_class):
        # From 0x1001, past a padding byte, so its target is aligned:
        # call0 0x1004; rsr a2, ps
        code = bytes.fromhex("00" "050000" "20e603")
        result = self._run(emulator_class, code, start=0x1001, ps=0x20000)
        self.assertEqual(result.a0.get(), 0x1004)
        self.assertEqual(result.a2.get(), 0x20000)

    def _const_s_wraps_reserved_immediates(self, emulator_class):
        # const.s f1, 5; const.s f2, 14; const.s f3, 15;
        # rfr a2, f1; rfr a3, f2; rfr a4, f3
        code = bytes.fromhex("3015fa" "302efa" "303ffa" "4021fa" "4032fa" "4043fa")
        result = self._run(emulator_class, code)
        # As QEMU does: 1.0, 2.0 and 0.5, as for immediates 1, 2 and 3.
        self.assertEqual(result.a2.get(), 0x3F800000)
        self.assertEqual(result.a3.get(), 0x40000000)
        self.assertEqual(result.a4.get(), 0x3F000000)

    def test_angr_call0_keeps_ps(self):
        self._call0_keeps_ps(emulators.AngrEmulator)

    def test_ghidra_call0_keeps_ps(self):
        _ensure_pyghidra_started()
        self._call0_keeps_ps(emulators.GhidraEmulator)

    def test_angr_const_s_wraps_reserved_immediates(self):
        self._const_s_wraps_reserved_immediates(emulators.AngrEmulator)

    def test_ghidra_const_s_wraps_reserved_immediates(self):
        _ensure_pyghidra_started()
        self._const_s_wraps_reserved_immediates(emulators.GhidraEmulator)


class XtensaTrapTests(unittest.TestCase):
    """Instructions that trap, and one SmallWorld doesn't implement, fail
    with SmallWorld exceptions that tell them apart, on every engine."""

    ILL = bytes.fromhex("000000")
    ILL_N = bytes.fromhex("6df0")
    BREAK = bytes.fromhex("204100")  # break 1, 2
    BREAK_N = bytes.fromhex("2df1")  # break.n 1
    SYSCALL = bytes.fromhex("005000")
    WAITI = bytes.fromhex("007000")  # waiti 0
    RFE = bytes.fromhex("003000")
    # movi a2, 7, before and after the instruction: the one before must run
    # first, and the exit point comes after the one after.
    MOVI = bytes.fromhex("22a007")

    def _run(self, emulator_class, instruction):
        platform = platforms.Platform(
            platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
        )
        machine = state.Machine()
        cpu = state.cpus.CPU.for_platform(platform)
        machine.add(cpu)
        code = self.MOVI + instruction + self.MOVI
        machine.add(state.memory.code.Executable.from_bytes(code, address=0x1000))
        cpu.pc.set(0x1000)
        emu = emulator_class(platform)
        emu.add_exit_point(0x1000 + len(code))
        with self.assertRaises(exceptions.EmulationError) as raised:
            machine.emulate(emu)
        return raised.exception

    def _check(self, emulator_class, instruction, expected):
        error = self._run(emulator_class, instruction)
        self.assertIs(type(error), expected, error)
        self.assertEqual(error.pc, 0x1003)

    def _check_all(self, emulator_class, exceptions_raised):
        for instruction in (self.ILL, self.ILL_N):
            self._check(
                emulator_class, instruction, exceptions.EmulationExecInvalidFailure
            )
        for instruction in exceptions_raised:
            self._check(
                emulator_class, instruction, exceptions.EmulationExecExceptionFailure
            )
        self._check(
            emulator_class, self.RFE, exceptions.EmulationExecUnsupportedFailure
        )

    def test_ghidra(self):
        _ensure_pyghidra_started()
        self._check_all(
            emulators.GhidraEmulator,
            (self.BREAK, self.BREAK_N, self.SYSCALL, self.WAITI),
        )

    def test_ghidra_symbolic(self):
        _ensure_pyghidra_started()
        self._check_all(
            emulators.GhidraSymbolicEmulator,
            (self.BREAK, self.BREAK_N, self.SYSCALL, self.WAITI),
        )

    def test_angr(self):
        # SYSCALL goes to angr's syscall hooks, so isn't checked here.
        self._check_all(emulators.AngrEmulator, (self.BREAK, self.BREAK_N, self.WAITI))


class XtensaBigEndianAngrTests(unittest.TestCase):
    """angr decodes little-endian Xtensa instructions only, so on big-endian
    Xtensa it must leave every instruction to the language's p-code, and
    refuse those it runs itself."""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA, platforms.Byteorder.BIG
    )

    def _run(self, code):
        emu = emulators.AngrEmulator(self.platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        for i in range(16):
            emu.write_register(f"a{i}", 0x1000 * i + 0x34)
        emu.write_register("sar", 0x11)
        emu.write_register("pc", 0x1000)
        emu.add_exit_point(0x1000 + len(code))
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        return emu

    def test_core_instructions_are_not_fixed(self):
        # addi a5, a3, 1: op0 5 in little-endian's place would be CALL8
        emu = self._run(bytes.fromhex("253c01"))
        self.assertEqual(emu.read_register("a5"), 0x3035)
        self.assertEqual(emu.read_register("a8"), 0x8034)
        # addi a4, a3, 1: op0 4 in little-endian's place would be MAC16
        emu = self._run(bytes.fromhex("243c01"))
        self.assertEqual(emu.read_register("a4"), 0x3035)

    def test_special_registers_are_refused(self):
        # rsr a2, sar
        with self.assertRaises(exceptions.EmulationError) as raised:
            self._run(bytes.fromhex("020330"))
        self.assertIn("big-endian", str(raised.exception))


class XtensaAngrFunctionHookTests(unittest.TestCase):
    """angr runs a function hook instead of the function's code, so none of
    the Xtensa fixes for that code may run after the hook."""

    platform = platforms.Platform(
        platforms.Architecture.XTENSA_ESP32, platforms.Byteorder.LITTLE
    )

    def _run(self, code, exit_point, hook):
        emu = emulators.AngrEmulator(self.platform)
        emu.map_memory(0x1000, 0x1000)
        emu.write_code(0x1000, code)
        emu.map_memory(0x8000, 0x1000)
        emu.write_register("sp", 0x8800)
        emu.write_register("ps", 0)
        emu.write_register("windowbase", 0)
        emu.write_register("windowstart", 1)
        emu.write_register("sar", 0x11)
        emu.write_register("a2", 0)
        emu.write_register("pc", 0x1000)
        emu.hook_function(0x100C, hook)
        emu.add_exit_point(exit_point)
        try:
            emu.run()
        except exceptions.EmulationStop:
            pass
        return emu

    def test_hook_over_special_register_read(self):
        # movi a3, 5; call0 f; add a2, a2, a3; nop
        # f: rsr a3, sar; ret
        code = bytes.fromhex("32a005" "850000" "302280" "f02000" "300303" "800000")
        emu = self._run(code, 0x1009, lambda e: e.write_register("a2", 42))
        self.assertEqual(emu.read_register("a3"), 5)
        self.assertEqual(emu.read_register("a2"), 47)

    def test_hook_over_entry(self):
        # call0 g; movi a2, 7; nop; nop
        # g: entry a1, 32; retw
        code = bytes.fromhex("850000" "22a007" "f02000" "f02000" "364100" "900000")
        emu = self._run(code, 0x1006, lambda e: None)
        self.assertEqual(emu.read_register("a2"), 7)
        self.assertEqual(emu.read_register("sp"), 0x8800)
        self.assertEqual(emu.read_register("windowbase"), 0)
        self.assertEqual(emu.read_register("windowstart"), 1)


class XtensaAngrLanguageTests(unittest.TestCase):
    """angr warns when pypcode's Xtensa language lacks SmallWorld's fixes,
    which nix/patches/pypcode-xtensa.patch makes."""

    def test_unpatched_language_warns(self):
        from smallworld.emulators.angr.machdefs import xtensa

        language = "Xtensa:LE:32:default"
        # An instruction no Xtensa language decodes stands in for one the
        # patch adds.
        probes = {language: bytes.fromhex("ffffff")}
        xtensa._check_language.cache_clear()
        try:
            with mock.patch.object(xtensa, "_PATCHED_PROBES", probes):
                with self.assertLogs(xtensa.logger, "WARNING") as logs:
                    xtensa._check_language(language)
        finally:
            xtensa._check_language.cache_clear()
        self.assertIn("unpatched", logs.output[0])


class XtensaSupportMatrixTests(unittest.TestCase):
    """docs/concepts/platforms/xtensa_options.csv says what the xtensa_isa
    integration families measure, and they measure every option of the
    processor models SmallWorld claims."""

    def setUp(self):
        from harness.scenarios import xtensa_isa

        from smallworld.platforms.defs import xtensa

        self.families = xtensa_isa
        self.xtensa = xtensa
        self.models = {
            "ESP8266": frozenset(o.value for o in xtensa.ESP8266_OPTIONS),
            "ESP32": frozenset(o.value for o in xtensa.ESP32_OPTIONS),
        }

    def test_docs_match_families(self):
        rows = self.families.support_matrix(
            [option.value for option in self.xtensa.XtensaOption],
            frozenset(option.value for option in self.xtensa.XTENSA_USER_OPTIONS),
            self.models,
        )
        path = (
            pathlib.Path(__file__).parent.parent
            / "docs/concepts/platforms/xtensa_options.csv"
        )
        documented = [
            [cell.strip() for cell in line.split(",")]
            for line in path.read_text().splitlines()
        ]
        self.assertEqual(documented, rows)

    def test_families_run_where_their_options_are(self):
        arch_models = {"esp8266": "ESP8266", "esp32": "ESP32"}
        for name, family in self.families.FAMILIES.items():
            for arch in family.archs:
                missing = set(family.options) - self.models[arch_models[arch]]
                self.assertEqual(missing, set(), f"{name} on {arch}")

    def test_every_option_is_measured(self):
        measured = {o for f in self.families.FAMILIES.values() for o in f.options}
        for model, options in self.models.items():
            unmeasured = options - measured - set(self.families.UNTESTED)
            self.assertEqual(unmeasured, set(), model)


if __name__ == "__main__":
    unittest.main()
