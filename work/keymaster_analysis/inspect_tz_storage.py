#!/usr/bin/env python3
"""Reproduce the bounded ZF10 .52 tz storage-dispatch trace.

This disassembles hash-pinned firmware without executing it. Export names bind
entry points; they are not treated as proof of media semantics or persistence.
Requires Python 3 and Capstone 5 for AArch64.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN


HERE = Path(__file__).resolve().parent
EXPECTED_SIZE = 0x3C1000
EXPECTED_SHA256 = "91e75e027337c265aab31814a7333faa6f30f76181ea8e476bc6dd927cb3884e"
CMNLIB_BASE = 0xD860F000
CMNLIB_DYNAMIC_VA = 0xD8698000
SERVICE_VA = 0xD8695900

REGIONS = {
    "qsee_stor_device_init": (0xD863A034, 0x30),
    "qsee_stor_read_sectors": (0xD863A178, 0x44),
    "qsee_stor_write_sectors": (0xD863A1BC, 0x44),
    "qsee_rpmbw_init": (0xD86411AC, 0x3C),
    "qsee_rpmbw_read_sectors": (0xD86412EC, 0x48),
    "qsee_rpmbw_write_sectors": (0xD8641334, 0x48),
    "secure_service_entry": (SERVICE_VA, 0xB0),
}

EXPECTED_EXPORTS = {
    "qsee_stor_device_init": (0xD863A034, 0x30),
    "qsee_stor_open_partition": (0xD863A064, 0x40),
    "qsee_stor_add_partition": (0xD863A13C, 0x3C),
    "qsee_stor_read_sectors": (0xD863A178, 0x44),
    "qsee_stor_write_sectors": (0xD863A1BC, 0x44),
    "qsee_rpmbw_init": (0xD86411AC, 0x3C),
    "qsee_rpmbw_open_partition": (0xD86411E8, 0x44),
    "qsee_rpmbw_add_partition": (0xD86412AC, 0x40),
    "qsee_rpmbw_read_sectors": (0xD86412EC, 0x48),
    "qsee_rpmbw_write_sectors": (0xD8641334, 0x48),
}

# Address-independent offsets within each REGIONS entry. Instructions not in
# this list are still printed in full; selected edges are asserted here.
EXPECTED_INSNS = {
    "qsee_stor_device_init": {
        0x04: ("cbz", "x2, #0xd863a058"),
        0x08: ("cmp", "w0, #3"),
        0x10: ("b", "#0xd86411ac"),
        0x24: ("mov", "w0, #-2"),
    },
    "qsee_stor_read_sectors": {
        0x0C: ("ldr", "w8, [x0]"),
        0x28: ("sub", "w8, w8, #0x10"),
        0x2C: ("cmp", "w8, #0x7e"),
        0x30: ("b.hi", "#0xd863a1b4"),
        0x34: ("b", "#0xd86412ec"),
        0x3C: ("b", "#0xd863babc"),
    },
    "qsee_stor_write_sectors": {
        0x0C: ("ldr", "w8, [x0]"),
        0x28: ("sub", "w8, w8, #0x10"),
        0x2C: ("cmp", "w8, #0x7e"),
        0x30: ("b.hi", "#0xd863a1f8"),
        0x34: ("b", "#0xd8641334"),
        0x3C: ("b", "#0xd863bbf8"),
    },
    "qsee_rpmbw_init": {
        0x04: ("cbz", "x2, #0xd86411dc"),
        0x10: ("mov", "w0, #-0x23"),
        0x28: ("b", "#0xd8695900"),
        0x30: ("mov", "w0, #-2"),
    },
    "qsee_rpmbw_read_sectors": {
        0x04: ("cbz", "x0, #0xd8641328"),
        0x08: ("cbz", "x3, #0xd8641328"),
        0x0C: ("mov", "w8, #-0x28"),
        0x34: ("b", "#0xd8695900"),
        0x3C: ("mov", "w0, #-2"),
    },
    "qsee_rpmbw_write_sectors": {
        0x04: ("cbz", "x0, #0xd8641370"),
        0x08: ("cbz", "x3, #0xd8641370"),
        0x0C: ("mov", "w8, #-0x29"),
        0x34: ("b", "#0xd8695900"),
        0x3C: ("mov", "w0, #-2"),
    },
    "secure_service_entry": {
        0x60: ("svc", "#0x1400"),
        0xAC: ("retab", ""),
    },
}


class ElfImage:
    def __init__(self, data: bytes) -> None:
        if data[:4] != b"\x7fELF":
            raise ValueError("expected an ELF image")
        self.data = data
        program_offset = struct.unpack_from("<Q", data, 0x20)[0]
        entry_size, entry_count = struct.unpack_from("<HH", data, 0x36)
        self.loads = []
        for index in range(entry_count):
            fields = struct.unpack_from(
                "<IIQQQQQQ", data, program_offset + index * entry_size
            )
            if fields[0] == 1 and fields[5]:
                self.loads.append(fields)

    def file_offset(self, va: int, size: int = 1) -> int:
        for fields in self.loads:
            _, _, offset, start, _, file_size, _, _ = fields
            if start <= va and va + size <= start + file_size:
                return offset + va - start
        raise ValueError(f"unmapped VA range {va:#x}+{size:#x}")

    def bytes(self, va: int, size: int) -> bytes:
        offset = self.file_offset(va, size)
        return self.data[offset:offset + size]


def cmnlib_exports(image: ElfImage) -> dict[str, tuple[int, int]]:
    dynamic = {}
    for offset in range(0, 0x100, 16):
        tag, value = struct.unpack("<qQ", image.bytes(CMNLIB_DYNAMIC_VA + offset, 16))
        if tag == 0:
            break
        dynamic[tag] = value
    expected_tags = {4: 0x8B2F8, 5: 0x8ED80, 6: 0x8C1A0, 10: 0x26BB, 11: 0x18}
    for tag, expected in expected_tags.items():
        if dynamic.get(tag) != expected:
            raise ValueError(
                f"unexpected dynamic tag {tag:#x}: {dynamic.get(tag)!r} != {expected:#x}"
            )

    _, symbol_count = struct.unpack("<II", image.bytes(CMNLIB_BASE + dynamic[4], 8))
    if symbol_count != 468:
        raise ValueError(f"unexpected dynamic symbol count: {symbol_count}")
    symbols = {}
    for index in range(symbol_count):
        raw = image.bytes(CMNLIB_BASE + dynamic[6] + index * dynamic[11], 24)
        name_offset, _, _, section, value, size = struct.unpack("<IBBHQQ", raw)
        if not section or not value or name_offset >= dynamic[10]:
            continue
        string_va = CMNLIB_BASE + dynamic[5] + name_offset
        start = image.file_offset(string_va)
        end = image.data.find(b"\0", start, start + dynamic[10] - name_offset)
        if end < 0:
            raise ValueError(f"unterminated dynamic symbol {index}")
        name = image.data[start:end].decode("ascii", "strict")
        if name in EXPECTED_EXPORTS:
            symbols[name] = (CMNLIB_BASE + value, size)
    if symbols != EXPECTED_EXPORTS:
        raise ValueError(f"selected export mismatch: {symbols!r}")
    return symbols


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image", type=Path, nargs="?", default=HERE.parent / "raw" / "zf10_52_tz.img"
    )
    args = parser.parse_args()
    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected size/SHA-256: {len(data):#x}/{digest}")
    image = ElfImage(data)
    exports = cmnlib_exports(image)
    print(f"sha256={digest} size={len(data):#x}")
    print(f"cmnlib_base={CMNLIB_BASE:#x} dynamic_va={CMNLIB_DYNAMIC_VA:#x}")
    for name in sorted(exports):
        va, size = exports[name]
        print(
            f"export={name} va={va:#x} size={size:#x} "
            f"file_offset={image.file_offset(va, size):#x}"
        )

    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    assertion_count = 0
    for name, (start, size) in REGIONS.items():
        raw = image.bytes(start, size)
        instructions = list(decoder.disasm(raw, start))
        if [insn.address for insn in instructions] != list(range(start, start + size, 4)):
            raise SystemExit(f"incomplete disassembly for {name}")
        print(
            f"\nregion={name} va={start:#x}..{start + size - 1:#x} "
            f"file_offset={image.file_offset(start, size):#x}"
        )
        for insn in instructions:
            print((f"{insn.address:012x}: {insn.bytes.hex():8s} "
                   f"{insn.mnemonic:8s} {insn.op_str}").rstrip())
        for delta, (mnemonic, operands) in EXPECTED_INSNS[name].items():
            insn = next(insn for insn in instructions if insn.address == start + delta)
            if (insn.mnemonic, insn.op_str) != (mnemonic, operands):
                raise SystemExit(
                    f"instruction mismatch at {insn.address:#x}: "
                    f"{insn.mnemonic} {insn.op_str}"
                )
            assertion_count += 1

    print(f"\nPASS: {len(exports)} selected exports and {assertion_count} instruction assertions")
    print("OBSERVED: type 3 selects qsee_rpmbw_init; read/write dispatch on the returned handle.")
    print("OBSERVED: handle first word 0x10..0x8e selects qsee_rpmbw_{read,write}_sectors.")
    print("OBSERVED: those wrappers reach SVC #0x1400 at 0xd8695960 with IDs -0x23/-0x28/-0x29.")
    print("UNRESOLVED: service-side handle initialization, media implementation, persistence, MAC/counters, replay, atomicity, and rollback.")


if __name__ == "__main__":
    main()
