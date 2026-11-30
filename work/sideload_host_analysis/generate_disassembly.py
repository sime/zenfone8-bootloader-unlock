#!/usr/bin/env python3
"""Generate bounded, text-only Capstone evidence for the analyzed shipped ranges."""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

import capstone
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

EXPECTED = {
    "recovery": "487ee127f4d939eb43cb4e6fc249c0fc6943f70fc0ae9c4738eb6a6b553de7da",
    "minadbd": "ef774bc704808bba58bc1098c23badc8ca1e630d4def3f83210997e22d10e0ea",
    "libfusesideload": "8db54a660c27ba54a7e43a9b0c00dd91ca1df0883be4cd93bc5d4b9f95935683",
}

RANGES = {
    "recovery": [
        ("verify_file: complete function", 0x1CED5C, 0x1CFC6C),
        ("48-byte callback emplacement: hash function/context pair at object +8", 0x1CFC6C, 0x1CFCC4),
    ],
    "minadbd": [
        ("RunAdbFuseSideload: argument count and first numeric conversion", 0x11408, 0x11534),
        ("RunAdbFuseSideload: file-size/block-size gates and run_fuse_sideload call", 0x115B8, 0x116D4),
        ("FuseAdbDataProvider::ReadBlockAlignedData: selected function range", 0x12448, 0x12508),
        ("checked exact-read loop including logging/error blocks", 0x1251C, 0x128C8),
    ],
    "libfusesideload": [
        ("run_fuse_sideload: entry, block-size gates, narrowing, count gate", 0x6238, 0x6304),
        ("run_fuse_sideload: selected rejection and cleanup blocks", 0x6B54, 0x6C00),
        ("handle_read: package-file request slicing", 0x6534, 0x65E8),
        ("handle_read: selected success/error reply blocks", 0x6A80, 0x6B18),
        ("fetch_block: complete function", 0x6D10, 0x6FA8),
    ],
}


class Elf64:
    """Minimal read-only ELF64 little-endian file mapping for PT_LOAD contents."""

    def __init__(self, path: Path):
        self.data = path.read_bytes()
        if self.data[:6] != b"\x7fELF\x02\x01":
            raise ValueError(f"{path}: expected ELF64 little-endian input")
        phoff = struct.unpack_from("<Q", self.data, 0x20)[0]
        phentsize, phnum = struct.unpack_from("<HH", self.data, 0x36)
        if phentsize < 56:
            raise ValueError(f"{path}: invalid program-header size")
        self.loads = []
        for index in range(phnum):
            at = phoff + index * phentsize
            p_type, _flags, offset, vaddr, _paddr, filesz, _memsz, _align = \
                struct.unpack_from("<IIQQQQQQ", self.data, at)
            if p_type == 1:
                self.loads.append((vaddr, vaddr + filesz, offset))

    def block(self, start: int, end: int) -> bytes:
        matches = [(lo, hi, off) for lo, hi, off in self.loads if lo <= start and end <= hi]
        if len(matches) != 1:
            raise ValueError(f"range [{start:#x},{end:#x}) is not in exactly one file-backed PT_LOAD")
        lo, _hi, off = matches[0]
        return self.data[off + start - lo:off + end - lo]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("recovery", type=Path)
    ap.add_argument("minadbd", type=Path)
    ap.add_argument("libfusesideload", type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    paths = {name: getattr(args, name) for name in EXPECTED}
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)

    lines = [
        "ZF10 .52 sideload host analysis — bounded disassembly evidence",
        "================================================================",
        "",
        "All addresses below are ELF virtual addresses; they are not File Offsets.",
        "The earlier Ghidra recovery/minadbd address convention adds 0x100000.",
        "Ranges marked selected are not represented as complete functions or CFG coverage.",
        "Machine-code byte strings and recovered binary payloads are intentionally omitted.",
        "Instructions are direct Capstone decoding of the hash-verified shipped artifacts.",
        f"Capstone version: {capstone.__version__}",
        "",
    ]
    for name in ("recovery", "minadbd", "libfusesideload"):
        elf = Elf64(paths[name])
        actual = hashlib.sha256(elf.data).hexdigest()
        if actual != EXPECTED[name]:
            raise ValueError(f"unexpected {name} SHA256 {actual}")
        lines.extend([
            f"TARGET {name}: {paths[name]}",
            f"SHA256 {actual}",
            "",
        ])
        for label, start, end in RANGES[name]:
            code = elf.block(start, end)
            decoded = list(md.disasm(code, start))
            consumed = sum(insn.size for insn in decoded)
            if consumed != len(code) or not decoded or decoded[-1].address + decoded[-1].size != end:
                raise ValueError(f"incomplete disassembly for {name} [{start:#x},{end:#x})")
            lines.extend([
                f"RANGE {label}",
                f"ELF_VA [{start:#x},{end:#x}) instructions={len(decoded)}",
                "address    mnemonic  operands",
            ])
            for insn in decoded:
                line = f"{insn.address:08x}  {insn.mnemonic:9} {insn.op_str}"
                lines.append(line.rstrip())
            lines.append("")
    args.output.write_text("\n".join(lines).rstrip() + "\n")


if __name__ == "__main__":
    main()
