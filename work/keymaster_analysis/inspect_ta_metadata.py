#!/usr/bin/env python3
"""Reproduce ZF10 .52 keymaster command tables and selected import bindings.

The image is only parsed and disassembled. Analysis addresses are linked virtual
addresses plus 0x100000; file offsets come directly from PT_LOAD entries.
Requires Python 3 and Capstone 5 for AArch64.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

EXPECTED_SHA256 = "11273404d1eee4a9193674ebc79991318bc576e9950a5986887184cf4d4eccc7"
ANALYSIS_BASE = 0x100000

# call address -> why that import matters to this analysis
SELECTED_IMPORTS = {
    0x1002D0: "shared-buffer helper",
    0x1002E0: "shared-buffer helper",
    0x1002F0: "shared-buffer helper",
    0x100300: "shared-buffer helper",
    0x100310: "software-fuse query",
    0x1003C0: "RPMB sector read",
    0x1003D0: "RPMB sector write",
    0x1003F0: "secure-state query",
    0x100400: "RPMB-enablement query",
    0x100410: "storage-device initialization",
    0x100420: "storage-partition open",
    0x100430: "storage-partition add",
}


class ElfImage:
    def __init__(self, data: bytes):
        self.data = data
        header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
        if header[0][:4] != b"\x7fELF" or header[2] != 183:
            raise ValueError("expected an AArch64 ELF")
        self.phoff, self.phentsize, self.phnum = header[5], header[9], header[10]
        self.loads = []
        self.dynamic = None
        for index in range(self.phnum):
            entry = struct.unpack_from(
                "<IIQQQQQQ", data, self.phoff + index * self.phentsize)
            if entry[0] == 1:
                self.loads.append(entry)
            elif entry[0] == 2:
                self.dynamic = entry
        if not self.loads or self.dynamic is None:
            raise ValueError("expected PT_LOAD and PT_DYNAMIC entries")

    def file_offset(self, linked_va: int, size: int = 1) -> int:
        for entry in self.loads:
            _, _, offset, va, _, file_size, _, _ = entry
            if va <= linked_va and linked_va + size <= va + file_size:
                return offset + linked_va - va
        raise ValueError(f"unmapped linked VA range {linked_va:#x}+{size:#x}")

    def bytes(self, linked_va: int, size: int) -> bytes:
        offset = self.file_offset(linked_va, size)
        return self.data[offset:offset + size]

    def cstring(self, linked_va: int) -> str:
        offset = self.file_offset(linked_va)
        end = self.data.index(0, offset)
        return self.data[offset:end].decode("ascii", "strict")

    def dynamic_tags(self) -> dict[int, int]:
        tags = {}
        offset = self.dynamic[2]
        for position in range(offset, offset + self.dynamic[5], 16):
            tag, value = struct.unpack_from("<qQ", self.data, position)
            if tag == 0:
                break
            tags[tag] = value
        return tags


def name_mapping(image: ElfImage, command: int, table: int, base_command: int,
                 dispatch: int, width: int) -> None:
    """Decode one command-name jump-table entry and its target's string."""
    index = command - base_command
    linked_table = table - ANALYSIS_BASE
    entry = int.from_bytes(image.bytes(linked_table + width * index, width), "little")
    target = dispatch + entry * 4
    code = image.bytes(target - ANALYSIS_BASE, 20)
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    instructions = list(md.disasm(code, target))
    string_va = None
    for insn in instructions:
        if insn.mnemonic == "adrp" and insn.op_str.startswith("x19,"):
            string_va = int(insn.op_str.rsplit("#", 1)[1], 0)
        elif (insn.mnemonic == "add" and insn.op_str.startswith("x19, x19,")
              and string_va is not None):
            string_va += int(insn.op_str.rsplit("#", 1)[1], 0)
    if string_va is None:
        raise ValueError(f"name target {target:#x} did not construct a string address")
    name = image.cstring(string_va - ANALYSIS_BASE)
    print(f"command_name={command:#x} table={table:#x} index={index} "
          f"entry={entry:#x} target={target:#x} string_va={string_va:#x} name={name}")


def selected_imports(image: ElfImage) -> None:
    tags = image.dynamic_tags()
    required = {2, 4, 5, 6, 10, 11, 23}
    if not required.issubset(tags):
        raise ValueError("dynamic table lacks hash/string/symbol/relocation tags")
    strtab, symtab, jmprel, pltrelsz = tags[5], tags[6], tags[23], tags[2]
    if tags[11] != 24:
        raise ValueError("unexpected Elf64_Sym size")

    imports = {}
    for index in range(pltrelsz // 24):
        offset, info, addend = struct.unpack_from(
            "<QQq", image.data, image.file_offset(jmprel) + 24 * index)
        symbol_index = info >> 32
        symbol_offset = image.file_offset(symtab) + symbol_index * tags[11]
        name_offset = struct.unpack_from("<I", image.data, symbol_offset)[0]
        name = image.cstring(strtab + name_offset)
        imports[offset + ANALYSIS_BASE] = (index, info & 0xFFFFFFFF, addend, name)

    needed_name = image.cstring(strtab + tags[1])
    print(f"dt_needed={needed_name}")
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    for call, purpose in SELECTED_IMPORTS.items():
        code = image.bytes(call - ANALYSIS_BASE, 16)
        instructions = list(md.disasm(code, call))
        if (len(instructions) != 4 or instructions[0].mnemonic != "adrp"
                or instructions[1].mnemonic != "ldr"
                or instructions[3].mnemonic != "br"):
            raise ValueError(f"unexpected PLT layout at {call:#x}")
        adrp, load = instructions[:2]
        page = next(op.imm for op in adrp.operands if op.type == ARM64_OP_IMM)
        memory = next(op for op in load.operands if op.type == ARM64_OP_MEM)
        got = page + memory.mem.disp
        index, relocation_type, addend, name = imports[got]
        print(f"plt={call:#x} got={got:#x} symbol={name} "
              f"relocation_index={index} type={relocation_type} addend={addend} "
              f"purpose={purpose}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected SHA-256: {digest}")
    image = ElfImage(data)
    print(f"sha256={digest} size={len(data):#x} analysis_base={ANALYSIS_BASE:#x}")

    for command, entry_va, expected_handler in (
        (0x202, 0x15B720, 0x11A8D4),
        (0x203, 0x15B730, 0x11ABE4),
    ):
        actual_command, flags, linked_handler = struct.unpack(
            "<IIQ", image.bytes(entry_va - ANALYSIS_BASE, 16))
        handler = linked_handler + ANALYSIS_BASE
        if actual_command != command or handler != expected_handler:
            raise ValueError(f"unexpected command table contents at {entry_va:#x}")
        print(f"command_table_entry={entry_va:#x} command={actual_command:#x} "
              f"flags={flags:#x} handler={handler:#x}")

    for command in (0x202, 0x203, 0x208):
        name_mapping(image, command, 0x14C8F6, 0x200, 0x10D0B8, 1)
    for command in (0x2202, 0x2203):
        name_mapping(image, command, 0x14C986, 0x2200, 0x10D3FC, 2)
    selected_imports(image)


if __name__ == "__main__":
    main()
