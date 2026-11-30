#!/usr/bin/env python3
"""Recompute and cross-check the ZF10 .52 ABL command-matrix evidence.

This validates the mechanical CFG inventory and the Markdown command/handler
mapping. It does not turn the bounded CFG into a proof of callee behavior or
persistent device effects; those boundaries are documented in the report.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM

from abl_command_matrix import (
    ROOT, TABLE, TEXT_HI, compact, entries, recover_cfg,
)

RAW_JSON = ROOT / "abl_command_matrix_raw.json"
REPORT = ROOT / "ABL_COMMAND_MATRIX.md"
EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"


def main() -> None:
    image = (ROOT / "raw" / "zf10_52_linuxloader.efi").read_bytes()
    raw = json.loads(RAW_JSON.read_text())
    report = REPORT.read_text()
    digest = hashlib.sha256(image).hexdigest()
    assert digest == EXPECTED_SHA256 == raw["sha256"]
    assert len(image) == raw["size"]
    assert raw["subject"] == "work/raw/zf10_52_linuxloader.efi"
    assert raw["table"] == TABLE

    rows = raw["entries"]
    assert len(rows) == 100
    assert [row["index"] for row in rows] == list(range(100))
    assert len({row["name"] for row in rows}) == 100
    table_entries = list(entries(image))
    higher_entries = sorted({handler for _, _, handler in table_entries})
    shared_handlers: dict[int, list[int]] = {}
    for address in higher_entries:
        indices = [index for index, _, handler in table_entries if handler == address]
        if len(indices) > 1:
            shared_handlers[address] = indices
    assert shared_handlers == {0xA7B00: [70, 71]}

    for row, (index, name, handler) in zip(rows, table_entries):
        assert row["index"] == index and row["name"] == name and row["entry"] == handler
        next_entries = [address for address in higher_entries if address > handler]
        upper = next_entries[0] if next_entries else TEXT_HI
        recomputed = {"index": index, "name": name, **compact(recover_cfg(image, handler, upper))}
        assert row == recomputed, f"raw CFG mismatch at command {index}: {name}"
        assert not row["data_suspects"], f"undecoded reachable data at command {index}"
        assert not row["external_conditional_branches"], (
            f"conditional edge outside bounded CFG at command {index}"
        )

    markdown_rows = re.findall(r"^\| (\d+) \| `([^`]+)` / `0x([0-9a-f]+)` \|", report, re.MULTILINE)
    assert len(markdown_rows) == 100, f"expected 100 Markdown command rows, got {len(markdown_rows)}"
    assert [int(row[0]) for row in markdown_rows] == list(range(100))
    for raw_row, markdown_row in zip(rows, markdown_rows):
        index, name, handler = markdown_row
        assert int(index) == raw_row["index"]
        assert name == raw_row["name"]
        assert int(handler, 16) == raw_row["entry"]

    # Validate the one outlined gate forwarder used by the semantic gate model.
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    thunk = list(md.disasm(image[0xAC048:0xAC058], 0xAC048))
    assert [item.mnemonic for item in thunk] == ["adrp", "ldr", "str", "b"]
    assert thunk[-1].operands[0].type == ARM64_OP_IMM
    assert thunk[-1].operands[0].imm == 0x137D0

    def instruction(address: int):
        decoded = list(md.disasm(image[address:address + 4], address, count=1))
        assert len(decoded) == 1 and decoded[0].address == address and decoded[0].size == 4
        return decoded[0]

    def expect(address: int, mnemonic: str, operands: str) -> None:
        item = instruction(address)
        assert item.mnemonic == mnemonic, (hex(address), item.mnemonic, mnemonic)
        assert item.op_str.replace(" ", "") == operands.replace(" ", ""), (
            hex(address), item.op_str, operands
        )

    # Byte-check security-relevant field claims made by the semantic matrix.
    # All offsets below are relative to mirror base 0x2b3130, not page 0x2b3000.
    for address, mnemonic, operands in [
        (0x18C00, "strb", "w8, [x1, #0x90]"),
        (0x1AF40, "strb", "w8, [x1, #0xd72]"),
        (0x1B0B0, "strb", "w8, [x1, #0xd73]"),
        (0x1B220, "strb", "w8, [x1, #0xde0]"),
        (0x1BA64, "mov", "w0, #1"),
        (0x1BA68, "str", "w0, [x1, #0xd78]"),
        (0x1C1FC, "str", "w8, [x1, #0xd8c]"),
        (0x1C37C, "str", "w8, [x1, #0xd90]"),
        (0x1BD7C, "str", "w8, [x1, #0xd84]"),
        (0x1BBFC, "str", "w8, [x1, #0xd7c]"),
        (0x1C07C, "str", "w8, [x1, #0xd88]"),
        (0x1BEFC, "str", "w8, [x1, #0xd80]"),
        (0x1CE4C, "strb", "w8, [x1, #0xe7f]"),
        (0x1CFDC, "strb", "w8, [x1, #0xec4]"),
        (0xA7FAC, "strb", "w10, [x9, #0xed8]"),
        (0xA9BDC, "mov", "w0, #2"),
        (0xA9BE0, "mov", "x1, xzr"),
        (0xA9BE4, "bl", "#0x1d8e0"),
        (0x1DAD4, "ldr", "w9, [sp, #0x4c]"),
        (0x1DAD8, "adrp", "x1, #0x2b3000"),
        (0x1DADC, "add", "x1, x1, #0x130"),
        (0x1DAE0, "add", "x9, x1, x9, lsl #3"),
        (0x1DAE4, "str", "x8, [x9, #0x898]"),
        (0xA9C94, "mov", "w0, #1"),
        (0xA9C98, "bl", "#0x1ce20"),
        (0xA9C9C, "mov", "w0, #0x55"),
        (0xA9D08, "mov", "w0, wzr"),
        (0xA9D0C, "bl", "#0x1ce20"),
        (0xA9D10, "mov", "w0, #0xaa"),
        (0x35B74, "adrp", "x9, #0x2b4000"),
        (0x35B78, "mov", "w8, #1"),
        (0x35B7C, "strb", "w8, [x9, #0xa3a]"),
        (0xA7998, "mov", "w0, wzr"),
        (0xA799C, "bl", "#0xac5f8"),
        (0xA79A0, "mov", "w0, #1"),
        (0xA79A4, "bl", "#0xac5f8"),
        (0xAC5F8, "mov", "w1, wzr"),
        (0xAC5FC, "b", "#0x18d30"),
        (0x18DEC, "bl", "#0x13a20"),
        (0x19CE4, "str", "w8, [x1, #0xd08]"),
        (0x250E0, "mov", "w8, #3"),
        (0x250E4, "strb", "w8, [x9, #0x7b]"),
        (0x2529C, "mov", "w0, #1"),
        (0x252A0, "bl", "#0x1b3a0"),
        (0x258E0, "mov", "w8, wzr"),
        (0x258E4, "strb", "w8, [x9, #0x7b]"),
        (0x25A9C, "mov", "w0, wzr"),
        (0x25AA0, "bl", "#0x1b3a0"),
        (0x1B3CC, "strb", "w8, [x1, #0xd74]"),
        (0x1B3D0, "mov", "w0, #1"),
        (0x1B3D8, "bl", "#0x12480"),
        (0x4AB5C, "bl", "#0x18830"),
        (0x4AB64, "bl", "#0x18880"),
        (0x4AB74, "ldr", "x9, [x8, #0x10]"),
        (0x4AB7C, "blr", "x9"),
        (0xA9F74, "mov", "w0, #2"),
        (0xA9F78, "bl", "#0x493a0"),
        (0xA8190, "str", "x30, [sp, #0xd0]"),
        (0xA81A4, "str", "x8, [sp, #0xc8]"),
        (0x26A0, "ldrb", "w9, [x20, x8]"),
        (0x26A8, "strh", "w9, [x19, x8, lsl #1]"),
        (0x26B4, "strh", "wzr, [x19, x8, lsl #1]"),
        (0xA7398, "bl", "#0xacb4c"),
        (0xACB54, "b", "#0x4f990"),
        (0x4FCC4, "mov", "w2, #0x440"),
        (0x4FCC8, "bl", "#0x13410"),
        (0xACB14, "mov", "w0, wzr"),
        (0xACB18, "b", "#0x493a0"),
        (0xAC364, "mov", "w0, #1"),
        (0xAC36C, "b", "#0x493a0"),
        (0x18E14, "cset", "w0, eq"),
        (0x18E18, "bl", "#0x19070"),
        (0x18E38, "cset", "w0, eq"),
        (0x18E3C, "bl", "#0x191e0"),
        (0x19018, "bl", "#0x13410"),
        (0xAC66C, "mov", "x0, x19"),
        (0xAC670, "b", "#0x25d8"),
        (0xA7B50, "bl", "#0xac66c"),
        (0xA7B58, "bl", "#0x30550"),
        (0xA7CB8, "str", "wzr, [x21]"),
        (0xA7CBC, "bl", "#0x9dea4"),
        (0xA8658, "and", "x19, x19, #0xffff"),
        (0xA865C, "lsr", "x20, x20, #0x10"),
        (0xA8868, "and", "x19, x19, #0xff"),
        (0xA886C, "lsr", "x21, x20, #0x18"),
        (0xA8870, "ubfx", "x20, x22, #8, #0x10"),
        (0xA9328, "mov", "w0, #0xaa"),
        (0xA932C, "bl", "#0x1cfb0"),
    ]:
        expect(address, mnemonic, operands)

    assert image.startswith(b"boot-recovery\0", 0xF27AF)

    # These command bodies are stubs in this target, not future-work labels.
    for index, expected_tail in [(65, 0xAC318), (77, 0xABFF4), (78, 0xABFF4)]:
        row = rows[index]
        assert row["instruction_count"] == 7
        assert [call["target"] for call in row["direct_calls"]] == [0x119C, 0xAC020]
        assert [branch["target"] for branch in row["tail_branches"]] == [expected_tail]

    instructions = sum(row["instruction_count"] for row in rows)
    indirect = sum(len(row["indirect_sites"]) for row in rows)
    assert instructions == 12571
    assert indirect == 17
    print(f"target sha256: {digest}")
    print("raw CFG: 100/100 entries recomputed exactly; table and shared-handler mapping passed")
    print(f"coverage: {instructions} directly reachable instructions; {indirect} indirect sites")
    print("decode/bounds: 0 data suspects; 0 escaping conditional branches")
    print("gate thunk: 0xac048 -> 0x137d0 verified")
    print("semantic samples: mirror stores, fixed rollback/UART arguments, and 3 stubs byte-checked")
    print("Markdown: 100/100 command names, indices, and handler addresses matched")
    print("PASS (mechanical validation only; no device persistence or TA acceptance asserted)")


if __name__ == "__main__":
    main()
