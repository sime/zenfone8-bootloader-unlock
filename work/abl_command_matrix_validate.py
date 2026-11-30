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
    ]:
        expect(address, mnemonic, operands)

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
