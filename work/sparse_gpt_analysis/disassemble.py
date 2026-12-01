#!/usr/bin/env python3
"""Reproducible raw-Capstone disassembly for the ZF10 .52 sparse/GPT audit.

The PE has ImageBase zero and its section raw offsets equal VAs.  This script
only reads the named firmware image.  It does not execute firmware or contact a
device.  Linear ranges are bounded using adjacent decoded function entries;
callers and pure helper ranges are listed separately rather than claiming every
line in a range is reachable from the selected entry.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
from typing import Any

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw" / "zf10_52_linuxloader.efi"
EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"

# End is exclusive. Function-entry evidence: standard prologues and UDF alignment
# at the immediately preceding boundary, with returns in each enclosed body.
RANGES = (
    (0x9A60C, 0x9A6C8, "sparse thread adapter"),
    (0x9A6C8, 0x9B6E0, "sparse parser and write worker"),
    (0x9B6E0, 0x9B904, "sparse threaded/direct launchers and adjacent helpers"),
    (0x3CCC0, 0x3D0A0, "GPT image front end"),
    (0x3D0A0, 0x3D184, "GPT image validator dispatcher"),
    (0x3D190, 0x3DFF8, "GPT write engine"),
    (0x43900, 0x43B20, "GPT storage-format probe helper 1"),
    (0x43B20, 0x43C80, "GPT storage-format probe helper 2"),
    (0x43C80, 0x447F0, "GPT primary/backup header parser"),
    (0x447F0, 0x455B0, "GPT image repair/header-and-protective-MBR generator"),
    (0x18830, 0x188C0, "cached unlock and verity getters"),
    (0x18D80, 0x18E80, "unlock setter call-site context"),
    (0x19070, 0x19200, "unlock state setters and adjacent helpers"),
    (0xA00C0, 0xA0130, "flash exact-partition call site"),
    (0xA0CD0, 0xA0D60, "sparse direct call site"),
    (0x9F540, 0x9F6A0, "generic sparse recognition and threaded call site"),
)
CALL_TARGETS = (0x9A6C8, 0x3CCC0, 0x3D190, 0x19070, 0x191E0, 0x18830)


def c_string(image: bytes, va: int) -> str | None:
    if not 0 <= va < len(image):
        return None
    end = image.find(b"\0", va, min(va + 160, len(image)))
    if end < 0:
        return None
    raw = image[va:end]
    if len(raw) < 3 or any(c < 0x20 or c > 0x7e for c in raw):
        return None
    return raw.decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=HERE / "static_disasm.txt")
    parser.add_argument("--json", type=Path, default=HERE / "static_inventory.json")
    args = parser.parse_args()
    image = RAW.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"target SHA-256 mismatch: {digest}")

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    inventory: dict[str, Any] = {
        "schema": 1,
        "target": str(RAW),
        "size": len(image),
        "sha256": digest,
        "address_convention": "PE VA == file offset; ImageBase 0",
        "ranges": [],
        "direct_calls": {},
    }
    lines = [
        f"IMAGE: {RAW}",
        f"SIZE: {len(image)} ({len(image):#x}) bytes",
        f"SHA256: {digest}",
        "ADDRESS_CONVENTION: PE VA == file offset; ImageBase 0",
        "METHOD: Capstone 5 linear decode; annotations resolve local ADRP/ADD constants only",
    ]

    for start, end, label in RANGES:
        raw = image[start:end]
        lines.append(f"\n== {label}: {start:#x}..{end:#x}; sha256={hashlib.sha256(raw).hexdigest()} ==")
        record: dict[str, Any] = {
            "label": label,
            "start": start,
            "end": end,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "instructions": [],
            "direct_call_targets": [],
            "direct_store_instructions": [],
            "indirect_branches": [],
        }
        state: dict[str, int] = {}
        for insn in md.disasm(raw, start):
            ops = insn.operands
            notes: list[str] = []
            if insn.mnemonic == "adrp" and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
                state[insn.reg_name(ops[0].reg)] = ops[1].imm
            elif (insn.mnemonic == "add" and len(ops) == 3 and
                  ops[0].type == ops[1].type == ARM64_OP_REG and
                  ops[2].type == ARM64_OP_IMM):
                source = insn.reg_name(ops[1].reg)
                if source in state:
                    va = (state[source] + ops[2].imm) & 0xFFFFFFFFFFFFFFFF
                    state[insn.reg_name(ops[0].reg)] = va
                    notes.append(f"EA={va:#x}")
                    text = c_string(image, va)
                    if text is not None:
                        notes.append(repr(text))
            elif (insn.mnemonic == "mov" and len(ops) == 2 and
                  ops[0].type == ops[1].type == ARM64_OP_REG):
                source = insn.reg_name(ops[1].reg)
                if source in state:
                    state[insn.reg_name(ops[0].reg)] = state[source]

            if insn.mnemonic in ("bl", "b") and ops and ops[0].type == ARM64_OP_IMM:
                target = ops[0].imm
                notes.append(f"target={target:#x}")
                if insn.mnemonic == "bl":
                    record["direct_call_targets"].append({
                        "site": insn.address,
                        "target": target,
                        "text": f"{insn.mnemonic} {insn.op_str}",
                    })
            if insn.mnemonic in ("br", "blr") or insn.mnemonic.startswith("ret"):
                record["indirect_branches"].append({
                    "site": insn.address,
                    "text": f"{insn.mnemonic} {insn.op_str}",
                })
            if insn.mnemonic.startswith("str") or insn.mnemonic.startswith("stp"):
                record["direct_store_instructions"].append({
                    "site": insn.address,
                    "text": f"{insn.mnemonic} {insn.op_str}",
                })
            # Track memory references whose base is a currently known constant.
            for op in ops:
                if op.type != ARM64_OP_MEM:
                    continue
                base = insn.reg_name(op.mem.base)
                if base in state:
                    notes.append(f"memEA={(state[base] + op.mem.disp):#x}")
            raw_word = image[insn.address:insn.address + 4].hex()
            suffix = "  ; " + "; ".join(notes) if notes else ""
            lines.append(f"{insn.address:08x}  {raw_word}  {insn.mnemonic:8} {insn.op_str}{suffix}".rstrip())
            record["instructions"].append({
                "address": insn.address,
                "raw": raw_word,
                "mnemonic": insn.mnemonic,
                "operands": insn.op_str,
                "annotation": "; ".join(notes),
            })
            # Do not propagate register constants through calls or obvious writes.
            if insn.mnemonic == "bl":
                for reg in ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"):
                    state.pop(reg, None)
        inventory["ranges"].append(record)

    lines.append("\n== aligned raw direct BL target inventory ==")
    for off in range(0x1000, 0x121000, 4):
        decoded = list(md.disasm(image[off:off + 4], off, count=1))
        if not decoded:
            continue
        insn = decoded[0]
        if (insn.mnemonic == "bl" and insn.operands and
                insn.operands[0].type == ARM64_OP_IMM and
                insn.operands[0].imm in CALL_TARGETS):
            target = insn.operands[0].imm
            text = f"{off:#x}: bl #{target:#x}"
            lines.append(text)
            inventory["direct_calls"].setdefault(hex(target), []).append(off)

    args.output.write_text("\n".join(lines) + "\n")
    args.json.write_text(json.dumps(inventory, indent=2) + "\n")
    print(f"wrote {args.output} ({len(lines)} lines)")
    print(f"wrote {args.json} ({sum(len(r['instructions']) for r in inventory['ranges'])} instructions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
