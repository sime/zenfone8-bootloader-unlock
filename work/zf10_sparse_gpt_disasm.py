#!/usr/bin/env python3
"""Capstone evidence for ZF10 sparse/GPT parsing; PE VA == file offset."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM

EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
WORK = Path(__file__).resolve().parent
RAW = Path(os.environ.get("ZF10_LOADER", WORK / "raw" / "zf10_52_linuxloader.efi"))
RANGES = (
    (0x9A6C8, 0x9B6E0, "sparse worker 0x9a6c8"),
    (0x3CCC0, 0x3D0A0, "GPT front end 0x3ccc0"),
    (0x3D0A0, 0x3D190, "GPT type validator 0x3d0a0"),
    (0x3D190, 0x3DFF8, "GPT write engine 0x3d190"),
    (0x43900, 0x43B1C, "MBR signature/size validator 0x43900"),
    (0x43B20, 0x43C74, "MBR partition-type reader 0x43b20"),
    (0x43C80, 0x447EC, "GPT header parser/validator 0x43c80"),
    (0x447F0, 0x455A4, "GPT patch helper 0x447f0"),
)
DIRECT_TARGETS = (0x9A6C8, 0x3CCC0, 0x3D190, 0x447F0, 0x19070, 0x191E0)

image = RAW.read_bytes()
digest = hashlib.sha256(image).hexdigest()
if digest != EXPECTED_SHA256:
    raise SystemExit(f"unexpected target SHA-256: {digest}")
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True

print(f"IMAGE: {RAW}")
print(f"SIZE: {len(image)} bytes ({len(image):#x})")
print(f"SHA256: {digest}")
print("ADDRESS_CONVENTION: PE VA == file offset; ImageBase 0")
print("NOTE: ranges follow Ghidra FunctionManager bodies; raw bytes/instructions are authoritative here")

for start, end, label in RANGES:
    print(f"\n== {label}: {start:#x}..{end:#x}; "
          f"sha256={hashlib.sha256(image[start:end]).hexdigest()} ==")
    instructions = list(md.disasm(image[start:end], start))
    assert instructions and instructions[0].address == start
    assert instructions[-1].address + instructions[-1].size == end, (
        label, hex(instructions[-1].address), hex(end))
    for insn in instructions:
        raw = image[insn.address:insn.address + insn.size].hex()
        print(f"{insn.address:08x}  {raw:<10} {insn.mnemonic:8} {insn.op_str}".rstrip())
    print(f"INSTRUCTION_COUNT: {len(instructions)}")

print("\n== aligned direct BL scan for focused entries and unlock setters ==")
hits = {target: [] for target in DIRECT_TARGETS}
for off in range(0, len(image) - 3, 4):
    decoded = list(md.disasm(image[off:off + 4], off, count=1))
    if not decoded:
        continue
    insn = decoded[0]
    if (insn.mnemonic == "bl" and insn.operands
            and insn.operands[0].type == ARM64_OP_IMM
            and insn.operands[0].imm in hits):
        target = insn.operands[0].imm
        hits[target].append(off)
for target, callers in hits.items():
    print(f"target {target:#x}: " + (", ".join(hex(pc) for pc in callers) or "none"))
