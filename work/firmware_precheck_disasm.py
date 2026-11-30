#!/usr/bin/env python3
"""Raw-Capstone evidence for ZF10 precheck 0x9b904; VA == file offset."""
import hashlib
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

RAW = Path(__file__).resolve().parent / "raw" / "zf10_52_linuxloader.efi"
image = RAW.read_bytes()
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True


def emit(start, end, label):
    print(f"\n== {label}: raw {start:#x}..{end:#x} ==")
    for insn in md.disasm(image[start:end], start):
        raw = image[insn.address:insn.address + 4].hex()
        print(f"{insn.address:08x}  {raw}  {insn.mnemonic:8} {insn.op_str}".rstrip())


def utf16(va):
    chars = []
    for off in range(va, va + 256, 2):
        char = struct.unpack_from("<H", image, off)[0]
        if char == 0:
            break
        chars.append(chr(char) if 32 <= char < 127 else f"\\u{char:04x}")
    return "".join(chars)


def c_string(va):
    end = image.index(0, va)
    return image[va:end].decode("ascii")


def emit_global_accesses():
    """Resolve direct ADRP/ADD constant bases over the raw code range.

    This inventories statically formed code accesses, not arbitrary runtime
    pointer provenance. Constants are retained across calls so a nonstandard
    callee cannot hide a candidate; any extra candidates require CFG review.
    """
    print("\n== constant-base code accesses to selector/bypass globals ==")
    targets = {0x2CBEEC: "partition selector", 0x2CBEE0: "disable_checkfw byte"}
    state = {}
    for off in range(0, 0x121000, 4):
        decoded = list(md.disasm(image[off:off + 4], off, count=1))
        if not decoded:
            state.clear()
            continue
        insn = decoded[0]
        ops = insn.operands
        for op in ops:
            if op.type != ARM64_OP_MEM:
                continue
            base_name = insn.reg_name(op.mem.base)
            if base_name not in state:
                continue
            effective = (state[base_name] + op.mem.disp) & 0xFFFFFFFFFFFFFFFF
            if effective in targets:
                print(f"{insn.address:#x}: {targets[effective]} EA={effective:#x} "
                      f"{insn.mnemonic} {insn.op_str}")

        # Compute from entry state before killing writes; this handles ADD xN,xN.
        constructed = None
        if (insn.mnemonic == "adrp" and len(ops) == 2
                and ops[1].type == ARM64_OP_IMM):
            constructed = (insn.reg_name(ops[0].reg),
                           ops[1].imm & 0xFFFFFFFFFFFFFFFF)
        elif (insn.mnemonic == "add" and len(ops) == 3
              and ops[0].type == ops[1].type == ARM64_OP_REG
              and ops[2].type == ARM64_OP_IMM):
            source = insn.reg_name(ops[1].reg)
            if source in state:
                constructed = (insn.reg_name(ops[0].reg),
                               (state[source] + ops[2].imm) & 0xFFFFFFFFFFFFFFFF)
        elif (insn.mnemonic == "mov" and len(ops) == 2
              and ops[0].type == ops[1].type == ARM64_OP_REG):
            source = insn.reg_name(ops[1].reg)
            if source in state:
                constructed = (insn.reg_name(ops[0].reg), state[source])
        try:
            _, writes = insn.regs_access()
        except Exception:
            writes = []
        for reg in writes:
            state.pop(insn.reg_name(reg), None)
        if constructed is not None:
            state[constructed[0]] = constructed[1]
        if insn.mnemonic == "ret":
            state.clear()


print(f"IMAGE: {RAW}")
print(f"SIZE: {len(image)} bytes")
print(f"SHA256: {hashlib.sha256(image).hexdigest()}")
print("PRECHECK_SHA256: "
      f"{hashlib.sha256(image[0x9B904:0x9BB18]).hexdigest()}")
emit(0x9B904, 0x9BB18, "firmware precheck")
emit(0x438C, 0x4440, "16-byte CopyMem-like wrapper called at 0x9b92c")
emit(0x4480, 0x44EC, "non-overlapping copy tail for the 16-byte copy")
emit(0x394C4, 0x395E0, "CompareMem-like wrapper called at 0x9b940")
emit(0x9E810, 0x9E860, "flash handler argument capture")
emit(0x9E938, 0x9EB2C, "partition recognition and precheck call")
emit(0x9EB2C, 0x9EB94, "precheck failure response")
emit(0x9EB94, 0x9EC60, "bypass join and post-precheck authorization path")
emit(0x9F0D4, 0x9F0F8, "locked flashing refusal")
emit(0x9D010, 0x9D09C, "getvar secure use of 0x137d0")
emit(0x1AE10, 0x1AE5C, "lock-state helper used by disable_checkfw")
emit(0x1AE60, 0x1AEAC, "second post-precheck state helper")
emit(0xA49FC, 0xA4A3C, "disable_checkfw locked gate and flag write")

print("\n== partition jump table at 0x1062bc ==")
jump_base = 0x9B9C4
for partition_type, byte in enumerate(image[0x1062BC:0x1062BC + 5], 1):
    print(f"type {partition_type}: byte={byte:#04x} target={jump_base + byte * 4:#x}")

print("\n== UTF-16LE recognized partition tables ==")
for start, count in ((0x106958, 10), (0x1069A8, 6)):
    print(f"table {start:#x}")
    for index in range(count):
        entry = start + index * 8
        pointer = struct.unpack_from("<Q", image, entry)[0]
        print(f"  {entry:#x}: {pointer:#x} {utf16(pointer)!r}")

print("\n== security-state strings and initial global bytes ==")
for va in (0xEF9AB, 0xE67FF, 0xF42AF, 0xE9C56, 0xFE489):
    raw = image[va:image.index(0, va)]
    print(f"{va:#x}: {raw!r}" + (f" ({c_string(va)})" if va != 0xFE489 else ""))
print(f"0x2cbee0 initial byte: {image[0x2CBEE0]:#x}")
for value in (0x2CBEE0, 0x2CBEEC):
    needle = struct.pack("<Q", value)
    hits = []
    start = 0
    while True:
        hit = image.find(needle, start)
        if hit < 0:
            break
        hits.append(hit)
        start = hit + 1
    print(f"raw little-endian qword {value:#x} hits: "
          + (", ".join(hex(hit) for hit in hits) if hits else "none"))

emit_global_accesses()

print("\n== direct BL xrefs to 0x9b904 (aligned raw scan) ==")
for off in range(0, len(image) - 3, 4):
    decoded = list(md.disasm(image[off:off + 4], off, count=1))
    if not decoded:
        continue
    insn = decoded[0]
    if (insn.mnemonic == "bl" and insn.operands
            and insn.operands[0].type == ARM64_OP_IMM
            and insn.operands[0].imm == 0x9B904):
        print(f"{off:#x}: {insn.mnemonic} {insn.op_str}")
