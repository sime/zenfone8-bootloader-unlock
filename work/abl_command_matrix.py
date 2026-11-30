#!/usr/bin/env python3
"""Recover and annotate the ZF10 .52 ABL 100-command fastboot table.

The ABL's PE RVA is equal to its file offset.  Procedure boundaries in the
interactive decompilers are incomplete, so this script starts at each table
entry and recursively follows direct branches while treating BL targets as
callees.  The resulting CFG is a triage aid, not a proof that indirect or
callee-side effects are absent.  Curated semantic annotations live separately
in ABL_COMMAND_MATRIX.md.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "raw" / "zf10_52_linuxloader.efi"
TABLE = 0x1062D8
TEXT_LO = 0x1000
TEXT_HI = 0x121000

md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = True


def c_string(image: bytes, address: int) -> str:
    end = image.find(b"\0", address)
    if end < 0:
        raise ValueError(f"unterminated command name at {address:#x}")
    return image[address:end].decode("ascii")


def entries(image: bytes):
    for index in range(100):
        name, handler = struct.unpack_from("<QQ", image, TABLE + 16 * index)
        yield index, c_string(image, name), handler


def recover_cfg(image: bytes, entry: int, upper: int):
    """Return direct-branch blocks and direct BL/tail-B edges from entry.

    Branches stay inside the address interval ending at the next table entry.
    A B outside that interval is recorded as a tail/shared-code edge rather
    than recursively absorbing the rest of the firmware.  This intentionally
    conservative boundary can omit outlined code; such cases require manual
    review.  Indirect BR/BLR sites are recorded separately.  Instructions are
    decoded only at reachable addresses, never across literal pools.
    """
    pending = deque([entry])
    seen = set()
    insns = {}
    calls = Counter()
    tail_branches = Counter()
    indirect = []
    conditional = []
    external_branches = []
    data_suspects = []

    while pending:
        pc = pending.popleft()
        while entry <= pc < upper and pc not in seen and pc % 4 == 0:
            word = image[pc:pc + 4]
            decoded = list(md.disasm(word, pc, count=1))
            if len(decoded) != 1 or decoded[0].size != 4:
                data_suspects.append(pc)
                break
            insn = decoded[0]
            # Avoid running from a valid data word into an unbounded region.
            if insn.mnemonic in (".word", ".byte", ".short"):
                data_suspects.append(pc)
                break
            seen.add(pc)
            insns[pc] = insn
            mnemonic = insn.mnemonic
            targets = []
            stops = False

            if mnemonic == "bl" and insn.operands and insn.operands[0].type == ARM64_OP_IMM:
                target = insn.operands[0].imm
                calls[target] += 1
                if target == 0x119C:  # __stack_chk_fail: no fall-through
                    break
                pc += 4
                continue
            if mnemonic == "blr":
                indirect.append({"address": pc, "kind": "blr", "operand": insn.op_str})
                pc += 4
                continue
            if mnemonic == "br":
                indirect.append({"address": pc, "kind": "br", "operand": insn.op_str})
                break
            if mnemonic == "ret":
                break
            if mnemonic == "b" and insn.operands and insn.operands[0].type == ARM64_OP_IMM:
                target = insn.operands[0].imm
                if not (entry <= target < upper):
                    tail_branches[target] += 1
                    break
                targets.append(target)
                stops = True
            elif mnemonic.startswith("b.") or mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
                if insn.operands and insn.operands[-1].type == ARM64_OP_IMM:
                    target = insn.operands[-1].imm
                    conditional.append({"address": pc, "mnemonic": mnemonic,
                                        "operand": insn.op_str, "target": target})
                    if entry <= target < upper:
                        targets.append(target)
                    else:
                        external_branches.append({"address": pc, "target": target,
                                                  "condition": insn.op_str})
                pc += 4
            else:
                pc += 4

            for target in targets:
                if target not in seen:
                    pending.append(target)
            if stops:
                break

    blocks = []
    for address in sorted(seen):
        if not blocks or address != blocks[-1]["end"]:
            blocks.append({"start": address, "end": address + 4})
        else:
            blocks[-1]["end"] = address + 4
    return {
        "entry": entry,
        "instruction_count": len(insns),
        "blocks": blocks,
        "direct_calls": [{"target": target, "count": count}
                         for target, count in sorted(calls.items())],
        "tail_branches": [{"target": target, "count": count}
                          for target, count in sorted(tail_branches.items())],
        "indirect_sites": indirect,
        "conditional_branches": conditional,
        "external_conditional_branches": external_branches,
        "upper_bound": upper,
        "data_suspects": data_suspects,
        "_instructions": insns,
    }


def resolve_thunks(image: bytes, targets):
    """Decode tiny pure tail-thunks so outline calls do not hide known gates."""
    resolved = {}
    for target in targets:
        current = target
        chain = [current]
        for _ in range(4):
            instructions = list(md.disasm(image[current:current + 0x30], current))
            terminal = None
            for insn in instructions:
                if insn.mnemonic == "bl" and insn.operands[0].type == ARM64_OP_IMM:
                    terminal = ("call", insn.operands[0].imm)
                    break
                if insn.mnemonic == "b" and insn.operands[0].type == ARM64_OP_IMM:
                    terminal = ("tail", insn.operands[0].imm)
                    break
                if insn.mnemonic in ("ret", "br", "blr"):
                    terminal = (insn.mnemonic, None)
                    break
                # Prologues/large bodies are not transparent thunks.
                if insn.address != current and insn.mnemonic in ("stp", "sub", "str") and "sp" in insn.op_str:
                    break
            if not terminal:
                break
            kind, destination = terminal
            if destination is None:
                resolved[target] = {"chain": chain, "terminal": kind}
                break
            chain.append(destination)
            if kind == "call":
                resolved[target] = {"chain": chain, "terminal": "call"}
                break
            current = destination
        else:
            resolved[target] = {"chain": chain, "terminal": "depth-limit"}
    return resolved


def compact(cfg):
    return {key: value for key, value in cfg.items() if not key.startswith("_")}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "abl_command_matrix_raw.json")
    parser.add_argument("--calls", action="store_true", help="print condensed direct-call triage")
    args = parser.parse_args()
    image = RAW.read_bytes()
    rows = []
    all_targets = set()
    table_entries = list(entries(image))
    higher_entries = sorted({handler for _, _, handler in table_entries})
    for index, name, handler in table_entries:
        next_entries = [address for address in higher_entries if address > handler]
        upper = next_entries[0] if next_entries else TEXT_HI
        cfg = recover_cfg(image, handler, upper)
        row = {"index": index, "name": name, **compact(cfg)}
        rows.append(row)
        all_targets.update(call["target"] for call in row["direct_calls"])
    result = {
        "subject": str(RAW.relative_to(ROOT.parent)),
        "sha256": hashlib.sha256(image).hexdigest(),
        "size": len(image),
        "table": TABLE,
        "entries": rows,
        "thunks": {f"{target:#x}": value for target, value in
                   resolve_thunks(image, sorted(all_targets)).items()},
        "coverage_caveat": (
            "Direct reachable-branch recovery within entry-to-next-table-entry bounds. "
            "BL/BLR callees, shared/outlined code, protocol methods, runtime state "
            "and persistent results require separate analysis."
        ),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    if args.calls:
        for row in rows:
            calls = ",".join(f"{call['target']:#x}" for call in row["direct_calls"])
            print(f"{row['index']:2d} {row['entry']:#08x} {row['instruction_count']:4d} "
                  f"{row['name']:<34s} {calls}")
    print(f"wrote {args.output}: {len(rows)} handlers; "
          f"{sum(row['instruction_count'] for row in rows)} reachable direct instructions")


if __name__ == "__main__":
    main()
