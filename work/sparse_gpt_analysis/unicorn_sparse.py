#!/usr/bin/env python3
"""Execute the real ZF10 .52 sparse worker with explicit external-service mocks.

Target instructions in 0x9a6c8..0x9b6df execute from the audited PE bytes.
Direct external calls are intercepted at their call sites.  Media writes and
flush are records only: no backend acceptance, device I/O, persistence, PC
control, or unlock is claimed.  This specifically checks DONT_CARE/CRC32
source-cursor behavior and bounded fill-buffer construction.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Any

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM
from unicorn import (
    Uc, UcError, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
    UC_HOOK_MEM_WRITE, UC_MODE_LITTLE_ENDIAN,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_NZCV, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X23,
    UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X28,
    UC_ARM64_REG_X29,
)

from corpus import all_cases, expect

HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw" / "zf10_52_linuxloader.efi"
EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
RESULTS_JSON = HERE / "unicorn_sparse_results.json"
RESULTS_TXT = HERE / "unicorn_sparse_results.txt"
ENTRY = 0x9A6C8
END = 0x9B6E0
RETURN = 0x9A7B0
BASE = 0x20000000
FAKE_BLOCKIO = 0x21000000
FAKE_MEDIA_ID = 0x21000100
FILL = 0x22000000
FILL_MAP_SIZE = 0x100000
STACK = 0x40000000
STACK_SIZE = 0x20000
FLUSH = 0x50000000
SELECTED = (
    "valid_raw",
    "valid_fill",
    "valid_mixed_four_chunks",
    "dontcare_total_16",
    "valid_dontcare_padding",
    "dontcare_missing_padding",
    "dontcare_partial_padding",
    "valid_crc_padding",
    "crc_missing_padding",
    "crc_partial_padding",
    "crc_cursor_low32_advance",
)
TRACE_SITES = {
    0x9AE74, 0x9AF30, 0x9AF4C, 0x9AF68, 0x9AF74, 0x9AF7C,
    0x9AF80, 0x9AF84, 0x9B110, 0x9B418, 0x9A824, 0x9A828,
    0x9A780, 0x9B640, 0x9A7B0,
}


def page_round(value: int) -> int:
    return (value + 0xFFF) & ~0xFFF


def external_calls(firmware: bytes) -> list[tuple[int, int]]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    result = []
    for insn in md.disasm(firmware[ENTRY:END], ENTRY):
        if (insn.mnemonic == "bl" and insn.operands and
                insn.operands[0].type == ARM64_OP_IMM):
            result.append((insn.address, insn.operands[0].imm))
    return result


def run_case(name: str, firmware: bytes, calls: list[tuple[int, int]]) -> dict[str, Any]:
    case = next(case for case in all_cases() if case.kind == "sparse" and case.name == name)
    reference = expect(case)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    uc.mem_map(0, page_round(len(firmware)))
    uc.mem_write(0, firmware)
    uc.mem_map(BASE, page_round(len(case.data)))
    uc.mem_write(BASE, case.data)
    uc.mem_map(FAKE_BLOCKIO, 0x1000)
    uc.mem_write(FAKE_BLOCKIO + 8, struct.pack("<Q", FAKE_MEDIA_ID))
    uc.mem_write(FAKE_BLOCKIO + 0x28, struct.pack("<Q", FLUSH))
    uc.mem_write(FAKE_MEDIA_ID + 0xC, struct.pack("<I", case.io_block))
    uc.mem_map(FILL, FILL_MAP_SIZE)
    uc.mem_write(FILL, b"\xa5" * FILL_MAP_SIZE)
    uc.mem_map(STACK, STACK_SIZE)
    uc.mem_map(FLUSH, 0x1000)
    uc.mem_write(FLUSH, bytes.fromhex("c0035fd6"))  # ret; target-injected test stub

    uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x100)
    uc.reg_write(UC_ARM64_REG_X0, FAKE_BLOCKIO)
    uc.reg_write(UC_ARM64_REG_X1, BASE)
    uc.reg_write(UC_ARM64_REG_X2, len(case.data))

    call_targets = dict(calls)
    call_sites = set(call_targets)
    media_calls: list[dict[str, Any]] = []
    fill_stores: list[dict[str, int]] = []
    faults: list[dict[str, Any]] = []
    flushes: list[dict[str, int]] = []
    stub_counts: dict[str, int] = {}
    trace: list[dict[str, int]] = []
    instructions = 0

    def on_invalid(emulator: Uc, access: int, address: int, size: int,
                   value: int, user_data: Any) -> bool:
        faults.append({"pc": emulator.reg_read(UC_ARM64_REG_PC), "access": access,
                       "address": address, "size": size})
        return False

    def on_write(emulator: Uc, access: int, address: int, size: int,
                 value: int, user_data: Any) -> None:
        if emulator.reg_read(UC_ARM64_REG_PC) == 0x9AFFC:
            fill_stores.append({"address": address, "size": size, "value": value})

    def on_code(emulator: Uc, address: int, size: int, user_data: Any) -> None:
        nonlocal instructions
        instructions += 1
        if address in TRACE_SITES:
            trace.append({
                "pc": address, "nzcv": emulator.reg_read(UC_ARM64_REG_NZCV),
                "x23": emulator.reg_read(UC_ARM64_REG_X23),
                "x24": emulator.reg_read(UC_ARM64_REG_X24),
                "x25": emulator.reg_read(UC_ARM64_REG_X25),
                "x28": emulator.reg_read(UC_ARM64_REG_X28),
                "x29": emulator.reg_read(UC_ARM64_REG_X29),
            })
        if address == FLUSH:
            flushes.append({"media_id": emulator.reg_read(UC_ARM64_REG_X1)})
            emulator.reg_write(UC_ARM64_REG_X0, 0)
            return
        if address not in call_sites:
            return
        target = call_targets[address]
        key = f"{target:#x}"
        stub_counts[key] = stub_counts.get(key, 0) + 1
        if target == 0x9A490:
            # Return non-NULL block-I/O and media-ID context pointers.
            p1 = emulator.reg_read(UC_ARM64_REG_X1)
            p2 = emulator.reg_read(UC_ARM64_REG_X2)
            emulator.mem_write(p1, struct.pack("<Q", FAKE_BLOCKIO))
            emulator.mem_write(p2, struct.pack("<Q", FAKE_MEDIA_ID))
            emulator.reg_write(UC_ARM64_REG_X0, 0)
        elif target == 0x3ABE0:
            emulator.reg_write(UC_ARM64_REG_X0, case.partition)
        elif target == 0x5480:
            emulator.reg_write(UC_ARM64_REG_X0, FILL)
        elif target == 0x129B0:
            media_calls.append({
                "call_site": address, "lba": emulator.reg_read(UC_ARM64_REG_X2),
                "size": emulator.reg_read(UC_ARM64_REG_X3),
                "source": emulator.reg_read(UC_ARM64_REG_X4),
            })
            emulator.reg_write(UC_ARM64_REG_X0, 0)
        elif target == 0xABF88:
            # The external stack-guard comparison is stubbed equal (Z=1).
            emulator.reg_write(UC_ARM64_REG_NZCV, 1 << 30)
            emulator.reg_write(UC_ARM64_REG_X0, 0)
        else:
            # Logging/debug/free and other external helpers return zero.  Error
            # strings are not executed or treated as semantic evidence.
            emulator.reg_write(UC_ARM64_REG_X0, 0)
        emulator.reg_write(UC_ARM64_REG_PC, address + 4)

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    error = None
    end_pc = None
    try:
        uc.emu_start(ENTRY, RETURN, timeout=0, count=200000)
        end_pc = uc.reg_read(UC_ARM64_REG_PC)
    except UcError as exc:
        error = str(exc)
        end_pc = uc.reg_read(UC_ARM64_REG_PC)
    status = uc.reg_read(UC_ARM64_REG_X0)
    accepted = status == 0
    expected_media = []
    if name == "valid_raw":
        expected_media = [(0x9AEB4, 0, case.io_block)]
    elif name == "valid_fill":
        expected_media = [(0x9B050, 0, case.io_block)]
    elif name == "valid_mixed_four_chunks":
        expected_media = [(0x9AEB4, 0, case.io_block),
                          (0x9B050, 1, case.io_block)]
    observed_media = [(item["call_site"], item["lba"], item["size"])
                      for item in media_calls]
    media_sources_in_bounds = all(
        (case.io_block <= item["size"] and
         ((item["call_site"] == 0x9AEB4 and
           BASE <= item["source"] and
           item["source"] + item["size"] <= BASE + len(case.data)) or
          (item["call_site"] == 0x9B050 and
           FILL <= item["source"] and
           item["source"] + item["size"] <= FILL + case.io_block)))
        for item in media_calls)
    fill_store_bounds_ok = all(
        item["size"] == 4 and FILL <= item["address"] and
        item["address"] + item["size"] <= FILL + case.io_block
        for item in fill_stores)
    expected_status = 0 if reference.accepted else 0x8000000000000002
    # Successful terminal cases invoke flush; early source truncations do not.
    passed = (error is None and end_pc == RETURN and not faults and
              accepted == reference.accepted and status == expected_status and
              len(media_calls) == reference.writes and
              observed_media == expected_media and media_sources_in_bounds and
              len(fill_stores) * 4 == reference.ram_written and
              fill_store_bounds_ok and
              len(flushes) == (1 if reference.accepted else 0))
    return {
        "name": name, "input_sha256": case.sha256, "input_size": len(case.data),
        "partition": case.partition, "io_block": case.io_block,
        "expected": {"accepted": reference.accepted, "status": expected_status,
                     "reason": reference.reason, "writes": reference.writes,
                     "ram_written": reference.ram_written},
        "observed": {"accepted": accepted, "status": status,
                     "write_attempts": len(media_calls),
                     "fill_store_bytes": len(fill_stores) * 4,
                     "flush_calls": len(flushes)},
        "media_calls": media_calls, "media_sources_in_bounds": media_sources_in_bounds,
        "fill_store_count": len(fill_stores),
        "fill_store_bounds_ok": fill_store_bounds_ok,
        "flush_calls": flushes, "faults": faults, "instructions": instructions,
        "end_pc": end_pc, "error": error, "stub_counts": stub_counts, "trace": trace,
        "pass": passed, "backend_acceptance_demonstrated": False,
        "persistence_demonstrated": False, "pc_control_demonstrated": False,
        "unlock_demonstrated": False,
    }


def main() -> int:
    firmware = RAW.read_bytes()
    digest = hashlib.sha256(firmware).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"target SHA-256 mismatch: {digest}")
    calls = external_calls(firmware)
    records = []
    with RESULTS_TXT.open("w") as transcript:
        transcript.write("TARGET_SHA256: " + digest + "\n")
        transcript.write("EXECUTION: real sparse-worker AArch64 instructions within 0x9a6c8..0x9b6df; stop at common return 0x9a7b0\n")
        transcript.write("EXTERNALS: context, partition, allocation/free, logging, WriteBlocks, flush, and stack-check stubs\n")
        transcript.write("BOUNDARY: synthetic RAM; media calls are attempts only; no backend/device/persistence/unlock\n")
        for name in SELECTED:
            record = run_case(name, firmware, calls)
            records.append(record)
            transcript.write(f"\n===== {name} =====\n")
            transcript.write(json.dumps(record, indent=2) + "\n")
            transcript.flush()
            print("PASS" if record["pass"] else "FAIL", name,
                  f"accepted={record['observed']['accepted']}",
                  f"writes={record['observed']['write_attempts']}",
                  f"fill_bytes={record['observed']['fill_store_bytes']}",
                  f"faults={len(record['faults'])}", flush=True)
    failures = [record["name"] for record in records if not record["pass"]]
    summary = {
        "total_runs": len(records), "passed": len(records) - len(failures),
        "failed": len(failures), "failures": failures,
        "accepted_by_real_worker": sum(record["observed"]["accepted"] for record in records),
        "media_write_attempts": sum(record["observed"]["write_attempts"] for record in records),
        "fill_store_bytes": sum(record["observed"]["fill_store_bytes"] for record in records),
        "memory_faults": sum(len(record["faults"]) for record in records),
        "backend_acceptance_demonstrated": False, "persistence_demonstrated": False,
        "pc_control_demonstrated": False, "unlock_demonstrated": False,
    }
    RESULTS_JSON.write_text(json.dumps({
        "schema": 1, "target": str(RAW), "target_sha256": digest,
        "target_entry": ENTRY, "stop_at_return": RETURN,
        "external_call_sites": [{"site": site, "target": target} for site, target in calls],
        "selected_cases": list(SELECTED),
        "evidence_boundary": "Real sparse worker with external-service mocks; no device or backend",
        "summary": summary, "runs": records,
    }, indent=2) + "\n")
    print("SUMMARY " + json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
