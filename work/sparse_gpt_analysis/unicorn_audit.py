#!/usr/bin/env python3
"""Execute real ZF10 .52 GPT repair instructions under Unicorn.

Only target instructions 0x447f0..0x4504b are executed.  The run stops before
the first indirect CRC/backend call at 0x45084.  No device, persistence, or
unlock behavior is modeled.  Corpus image contents are synthetic; PE bytes come
from the exact audited firmware image.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Any

from unicorn import (
    Uc, UcError, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
    UC_HOOK_MEM_WRITE, UC_MODE_LITTLE_ENDIAN,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_W10,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X10, UC_ARM64_REG_X30,
)

from corpus import Case, all_cases, gpt_header, gpt_image, u32

HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw" / "zf10_52_linuxloader.efi"
EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
RESULTS_JSON = HERE / "unicorn_results.json"
RESULTS_TXT = HERE / "unicorn_results.txt"
ENTRY = 0x447F0
STOP = 0x4504C
BASE = 0x20000000
STACK = 0x40000000
STACK_SIZE = 0x20000
SCRATCH = 0x50000000
SENTINEL = 0x50001000
STORE_SITES = {
    0x44D40, 0x44D74, 0x44DA8, 0x44DDC,
    0x44E08, 0x44E34, 0x44E60, 0x44E8C,
    0x44EC4, 0x44F00, 0x44F3C, 0x44F78,
    0x44FAC, 0x44FE0, 0x45014, 0x45048,
}


def page_round(value: int) -> int:
    return (value + 0xFFF) & ~0xFFF


def stop_index(data: bytes, block: int, count: int) -> int:
    entries = data[2 * block:]
    for index in range(count):
        entry = entries[index * 128:index * 128 + 16]
        if len(entry) < 16 or entry[:16] == b"\0" * 16:
            return index
    return count


def run_case(case: Case, *, map_alternative: bool) -> dict[str, Any]:
    block = case.io_block
    count = u32(case.data, block + 80)
    index = stop_index(case.data, block, count)
    product = (count * 128) & 0xFFFFFFFF
    span = product if product >> 14 else 0x4000
    entries_per_device = 0x4500 // block + 1
    repaired_lba = (case.partition // block - entries_per_device - 1) & 0xFFFFFFFFFFFFFFFF
    value = struct.pack("<Q", repaired_lba)
    bad_offset = (index * 128 - 88) & 0xFFFFFFFF
    entries = BASE + 2 * block
    expected = []
    for array in range(2):
        address = entries + bad_offset + (span if array else 0)
        for byte in range(8):
            expected.append({
                "pc": sorted(STORE_SITES)[array * 8 + byte],
                "address": address + byte, "size": 1, "value": value[byte],
                "in_bounds": 0 <= address + byte - BASE < len(case.data),
            })

    uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    firmware = RAW.read_bytes()
    firm_end = page_round(len(firmware))
    uc.mem_map(0, firm_end)
    uc.mem_write(0, firmware)
    uc.mem_map(BASE, page_round(len(case.data)))
    uc.mem_write(BASE, case.data)
    uc.mem_map(STACK, STACK_SIZE)
    uc.mem_map(SCRATCH, 0x2000)
    alternative_mapped = False
    if map_alternative and any(not item["in_bounds"] for item in expected):
        # Map only the two destination pages required by the zero-index path.
        # The rest of the near-4-GiB interval remains unmapped; these pages are
        # not represented in the downloaded GPT image.
        for address in sorted({item["address"] & ~0xFFF for item in expected
                               if not item["in_bounds"]}):
            uc.mem_map(address, 0x1000)
            uc.mem_write(address, b"\xa5" * 0x1000)
            alternative_mapped = True

    uc.mem_write(SCRATCH + 8, struct.pack("<I", 128))
    uc.mem_write(SCRATCH + 0x10, struct.pack("<I", count))
    regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
            UC_ARM64_REG_X3, UC_ARM64_REG_X4]
    values = [BASE, case.partition, span, SCRATCH, block]
    for reg, reg_value in zip(regs, values):
        uc.reg_write(reg, reg_value)
    uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x100)
    uc.reg_write(UC_ARM64_REG_X30, SENTINEL)

    writes: list[dict[str, Any]] = []
    faults: list[dict[str, Any]] = []
    instructions = 0

    def on_write(emulator: Uc, access: int, address: int, size: int,
                 write_value: int, user_data: Any) -> None:
        pc = emulator.reg_read(UC_ARM64_REG_PC)
        if pc in STORE_SITES:
            writes.append({"pc": pc, "address": address, "size": size,
                           "value": write_value & 0xFF})

    def on_invalid(emulator: Uc, access: int, address: int, size: int,
                   invalid_value: int, user_data: Any) -> bool:
        faults.append({"pc": emulator.reg_read(UC_ARM64_REG_PC),
                       "access": access, "address": address, "size": size})
        return False

    def on_code(emulator: Uc, address: int, size: int, user_data: Any) -> None:
        nonlocal instructions
        instructions += 1
        if address == 0x44D40:
            fp = emulator.reg_read(UC_ARM64_REG_SP) + 0x5C
            scalar = int.from_bytes(emulator.mem_read(fp, 4), "little")
            w10 = emulator.reg_read(UC_ARM64_REG_W10)
            x10 = emulator.reg_read(UC_ARM64_REG_X10)
            # STRB with register offset uses X10; MOV W10,W8 zero-extends W8.
            snapshots.append({"pc": address, "offset_sp_5c": scalar,
                              "offset_w10": w10, "offset_x10": x10})

    snapshots: list[dict[str, int]] = []
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_INVALID, on_invalid)
    uc.hook_add(UC_HOOK_CODE, on_code)
    error = None
    end_pc = None
    try:
        uc.emu_start(ENTRY, STOP, timeout=0, count=100000)
        end_pc = uc.reg_read(UC_ARM64_REG_PC)
    except UcError as exc:
        error = str(exc)
        end_pc = uc.reg_read(UC_ARM64_REG_PC)

    observed = [dict(item, in_bounds=0 <= item["address"] - BASE < len(case.data))
                for item in writes]
    readback = []
    if map_alternative:
        for item in expected:
            if not item["in_bounds"]:
                readback.append({"address": item["address"],
                                 "value": int.from_bytes(uc.mem_read(item["address"], 1), "little")})
    # A fault must be the first expected out-of-bounds repair store, not an
    # unrelated setup/prologue access.
    if map_alternative:
        passed = (error is None and end_pc == STOP and not faults and
                  observed == expected and len(readback) == sum(not x["in_bounds"] for x in expected) and
                  all(item["value"] == expected_item["value"]
                      for item, expected_item in zip(readback,
                          [x for x in expected if not x["in_bounds"]])))
        outcome = "alternative-mapped-writes"
    else:
        expected_first = next((item["address"] for item in expected if not item["in_bounds"]), None)
        if expected_first is None:
            passed = error is None and end_pc == STOP and observed == expected and not faults
            outcome = "all-writes-in-image"
        else:
            # Unicorn's MEM_WRITE hook reports the attempted STRB before its
            # MEM_INVALID hook rejects it.  The single event is not a committed
            # write in this nominal unmapped-destination run.
            passed = (error is not None and end_pc == 0x44D40 and
                      len(observed) == 1 and observed[0] == expected[0] and
                      len(faults) == 1 and expected_first is not None and
                      faults[0]["address"] == expected_first and
                      faults[0]["pc"] == 0x44D40)
            outcome = "first-oob-store-fault"
    return {
        "name": case.name, "input_sha256": case.sha256, "input_size": len(case.data),
        "partition": case.partition, "block": block, "count": count,
        "stop_index": index, "span": span, "bad_offset_u32": bad_offset,
        "repaired_lba": repaired_lba, "map_alternative": map_alternative,
        "alternative_mapped": alternative_mapped, "outcome": outcome,
        "instructions": instructions, "end_pc": end_pc, "error": error,
        "snapshots": snapshots, "expected_writes": expected,
        "observed_writes": observed, "faults": faults, "readback": readback,
        "pass": passed, "pc_control_demonstrated": False,
        "media_write_attempted": False, "persistence_demonstrated": False,
    }


def main() -> int:
    firmware = RAW.read_bytes()
    digest = hashlib.sha256(firmware).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"target SHA-256 mismatch: {digest}")
    cases = [case for case in all_cases() if case.kind == "gpt-repair"]
    records: list[dict[str, Any]] = []
    with RESULTS_TXT.open("w") as transcript:
        transcript.write("TARGET_SHA256: " + digest + "\n")
        transcript.write("EXECUTION: real AArch64 target instructions 0x447f0..0x4504b under Unicorn\n")
        transcript.write("STOP: before indirect CRC/backend call at 0x45084\n")
        transcript.write("BOUNDARY: synthetic RAM only; no device I/O, persistence, or unlock\n")
        for case in cases:
            for alternative in (False, True):
                record = run_case(case, map_alternative=alternative)
                records.append(record)
                transcript.write(f"\n===== {case.name} map_alternative={alternative} =====\n")
                transcript.write(json.dumps(record, indent=2) + "\n")
                transcript.flush()
                print(("PASS" if record["pass"] else "FAIL"), case.name,
                      "alternative" if alternative else "nominal",
                      record["outcome"], f"writes={len(record['observed_writes'])}",
                      f"faults={len(record['faults'])}", flush=True)
    failures = [record["name"] + ("+alternative" if record["map_alternative"] else "")
                for record in records if not record["pass"]]
    oob_records = [record for record in records if any(
        not item["in_bounds"] for item in record["expected_writes"])]
    summary = {
        "total_runs": len(records), "passed": len(records) - len(failures),
        "failed": len(failures), "failures": failures,
        "corpus_cases": len(cases),
        "oob_runs": len(oob_records),
        "nominal_first_oob_faults": sum(
            not record["map_alternative"] and record["outcome"] == "first-oob-store-fault" and record["pass"]
            for record in records),
        "alternative_mapped_completed": sum(
            record["map_alternative"] and record["outcome"] == "alternative-mapped-writes" and record["pass"]
            for record in records),
        "successful_expected_store_runs": sum(
            record["pass"] and len(record["observed_writes"]) == 16 for record in records),
        "individual_repair_stores_observed": sum(len(record["observed_writes"]) for record in records),
        "pc_control_demonstrated": False, "media_write_attempted": False,
        "persistence_demonstrated": False, "unlock_demonstrated": False,
    }
    RESULTS_JSON.write_text(json.dumps({
        "schema": 1, "target": str(RAW), "target_sha256": digest,
        "target_entry": ENTRY, "stop_before": 0x45084, "stop_pc": STOP,
        "evidence_boundary": "Real target instructions on synthetic RAM; no backend or device I/O",
        "summary": summary, "runs": records,
    }, indent=2) + "\n")
    print("SUMMARY " + json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
