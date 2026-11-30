#!/usr/bin/env python3
"""Deterministic structured host fuzzing of the original ZF10 GPT route.

The oracle emphasizes RAM writes and PC effects, not generic parser correctness.
No target or attached device is accessed; all BlockIo operations are mocked.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import struct
import zlib

WORK = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sparse_gpt", WORK / "zf10_sparse_gpt_emulate.py")
SP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SP)
SEED = "ZF10-GPT-0x447f0-v1"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reseal(data, offset):
    # Keep the original 92-byte encoding even when header_size is the field
    # under test, so its own validity check remains the isolated variable.
    struct.pack_into("<I", data, offset + 16, 0)
    crc = zlib.crc32(data[offset:offset + 92]) & 0xFFFFFFFF
    struct.pack_into("<I", data, offset + 16, crc)


def raw_case(base, index, rng):
    data = bytearray(base)
    edits = []
    for _ in range(rng.randint(1, 4)):
        offset = rng.randrange(len(data))
        old = data[offset]
        new = old ^ rng.randint(1, 255)
        data[offset] = new
        edits.append({"offset": offset, "before": old, "after": new})
    return f"raw_{index:04d}", bytes(data), {"kind": "raw_xor", "edits": edits}


HEADER_FIELDS = {
    "revision": (8, 4, (0, 1, 0x10000, 0xFFFFFFFF)),
    "header_size": (12, 4, (0, 1, 91, 92, 93, 4096, 0xFFFFFFFF)),
    "current_lba": (24, 8, (0, 1, 2, 0x1FFFFF, 0xFFFFFFFFFFFFFFFF)),
    "backup_lba": (32, 8, (0, 1, 2, 0x1FFFFF, 0xFFFFFFFFFFFFFFFF)),
    "first_usable": (40, 8, (0, 1, 34, 0x1FFFFF, 0xFFFFFFFFFFFFFFFF)),
    "last_usable": (48, 8, (0, 1, 34, 0x1FFFFB, 0x1FFFFF, 0xFFFFFFFFFFFFFFFF)),
    "entries_lba": (72, 8, (0, 1, 2, 3, 4, 100000, 0x1FFFFF, 0xFFFFFFFFFFFFFFFF)),
    "entry_count": (80, 4, (0, 1, 2, 127, 128, 129, 0x100, 0xFFFFFFFF)),
    "entry_size": (84, 4, (0, 1, 127, 128, 129, 256, 0xFFFFFFFF)),
    "entries_crc": (88, 4, (0, 1, 0xFFFFFFFF, 0x12345678)),
}


def structured_case(base, index, rng):
    data = bytearray(base)
    kind = rng.randrange(5)
    detail = {"kind": ("entry_guid", "entry_body", "primary_header",
                       "backup_header", "both_headers")[kind], "edits": []}
    if kind in (0, 1):
        for entries in (0x2000, 0x6000):
            if kind == 0:
                offset = entries + rng.randrange(16)
                size = 1
            else:
                offset = entries + rng.randrange(16, 128)
                size = rng.randint(1, min(8, 128 - (offset - entries)))
            old = bytes(data[offset:offset + size])
            data[offset:offset + size] = rng.randbytes(size)
            detail["edits"].append({"offset": offset, "size": size,
                                    "before": old.hex(),
                                    "after": bytes(data[offset:offset + size]).hex()})
            if kind == 0 and rng.randrange(2):
                # Half the GUID cases preserve the empty-table baseline while
                # still exercising ordinary field mutation.
                data[entries:entries + 16] = bytes(16)
                detail["edits"].append({"offset": entries, "size": 16,
                                        "before": old.hex(), "after": "00" * 16,
                                        "normalized": "empty_type_guid"})
    else:
        header_offsets = ((0x1000,) if kind == 2 else
                          (0xA000,) if kind == 3 else (0x1000, 0xA000))
        field = rng.choice(tuple(HEADER_FIELDS))
        offset, size, choices = HEADER_FIELDS[field]
        value = rng.choice(choices) if rng.randrange(4) else rng.getrandbits(size * 8)
        for header in header_offsets:
            before = int.from_bytes(data[header + offset:header + offset + size], "little")
            data[header + offset:header + offset + size] = value.to_bytes(size, "little")
            reseal(data, header)
            detail["edits"].append({"header": header, "field": field, "offset": offset,
                                    "size": size, "before": before, "after": value,
                                    "crc_resealed_92": True})
    return f"structured_{index:04d}", bytes(data), detail


def summarize(result, delta, data):
    outcome = "accepted_mock" if result["return_value"] == "0x0" else "rejected_or_faulted"
    if result["invalid_memory"]:
        outcome = result["invalid_memory"]["operation"] + "_fault"
    elif 0x447F0 in [int(x, 16) for x in result["functions"]]:
        outcome = "patch_returned_" + str(result["return_value"])
    invalid = result["invalid_memory"] or {}
    anomaly = bool(result["unexpected_gpt_writes"] or result["witness_reads"] or
                   result["unlock_state_host_canary_changes"] or
                   result["exception"] and not result["invalid_memory"] or
                   invalid.get("operation") in ("read", "write", "fetch"))
    return {
        "outcome": outcome,
        "anomaly": anomaly,
        "input_sha256": digest(data), "mutation": delta,
        "return_value": result["return_value"],
        "completed": result["completed"],
        "exception": result["exception"],
        "invalid_memory": result["invalid_memory"],
        "functions": result["functions"],
        "witness_event_count": len(result["witness_writes"]),
        "witness_read_count": len(result["witness_reads"]),
        "unexpected_gpt_writes": result["unexpected_gpt_writes"],
        "provider_attempts": len(result["provider_writes"]),
        "mock_accepted_writes": sum(w["accepted"] for w in result["provider_writes"]),
        "provider_flushes": len(result["provider_flushes"]),
        "unlock_canary_changes": result["unlock_state_host_canary_changes"],
        "instruction_count": result["instruction_count"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=1200,
                        help="total cases; half raw mutations, half structured")
    args = parser.parse_args()
    if args.count < 2 or args.count % 2:
        raise SystemExit("--count must be an even integer >= 2")
    firmware = SP.RAW.read_bytes()
    if digest(firmware) != SP.EXPECTED_SHA256:
        raise SystemExit("target SHA-256 mismatch")
    base, _ = SP.gpt_image(block=4096, count=1, entry_size=128, active=0)
    rng = random.Random(SEED)
    records = []
    for index in range(args.count):
        if index < args.count // 2:
            name, data, delta = raw_case(base, index, rng)
        else:
            name, data, delta = structured_case(base, index, rng)
        device = SP.DeviceModel(4096, 0x200000 * 4096, gpt_last_block=0x1FFFFF)
        probe = SP.FirmwareProbe(firmware)
        addresses = SP.witness_addresses(4096, 0x4000)
        probe.setup(data, device, "gpt", witness_addresses=addresses, map_witness=True)
        result = probe.run(0x3CCC0)
        record = summarize(result, delta, data)
        record["name"] = name
        records.append(record)
    counts = {}
    functions = {}
    for record in records:
        counts[record["outcome"]] = counts.get(record["outcome"], 0) + 1
        for function in record["functions"]:
            functions[function] = functions.get(function, 0) + 1
    anomalies = [r for r in records if r["anomaly"]]
    witness_counts = {}
    for record in records:
        key = str(record["witness_event_count"])
        witness_counts[key] = witness_counts.get(key, 0) + 1
    document = {
        "schema": 1,
        "target_sha256": SP.EXPECTED_SHA256,
        "seed": SEED, "count": args.count,
        "raw_cases": args.count // 2, "structured_cases": args.count // 2,
        "base_input_sha256": digest(base),
        "unique_input_count": len({r["input_sha256"] for r in records}),
        "unchanged_base_cases": sum(r["input_sha256"] == digest(base) for r in records),
        "boundary": "Original ARM64 GPT routines under Unicorn; host BlockIo/CRC/provider mocks; no device",
        "oracle": "unexpected RAM write outside input/stack/flags/witnesses, any unmapped RAM access, host unlock-canary change, or emulator exception",
        "outcomes": dict(sorted(counts.items())),
        "functions_reached": dict(sorted(functions.items())),
        "witness_event_counts": dict(sorted(witness_counts.items())),
        "witness_reads": sum(r["witness_read_count"] for r in records),
        "provider_attempts": sum(r["provider_attempts"] for r in records),
        "mock_accepted_writes": sum(r["mock_accepted_writes"] for r in records),
        "provider_flushes": sum(r["provider_flushes"] for r in records),
        "unlock_canary_changes": sum(bool(r["unlock_canary_changes"]) for r in records),
        "unexpected_gpt_write_cases": sum(bool(r["unexpected_gpt_writes"]) for r in records),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "cases": records,
        "status": "PASS" if not anomalies else "REVIEW",
    }
    path = WORK / "zf10_gpt_structured_fuzz_results.json"
    path.write_text(json.dumps(document, indent=2) + "\n")
    print(json.dumps({k: v for k, v in document.items() if k not in ("cases", "anomalies")},
                     indent=2))
    return 0 if not anomalies else 1


if __name__ == "__main__":
    raise SystemExit(main())
