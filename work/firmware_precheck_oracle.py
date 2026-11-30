#!/usr/bin/env python3
"""Cross-check closed-form precheck bounds against raw uint32 offsets."""
import json
from pathlib import Path

WORK = Path(__file__).resolve().parent
THRESHOLDS = {2: 0x3000, 3: 0x2000, 4: 0x4000, 5: 0x1000}


def raw_offsets(length, partition_type):
    page = ((length - 1) & 0xFFFFFFFF) & 0xFFFFF000
    if partition_type == 1:
        return page | 0xC8, page | 0xCC
    if partition_type == 2:
        return (page - 0x2E58) & 0xFFFFFFFF, (page - 0x2E54) & 0xFFFFFFFF
    if partition_type == 3:
        return (page - 0x1E58) & 0xFFFFFFFF, (page - 0x1E54) & 0xFFFFFFFF
    if partition_type == 4:
        return (page - 0x3E58) & 0xFFFFFFFF, (page - 0x3E54) & 0xFFFFFFFF
    return (page - 0xF38) & 0xFFFFFFFF, (page - 0xF34) & 0xFFFFFFFF


def closed_form(length, partition_type):
    if partition_type == 1:
        if length == 0:
            return "oem"
        page = ((length - 1) & 0xFFFFFFFF) & 0xFFFFF000
        if length < page + 0xCC:
            return "oem"
        if length < page + 0xD0:
            return "model"
        return "safe"
    if length <= THRESHOLDS[partition_type]:
        return "oem"
    return "safe"


def main():
    combinations = 0
    mismatches = []
    for partition_type in range(1, 6):
        for length in range(0x5000 + 1):
            oem, model = raw_offsets(length, partition_type)
            if oem + 4 > length:
                calculated = "oem"
            elif model + 4 > length:
                calculated = "model"
            else:
                calculated = "safe"
            predicted = closed_form(length, partition_type)
            combinations += 1
            if calculated != predicted:
                mismatches.append({
                    "type": partition_type,
                    "length": length,
                    "offset_result": calculated,
                    "closed_form_result": predicted,
                    "oem_offset": oem,
                    "model_offset": model,
                })
    result = {
        "length_range": [0, 0x5000],
        "partition_types": [1, 2, 3, 4, 5],
        "combinations": combinations,
        "mismatches": len(mismatches),
        "mismatch_details": mismatches,
    }
    text = json.dumps(result, indent=2) + "\n"
    (WORK / "firmware_precheck_oracle.txt").write_text(text)
    print(text, end="")
    return bool(mismatches)


if __name__ == "__main__":
    raise SystemExit(main())
