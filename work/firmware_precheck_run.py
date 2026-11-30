#!/usr/bin/env python3
"""Build and run the host-only firmware precheck ASan/UBSan boundary suite."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

WORK = Path(__file__).resolve().parent
SOURCE = WORK / "firmware_precheck_harness.c"
BINARY = WORK / "firmware_precheck_harness"
RESULTS_TXT = WORK / "firmware_precheck_results.txt"
RESULTS_JSON = WORK / "firmware_precheck_results.json"


def offsets(length: int, partition_type: int):
    page = ((length - 1) & 0xFFFFFFFF) & 0xFFFFF000
    if partition_type == 1:
        return page, page | 0xC8, page | 0xCC
    if partition_type == 2:
        return page, (page - 0x2E58) & 0xFFFFFFFF, (page - 0x2E54) & 0xFFFFFFFF
    if partition_type == 3:
        return page, (page - 0x1E58) & 0xFFFFFFFF, (page - 0x1E54) & 0xFFFFFFFF
    if partition_type == 4:
        return page, (page - 0x3E58) & 0xFFFFFFFF, (page - 0x3E54) & 0xFFFFFFFF
    if partition_type == 5:
        return page, (page - 0xF38) & 0xFFFFFFFF, (page - 0xF34) & 0xFFFFFFFF
    return page, None, None


def expected(mode: str, partition_type: int, length: int, shape: str, seed: str):
    if mode == "full" and length < 16:
        return "asan:prologue:size16"
    if mode == "full" and shape == "bad":
        return "return:0"
    _, oem, model = offsets(length, partition_type)
    if oem is None:
        return "return:0"
    if oem + 4 > length:
        return "asan:derived/oem:size4"
    if model + 4 > length:
        return "asan:derived/model:size4"
    return "return:1" if seed == "match" else "return:0"


def actual_outcome(returncode: int, stdout: str, stderr: str):
    if "ERROR: AddressSanitizer:" in stderr:
        size_match = re.search(r"READ of size (\d+)", stderr)
        reads = re.findall(r"READ name=(oem|model)", stdout)
        if reads:
            stage = "derived/" + reads[-1]
            default_size = "4"
        elif "PROLOGUE" in stdout:
            stage = "prologue"
            default_size = "16"
        else:
            stage = "unknown"
            default_size = "?"
        size = "size" + (size_match.group(1) if size_match else default_size)
        return f"asan:{stage}:{size}"
    if returncode == 0:
        results = re.findall(r"RESULT return=([01])", stdout)
        if results:
            return "return:" + results[-1]
        return "error:no-result"
    if "runtime error:" in stderr:
        return "ubsan-or-runtime-error"
    return f"error:exit{returncode}"


def add_case(cases, mode, partition_type, length, shape="elf", seed="match"):
    cases.append({
        "name": f"{mode}_t{partition_type}_l{length:08x}_{shape}_{seed}",
        "mode": mode,
        "type": partition_type,
        "length": length,
        "shape": shape,
        "seed": seed,
    })


def make_cases():
    cases = []
    # The full model: prologue OOB, bad-magic control, default switch control,
    # exact type-1 end-of-buffer thresholds, and safe success controls.
    for length in (0, 1, 4, 8, 15, 16):
        add_case(cases, "full", 1, length, seed="zero")
    add_case(cases, "full", 1, 16, shape="bad", seed="zero")
    add_case(cases, "full", 0, 0, seed="zero")
    add_case(cases, "full", 0, 16)
    add_case(cases, "full", 6, 16)
    for length in (0xC7, 0xC8, 0xC9, 0xCB, 0xCC, 0xCD, 0xCF, 0xD0, 0xD1):
        add_case(cases, "full", 1, length)
    for partition_type, length in ((1, 0x1000), (2, 0x3001),
                                   (3, 0x2001), (4, 0x4001), (5, 0x1001)):
        add_case(cases, "full", partition_type, length)
    # Safe, in-bounds mismatches verify that both loads complete and that the
    # comparison returns zero independently of the ELF/default rejection paths.
    for partition_type, length in ((1, 0xD0), (2, 0x3001),
                                   (3, 0x2001), (4, 0x4001), (5, 0x1001)):
        add_case(cases, "full", partition_type, length, seed="zero")

    # Derived-only mode isolates the two 4-byte loads after a presumed valid ELF.
    # It covers 0/1, short ELF-shaped lengths, exact end thresholds, page
    # transitions, and the first safe length for each negative-offset arm.
    lengths = (
        0, 1, 4, 15, 16,
        0xC8, 0xCC, 0xCF, 0xD0,
        0xFFF, 0x1000, 0x1001, 0x10CC, 0x10CF, 0x10D0,
        0x1FFF, 0x2000, 0x2001,
        0x2FFF, 0x3000, 0x3001,
        0x3FFF, 0x4000, 0x4001,
    )
    for partition_type in range(1, 6):
        for length in lengths:
            add_case(cases, "derived", partition_type, length)
    for partition_type in (0, 6):
        for length in (0, 16):
            add_case(cases, "derived", partition_type, length)

    # Type 1 is the only arm whose offsets can cross the declared buffer end
    # without a 32-bit underflow. Exercise partial reads and the first safe byte
    # on both sides of a page transition, not just the exact end addresses.
    for length in (0xC7, 0xC9, 0xCB, 0xCD, 0xD1,
                   0x10C7, 0x10C8, 0x10C9, 0x10CB, 0x10CD, 0x10D1):
        add_case(cases, "derived", 1, length)
    for partition_type, length in ((1, 0xD0), (2, 0x3001),
                                   (3, 0x2001), (4, 0x4001), (5, 0x1001)):
        add_case(cases, "derived", partition_type, length, seed="zero")
    return cases


def main():
    simulator_udid = os.environ.get("FIRMWARE_PRECHECK_SIMULATOR_UDID")
    if simulator_udid:
        # macOS 26.6.2's installed macOS ASan runtimes deadlock before main.
        # Use the host-only iOS Simulator runtime instead; no ZF10 code runs.
        clang_cmd = ["xcrun", "--sdk", "iphonesimulator", "clang"]
        compile_cmd = clang_cmd + [
            "-arch", "arm64", "-mios-simulator-version-min=16.0",
            "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-Wall", "-Wextra", "-Werror", str(SOURCE), "-o", str(BINARY),
        ]
        run_prefix = ["xcrun", "simctl", "spawn", "--standalone",
                      simulator_udid, str(BINARY)]
        runtime_description = "iOS Simulator " + simulator_udid
    else:
        clang = shutil.which("clang")
        if not clang:
            raise SystemExit("clang not found")
        compile_cmd = [
            clang, "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            "-Wall", "-Wextra", "-Werror", str(SOURCE), "-o", str(BINARY),
        ]
        clang_cmd = [clang]
        run_prefix = [str(BINARY)]
        runtime_description = "native macOS"
    compiled = subprocess.run(compile_cmd, text=True, capture_output=True)
    if compiled.returncode:
        sys.stdout.write(compiled.stdout)
        sys.stderr.write(compiled.stderr)
        raise SystemExit(compiled.returncode)

    source_sha256 = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
    binary_sha256 = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    clang_version = subprocess.run(clang_cmd + ["--version"], text=True,
                                   capture_output=True, check=True).stdout

    env = os.environ.copy()
    asan_options = "detect_leaks=0:halt_on_error=1:symbolize=0"
    ubsan_options = "print_stacktrace=1:halt_on_error=1"
    env["ASAN_OPTIONS"] = asan_options
    env["UBSAN_OPTIONS"] = ubsan_options
    env["SIMCTL_CHILD_ASAN_OPTIONS"] = asan_options
    env["SIMCTL_CHILD_UBSAN_OPTIONS"] = ubsan_options
    records = []
    with RESULTS_TXT.open("w") as transcript:
        transcript.write("RUNTIME: " + runtime_description + "\n")
        transcript.write("COMMAND: " + " ".join(compile_cmd) + "\n")
        transcript.write(clang_version)
        transcript.write("SOURCE_SHA256: " + source_sha256 + "\n")
        transcript.write("BINARY_SHA256: " + binary_sha256 + "\n")
        transcript.write("ASAN_OPTIONS=" + asan_options + "\n")
        transcript.write("UBSAN_OPTIONS=" + ubsan_options + "\n")
        for case in make_cases():
            args = run_prefix + [case["mode"], str(case["type"]),
                                 str(case["length"]), case["shape"], case["seed"]]
            run = subprocess.run(args, text=True, capture_output=True, env=env,
                                 timeout=20)
            want = expected(case["mode"], case["type"], case["length"],
                            case["shape"], case["seed"])
            got = actual_outcome(run.returncode, run.stdout, run.stderr)
            page, oem, model = offsets(case["length"], case["type"])
            record = dict(case, expected=want, actual=got,
                          exit=run.returncode, page=page, oem_offset=oem,
                          model_offset=model, stdout=run.stdout,
                          stderr=run.stderr, pass_=(want == got))
            records.append(record)
            transcript.write("\n===== " + case["name"] + " =====\n")
            transcript.write("ARGV: " + " ".join(args) + "\n")
            transcript.write(f"EXPECTED: {want}\nACTUAL: {got}\n")
            transcript.write(f"EXIT: {run.returncode}\n")
            transcript.write(f"OFFSETS: page=0x{page:08x} "
                             f"oem={oem if oem is None else hex(oem)} "
                             f"model={model if model is None else hex(model)}\n")
            transcript.write("--- stdout ---\n" + run.stdout)
            transcript.write("--- stderr ---\n" + run.stderr)
            print(("PASS" if want == got else "FAIL"), case["name"], got,
                  flush=True)

    failures = [record for record in records if not record["pass_"]]
    counts = {}
    for record in records:
        counts[record["actual"]] = counts.get(record["actual"], 0) + 1
    summary = {
        "total": len(records),
        "passed": len(records) - len(failures),
        "failed": len(failures),
        "asan_reports": sum(record["actual"].startswith("asan:")
                            for record in records),
        "ubsan_diagnostics": sum("runtime error:" in record["stderr"]
                                 for record in records),
        "outcomes": counts,
        "maximum_declared_length": max(record["length"] for record in records),
        "results_txt": str(RESULTS_TXT),
        "results_json": str(RESULTS_JSON),
    }
    result_document = {
        "schema": 1,
        "model": "ZF10 firmware precheck 0x9b904",
        "runtime": runtime_description,
        "compile_command": compile_cmd,
        "run_prefix": run_prefix,
        "clang_version": clang_version,
        "source_sha256": source_sha256,
        "binary_sha256": binary_sha256,
        "asan_options": asan_options,
        "ubsan_options": ubsan_options,
        "summary": summary,
        "cases": records,
    }
    RESULTS_JSON.write_text(json.dumps(result_document, indent=2) + "\n")
    print("SUMMARY " + json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
