#!/usr/bin/env python3
"""Re-run and validate the scoped ZF10 host-analysis artifacts."""
from __future__ import annotations

import ast
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
WORK = Path(__file__).resolve().parent
RAW = Path(os.environ.get("ZF10_LOADER", WORK / "raw" / "zf10_52_linuxloader.efi"))
FUNCTION_HASHES = {
    "0x9a6c8": "93f2ec093976a74ded508da4ba227ab841358c4d6784c7ce66690125db9fe9d5",
    "0x3ccc0": "abea289a9fe9fe2cd5344d625882bf1554a6acbf062f474d92d69282bae1ebd9",
    "0x3d0a0": "06290a553fcd0d0b49d59ef4033d622be0a2e3d77e33a104b8392d90a27e2463",
    "0x3d190": "fbb617a32975f1de3747612093242ed27538f6a82f8776a1c9a50fc1d6763916",
    "0x43900": "362bf418020b551e84f985590d2d2b4b68a24955f02198cc19aac6f7996f0719",
    "0x43b20": "0adc26feb3b5b2133c178ea31b354099915536ac39fb6eece2b86ca4a6a97735",
    "0x43c80": "173de6437bac69f05245441c88736b1ee957502adfbc86f12f04d4d28f9eb2d1",
    "0x447f0": "c519a566349398fad09d4f3a9852bf946b33bfe758d222e6ecab431c770bed03",
}
DIRECT_SCANS = (
    "target 0x9a6c8: 0x9a670, 0xa0d44",
    "target 0x3ccc0: 0x2763c, 0xa0118",
    "target 0x3d190: 0x3ceb4",
    "target 0x447f0: 0x3d724",
    "target 0x19070: 0x18dac, 0x18e18",
    "target 0x191e0: 0x18dbc, 0x18e3c",
)
WITNESSES = ("0x110001fa8", "0x110005fa8")
WITNESS_VALUE = "faff1f0000000000"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return sha(path.read_bytes())


def main():
    checks = {}

    def record(name, condition):
        checks[name] = bool(condition)

    image = RAW.read_bytes()
    record("sole_target_sha256", sha(image) == EXPECTED_SHA256)
    scripts = [WORK / name for name in (
        "zf10_sparse_gpt_disasm.py", "zf10_sparse_gpt_emulate.py",
        "zf10_gpt_structured_fuzz.py", "zf10_sparse_gpt_validate.py")]
    for script in scripts:
        try:
            ast.parse(script.read_text(), filename=str(script))
            record(f"syntax_{script.name}", True)
        except SyntaxError:
            record(f"syntax_{script.name}", False)
    try:
        tree = ast.parse(scripts[1].read_text(), filename=str(scripts[1]))
        state_watch = next(
            ast.literal_eval(node.value) for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "STATE_WATCH"
                    for target in node.targets))
    except (StopIteration, SyntaxError, TypeError, ValueError):
        state_watch = {}
    record("state_watch_exact_security_fields", state_watch == {
        "cached_unlock+0xd": 0x2B313D,
        "unlock_critical+0xe": 0x2B313E,
        "verity+0x90": 0x2B31C0,
        "authorization_A+0xd72": 0x2B3EA2,
        "authorization_B+0xd73": 0x2B3EA3,
    })

    env = dict(os.environ, ZF10_LOADER=str(RAW))
    generated = [WORK / name for name in (
        "zf10_sparse_gpt_disasm.txt", "zf10_sparse_gpt_results.json",
        "zf10_sparse_gpt_results.txt", "zf10_sparse_gpt_run.txt",
        "zf10_gpt_structured_fuzz_results.json", "zf10_gpt_structured_fuzz.txt")]
    before = {path.name: file_sha(path) for path in generated}
    disasm = subprocess.run([sys.executable, str(scripts[0])], env=env,
                            text=True, capture_output=True, check=False)
    record("disassembler_exit_zero", disasm.returncode == 0)
    record("disassembly_transcript_reproduced_exactly",
           disasm.stdout == generated[0].read_text())
    emulate = subprocess.run([sys.executable, str(scripts[1])], env=env,
                             text=True, capture_output=True, check=False)
    record("emulation_exit_zero", emulate.returncode == 0)
    record("emulation_run_log_reproduced_exactly",
           emulate.stdout == (WORK / "zf10_sparse_gpt_run.txt").read_text())
    fuzz = subprocess.run([sys.executable, str(scripts[2]), "--count", "1200"], env=env,
                          text=True, capture_output=True, check=False)
    record("structured_fuzz_exit_zero", fuzz.returncode == 0)
    record("structured_fuzz_log_reproduced_exactly",
           fuzz.stdout == (WORK / "zf10_gpt_structured_fuzz.txt").read_text())
    after = {path.name: file_sha(path) for path in generated}
    record("generated_artifacts_deterministic", before == after)

    disassembly = generated[0].read_text()
    for address, digest in FUNCTION_HASHES.items():
        record(f"function_body_hash_{address}",
               f"sha256={digest}" in disassembly and f"0x{int(address, 16):x}" in disassembly)
    for line in DIRECT_SCANS:
        record(f"direct_scan_{line.split(':')[0]}", line in disassembly)

    document = json.loads(generated[1].read_text())
    results = document["results"]
    summary = document["summary"]
    record("result_target_identity", document["target_sha256"] == EXPECTED_SHA256)
    expected_summary = {
        "total": 50, "passed": 50, "failed": 0,
        "sparse_cases": 24, "gpt_cases": 26,
        "gpt_runs_with_witness_events": 14,
        "gpt_mapped_witness_runs": 8, "gpt_unmapped_write_faults": 6,
        "pc_fetch_faults": 0, "mock_accepted_provider_writes": 77,
        "gpt_witness_reads": 0, "unlock_canary_changes": 0,
    }
    for name, expected in expected_summary.items():
        record(f"summary_{name}", summary.get(name) == expected)
    record("all_case_checks_pass", all(r["pass"] for r in results))
    record("no_unlock_canary_change_in_any_case",
           all(not r["unlock_state_host_canary_changes"] for r in results))
    record("no_unexpected_sparse_ram_write",
           all(not r["unexpected_sparse_writes"] for r in results))
    record("no_provider_declared_input_overread",
           all(not r["provider_out_of_declared_input"] for r in results))
    record("no_gpt_witness_readback", all(not r["witness_reads"] for r in results))
    record("no_fetch_fault_or_pc_control_observation",
           all((r["invalid_memory"] or {}).get("operation") != "fetch" for r in results))

    by_name = {r["name"]: r for r in results}
    record("unique_case_names", len(by_name) == len(results))
    for count in (0, 1, 128):
        fault = by_name[f"empty_entries_count{count}_unmapped"]
        invalid = fault["invalid_memory"] or {}
        record(f"empty_{count}_fault_pc", invalid.get("pc") == 0x44D40)
        record(f"empty_{count}_fault_write_address", invalid.get("address") == 0x110001FA8)
        record(f"empty_{count}_fault_precedes_provider", not fault["provider_writes"])
        mapped = by_name[f"empty_entries_count{count}_witness"]
        record(f"empty_{count}_sixteen_witness_events", len(mapped["witness_writes"]) == 16)
        record(f"empty_{count}_exact_destinations",
               list(mapped["witness_values"]) == list(WITNESSES))
        record(f"empty_{count}_exact_geometry_value",
               all(value == WITNESS_VALUE for value in mapped["witness_values"].values()))
        record(f"empty_{count}_mock_completion", mapped["return_value"] == "0x0")
        record(f"empty_{count}_five_mock_writes", len(mapped["provider_writes"]) == 5)
        record(f"empty_{count}_mock_backend_acceptance",
               all(w["accepted"] for w in mapped["provider_writes"]))
        record(f"empty_{count}_flush_logged", len(mapped["provider_flushes"]) == 1)
    for name in ("one_active_entry_safe_control", "active_then_empty_safe_control",
                 "all_128_active_entries_boundary", "block512_active_safe_control",
                 "backup_entries_empty_positive_count_safe_control",
                 "independent_positive_counts_safe_control"):
        record(f"{name}_no_underflow_event", not by_name[name]["witness_writes"])
        record(f"{name}_success_under_mocks", by_name[name]["return_value"] == "0x0")
    for name in ("primary_empty_backup_count128_witness", "primary128_empty_backup1_witness",
                 "primary_active_backup_count0_witness",
                 "primary128_all_active_backup_count0_witness"):
        result = by_name[name]
        record(f"{name}_sixteen_events", len(result["witness_writes"]) == 16)
        record(f"{name}_standard_destinations", list(result["witness_values"]) == list(WITNESSES))
        record(f"{name}_geometry_value",
               all(value == WITNESS_VALUE for value in result["witness_values"].values()))
    zero_count = by_name["primary_active_backup_count0_witness"]
    args = next(e for e in zero_count["events"] if e["kind"] == "gpt_patch_args")
    record("zero_backup_count_reaches_patch", args["entry_count"] == 0)
    record("zero_backup_count_ignores_nonempty_primary_guid",
           args["primary_first_guid"] == "a5" + "00" * 15)
    independent = by_name["independent_positive_counts_safe_control"]
    independent_args = next(e for e in independent["events"] if e["kind"] == "gpt_patch_args")
    record("independent_backup_count_is_loop_bound", independent_args["entry_count"] == 128)
    block512 = by_name["block512_empty_witness"]
    record("block512_exact_destinations",
           list(block512["witness_values"]) == ["0x1100003a8", "0x1100043a8"])
    record("block512_exact_geometry_value",
           all(value == "dcff1f0000000000" for value in block512["witness_values"].values()))
    block512_fault = by_name["block512_empty_unmapped"]["invalid_memory"] or {}
    record("block512_unmapped_first_store", block512_fault.get("address") == 0x1100003A8)
    rejected = by_name["provider_write_rejection"]
    record("gpt_provider_rejection_attempt_logged", len(rejected["provider_writes"]) == 1)
    record("gpt_provider_rejection_not_accepted", not rejected["provider_writes"][0]["accepted"])
    record("gpt_provider_rejection_no_flush", not rejected["provider_flushes"])
    record("sparse_provider_rejection_not_accepted",
           not by_name["provider_rejection"]["provider_writes"][0]["accepted"])
    record("fill_allocation_exact_sparse_block_size",
           by_name["fill_valid_two_blocks"]["mallocs"] == [{"size": 512, "success": True}])

    fuzz_document = json.loads((WORK / "zf10_gpt_structured_fuzz_results.json").read_text())
    expected_fuzz = {
        "count": 1200, "raw_cases": 600, "structured_cases": 600,
        "unique_input_count": 1008, "unchanged_base_cases": 74,
        "provider_attempts": 5326, "mock_accepted_writes": 5317,
        "provider_flushes": 1058, "witness_reads": 0, "unlock_canary_changes": 0,
        "unexpected_gpt_write_cases": 0, "anomaly_count": 0,
        "outcomes": {"patch_returned_0x0": 1058,
                     "patch_returned_0x800000000000000a": 9,
                     "rejected_or_faulted": 133},
        "witness_event_counts": {"0": 195, "16": 1005},
        "status": "PASS",
    }
    record("fuzz_target_identity", fuzz_document["target_sha256"] == EXPECTED_SHA256)
    record("fuzz_fixed_seed", fuzz_document["seed"] == "ZF10-GPT-0x447f0-v1")
    for name, expected in expected_fuzz.items():
        record(f"fuzz_{name}", fuzz_document.get(name) == expected)
    record("fuzz_patch_coverage", fuzz_document["functions_reached"].get("0x447f0") == 1067)
    record("fuzz_all_parser_entry_coverage",
           all(fuzz_document["functions_reached"].get(address) == 1200
               for address in ("0x3ccc0", "0x3d190", "0x43c80")))
    record("fuzz_unique_case_names_and_recorded_hash_uniqueness",
           len({r["name"] for r in fuzz_document["cases"]}) == 1200 and
           len({r["input_sha256"] for r in fuzz_document["cases"]}) ==
           fuzz_document["unique_input_count"])
    record("fuzz_no_anomalies_or_unlock_changes",
           not fuzz_document["anomalies"] and
           all(not r["unlock_canary_changes"] for r in fuzz_document["cases"]))

    output = {
        "schema": 1,
        "target": str(RAW),
        "target_sha256": EXPECTED_SHA256,
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks_passed": sum(checks.values()),
        "checks_total": len(checks),
        "checks": checks,
        "artifact_sha256_before": before,
        "artifact_sha256_after": after,
        "environment": {
            "python": platform.python_version(),
            "capstone": version("capstone"),
            "unicorn": version("unicorn"),
            "platform": platform.platform(),
        },
        "commands": [
            f"ZF10_LOADER={RAW} python3 {scripts[0]}",
            f"ZF10_LOADER={RAW} python3 {scripts[1]}",
            f"ZF10_LOADER={RAW} python3 {scripts[2]} --count 1200",
        ],
        "boundary": "Host-only revalidation; no attached-device action or physical persistence claim",
    }
    text = json.dumps(output, indent=2) + "\n"
    (WORK / "zf10_sparse_gpt_validation.json").write_text(text)
    print(text, end="")
    return 0 if output["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
