#!/usr/bin/env python3
"""Run the independent sparse/GPT model, corpus oracle, and sanitizer checks.

The model is host-only. WRITE_ATTEMPT records are media-call models, not proof
of device I/O. GPT safe mode records but suppresses out-of-allocation stores;
the unsafe mode in the separate negative control intentionally attempts one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from typing import Any

from corpus import Case, all_cases, expect

HERE = Path(__file__).resolve().parent
RUNTIME = HERE / ".runtime"
CORPUS = RUNTIME / "corpus"
RESULTS_TXT = HERE / "model_results.txt"
RESULTS_JSON = HERE / "model_results.json"
SIMULATOR_UDID = os.environ.get(
    "SPARSE_GPT_SIMULATOR_UDID", "4FD994AC-419D-4985-A8A4-4BA7F73E12C9"
)
TARGET = HERE.parent / "raw" / "zf10_52_linuxloader.efi"
TARGET_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
ASAN_OPTIONS = "detect_leaks=0:halt_on_error=1:symbolize=0"
UBSAN_OPTIONS = "print_stacktrace=1:halt_on_error=1"


def prepare(cases: list[Case]) -> dict[str, Path]:
    if RUNTIME.exists():
        shutil.rmtree(RUNTIME)
    CORPUS.mkdir(parents=True)
    paths: dict[str, Path] = {}
    for case in cases:
        path = CORPUS / f"{case.kind}-{case.name}.bin"
        path.write_bytes(case.data)
        paths[case.name] = path
    return paths


def checked(command: list[str]) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(command, text=True, capture_output=True)
    if completed.returncode:
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise SystemExit(completed.returncode)
    return completed


def build_runtime(backend: str, image: str) -> tuple[list[str], str, list[str], str]:
    """Return compile command, compiler version, case prefix, runtime label."""
    common = [
        "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
        "-Wall", "-Wextra", "-Werror",
    ]
    if backend in ("docker", "simulator"):
        common += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    elif backend == "ubsan":
        common += ["-fsanitize=undefined", "-fno-sanitize-recover=all"]
    if backend in ("host", "ubsan"):
        binary = RUNTIME / f"model_{backend}"
        command = ["clang", *common, str(HERE / "model.c"), "-o", str(binary)]
        checked(command)
        version = checked(["clang", "--version"]).stdout
        prefix = [str(binary)]
        label = "native macOS arm64 host"
        if backend == "ubsan":
            label += " with UndefinedBehaviorSanitizer"
        else:
            label += " without sanitizers (oracle comparison only)"
        return command, version, prefix, label
    if backend == "simulator":
        binary = RUNTIME / "model_sim"
        command = [
            "xcrun", "--sdk", "iphonesimulator", "clang", "-arch", "arm64",
            "-mios-simulator-version-min=16.0", *common, str(HERE / "model.c"),
            "-o", str(binary),
        ]
        checked(command)
        version = checked(command[:4] + ["--version"]).stdout
        prefix = ["xcrun", "simctl", "spawn", "--standalone", SIMULATOR_UDID,
                  str(binary)]
        return command, version, prefix, f"iOS Simulator {SIMULATOR_UDID}"

    build = ["docker", "build", "--platform", "linux/arm64", "-t", image,
             "-f", str(HERE / "Dockerfile.sanitizer"), str(HERE)]
    checked(build)
    base = [
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-v", f"{HERE}:/audit", "-w", "/audit", image,
    ]
    command = base + ["clang", *common, "model.c", "-o", ".runtime/model_linux"]
    checked(command)
    version = checked(base + ["clang", "--version"]).stdout
    prefix = [
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "-e", f"ASAN_OPTIONS={ASAN_OPTIONS}",
        "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
        "-v", f"{HERE}:/audit", "-w", "/audit", image,
        ".runtime/model_linux",
    ]
    return command, version, prefix, f"Linux arm64 Docker image {image}"


def case_argv(case: Case, path: Path, backend: str, *, unsafe: bool = False) -> list[str]:
    rendered_path = Path("/audit") / path.relative_to(HERE) if backend == "docker" else path
    if case.kind == "sparse":
        argv = ["sparse", str(rendered_path), str(case.partition), str(case.io_block)]
        if case.fail_after is not None:
            argv.append(str(case.fail_after))
        return argv
    if case.kind == "gpt-header":
        return ["gpt-header", str(rendered_path), str(case.partition),
                str(case.io_block), "1"]
    if case.kind == "gpt-repair":
        return ["gpt-repair", str(rendered_path), str(case.partition), str(case.io_block),
                "unsafe" if unsafe else "safe"]
    raise ValueError(case.kind)


def key_values(text: str, prefix: str) -> dict[str, str]:
    line = next((line for line in text.splitlines() if line.startswith(prefix)), "")
    return dict(re.findall(r"([a-z_]+)=([^ ]+)", line))


def observed(case: Case, stdout: str) -> dict[str, Any]:
    result = key_values(stdout, "RESULT ")
    if not result:
        raise ValueError(f"missing RESULT in {stdout!r}")
    answer: dict[str, Any] = {
        "accepted": result["accepted"] == "1", "reason": result["reason"],
    }
    if case.kind == "sparse":
        answer.update(writes=int(result["writes"]),
                      source_read=int(result["source_read"]),
                      ram_written=int(result["ram_written"]))
    elif case.kind == "gpt-repair":
        answer.update(store_ops=int(result["store_ops"]),
                      committed_stores=int(result["committed_stores"]),
                      oob=result["oob"] == "1")
    return answer


def expected(case: Case) -> dict[str, Any]:
    ref = expect(case)
    answer: dict[str, Any] = {"accepted": ref.accepted, "reason": ref.reason}
    if case.kind == "sparse":
        answer.update(writes=ref.writes, source_read=ref.source_read,
                      ram_written=ref.ram_written)
    elif case.kind == "gpt-repair":
        # All repair inputs have valid primary headers and reach the modeled
        # store loop.  Safe mode commits only in-allocation stores.
        bad = ref.reason == "zero-index-underflow"
        answer.update(accepted=True, store_ops=ref.ram_written,
                      committed_stores=0 if bad else ref.ram_written, oob=bad)
    return answer


def invoke(command: list[str], env: dict[str, str], timeout: float) -> dict[str, Any]:
    try:
        run = subprocess.run(command, text=True, capture_output=True,
                             env=env, timeout=timeout)
        return {"exit": run.returncode, "stdout": run.stdout,
                "stderr": run.stderr, "failure": None}
    except subprocess.TimeoutExpired as error:
        stdout = error.stdout or ""
        stderr = error.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode(errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        return {"exit": None, "stdout": stdout, "stderr": stderr,
                "failure": f"timeout after {timeout}s"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=("docker", "simulator", "host", "ubsan"),
                        default="docker")
    parser.add_argument("--docker-image", default="zf10-sparse-gpt-sanitize:bookworm")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--only", help="run one named corpus case")
    parser.add_argument("--keep-runtime", action="store_true",
                        help="keep .runtime corpus, executable, and dSYM after success")
    args = parser.parse_args()
    target_digest = hashlib.sha256(TARGET.read_bytes()).hexdigest()
    if target_digest != TARGET_SHA256:
        raise SystemExit(f"target SHA-256 mismatch: {target_digest}")
    cases = all_cases()
    if args.only:
        cases = [case for case in cases if case.name == args.only]
        if len(cases) != 1:
            raise SystemExit(f"unknown case: {args.only}")
    paths = prepare(cases)
    compile_command, clang_version, prefix, runtime = build_runtime(
        args.backend, args.docker_image)
    env = os.environ.copy()
    env.update(ASAN_OPTIONS=ASAN_OPTIONS, UBSAN_OPTIONS=UBSAN_OPTIONS,
               SIMCTL_CHILD_ASAN_OPTIONS=ASAN_OPTIONS,
               SIMCTL_CHILD_UBSAN_OPTIONS=UBSAN_OPTIONS)
    records: list[dict[str, Any]] = []
    with RESULTS_TXT.open("w") as transcript:
        transcript.write(f"RUNTIME: {runtime}\n")
        transcript.write("COMPILE: " + shlex.join(compile_command) + "\n")
        transcript.write(clang_version)
        transcript.write(f"TARGET_SHA256: {target_digest}\n")
        transcript.write("MODEL_SOURCE_SHA256: " +
                         hashlib.sha256((HERE / "model.c").read_bytes()).hexdigest() + "\n")
        transcript.write("CORPUS_SOURCE_SHA256: " +
                         hashlib.sha256((HERE / "corpus.py").read_bytes()).hexdigest() + "\n")
        transcript.write(f"ASAN_OPTIONS={ASAN_OPTIONS}\nUBSAN_OPTIONS={UBSAN_OPTIONS}\n")
        transcript.write("BOUNDARY: host model only; media writes are mocked attempts; "
                         "safe repair mode suppresses out-of-allocation stores\n")
        transcript.flush()
        for case in cases:
            command = prefix + case_argv(case, paths[case.name], args.backend)
            want = expected(case)
            result = invoke(command, env, args.timeout)
            try:
                got = observed(case, result["stdout"])
                failure = result["failure"]
            except ValueError as error:
                got, failure = {}, str(error)
            diagnostics = []
            if "ERROR: AddressSanitizer" in result["stderr"]:
                diagnostics.append("asan")
            if "runtime error:" in result["stderr"]:
                diagnostics.append("ubsan")
            passed = (got == want and result["exit"] == 0 and
                      not diagnostics and not failure)
            record = {
                "name": case.name, "kind": case.kind, "note": case.note,
                "input_sha256": case.sha256, "input_size": len(case.data),
                "partition": case.partition, "io_block": case.io_block,
                "fail_after": case.fail_after, "argv": command,
                "expected": want, "observed": got, **result,
                "diagnostics": diagnostics, "pass": passed,
            }
            records.append(record)
            transcript.write(f"\n===== {case.kind}/{case.name} =====\n")
            transcript.write("ARGV: " + shlex.join(command) + "\n")
            transcript.write("EXPECTED: " + json.dumps(want, sort_keys=True) + "\n")
            transcript.write("OBSERVED: " + json.dumps(got, sort_keys=True) + "\n")
            transcript.write(f"EXIT: {result['exit']}\nFAILURE: {failure}\n")
            transcript.write("--- stdout ---\n" + result["stdout"])
            transcript.write("--- stderr ---\n" + result["stderr"])
            transcript.flush()
            print(("PASS" if passed else "FAIL"), case.name,
                  failure or got.get("reason", "no-result"), flush=True)

        negative = None
        if not args.only and args.backend in ("docker", "simulator"):
            case = next(case for case in all_cases()
                        if case.kind == "gpt-repair" and case.name == "empty_first_count_1")
            path = CORPUS / f"{case.kind}-{case.name}.bin"
            path.write_bytes(case.data)
            command = prefix + case_argv(case, path, args.backend, unsafe=True)
            result = invoke(command, env, args.timeout)
            attempted = "action=store" in result["stdout"]
            asan = "AddressSanitizer" in result["stderr"]
            passed = (result["exit"] not in (0, None) and attempted and asan and
                      "RESULT " not in result["stdout"] and not result["failure"])
            negative = {"name": "unsafe_empty_first_count_1", "argv": command,
                        **result, "first_store_attempted": attempted,
                        "asan_diagnostic": asan, "pass": passed}
            transcript.write("\n===== intentional unsafe negative control =====\n")
            transcript.write("ARGV: " + shlex.join(command) + "\n")
            transcript.write(json.dumps(negative, indent=2) + "\n")
            transcript.flush()
            print(("PASS" if passed else "FAIL"), negative["name"],
                  f"exit={result['exit']} asan={asan}", flush=True)

    failures = [record["name"] for record in records if not record["pass"]]
    if negative is not None and not negative["pass"]:
        failures.append(negative["name"])
    by_kind: dict[str, int] = {}
    reasons: dict[str, int] = {}
    for record in records:
        by_kind[record["kind"]] = by_kind.get(record["kind"], 0) + 1
        reason = str(record["observed"].get("reason", "no-result"))
        reasons[reason] = reasons.get(reason, 0) + 1
    summary = {
        "total": len(records), "passed": len(records) - sum(not r["pass"] for r in records),
        "failed": len(failures), "failures": failures,
        "cases_by_kind": by_kind, "reasons": dict(sorted(reasons.items())),
        "accepted": sum(bool(record["observed"].get("accepted")) for record in records),
        "zero_index_underflow": sum(
            record["observed"].get("reason") == "zero-index-underflow" for record in records),
        "within_entry_array": sum(
            record["observed"].get("reason") == "within-entry-array" for record in records),
        "safe_suite_asan_reports": sum("asan" in record["diagnostics"] for record in records),
        "safe_suite_ubsan_diagnostics": sum("ubsan" in record["diagnostics"] for record in records),
        "unsafe_negative_control": None if negative is None else {
            "pass": negative["pass"], "exit": negative["exit"],
            "asan_diagnostic": negative["asan_diagnostic"],
        },
        "persistence_demonstrated": False, "pc_control_demonstrated": False,
    }
    document = {
        "schema": 1, "runtime": runtime, "target_sha256": target_digest,
        "model": "host-only independent arithmetic model",
        "compile_command": compile_command, "clang_version": clang_version,
        "asan_options": ASAN_OPTIONS, "ubsan_options": UBSAN_OPTIONS,
        "evidence_boundary": "Mock media attempts only; safe GPT mode suppresses OOB stores",
        "summary": summary, "cases": records, "negative_control": negative,
    }
    RESULTS_JSON.write_text(json.dumps(document, indent=2) + "\n")
    print("SUMMARY " + json.dumps(summary, sort_keys=True))
    if not failures and not args.keep_runtime:
        shutil.rmtree(RUNTIME)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
