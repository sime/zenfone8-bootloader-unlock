#!/usr/bin/env python3
"""Rebuild and rerun every host-side check for this analysis.

The target is read-only.  Generated host binaries and logs stay in results/.
On macOS 26.4+, the bundled host-only dyld shim prevents the documented older
ASan runtime startup deadlock; it is never applied to target firmware.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys

import capstone
import unicorn

from common import (
    ANALYSIS_DIR, EXPECTED_SHA256, GENERATED, LAYOUT_BY_KEY, RESULTS, TARGET,
)


class Runner:
    def __init__(self) -> None:
        self.records: list[dict] = []
        self.analysis_lines: list[str] = []

    def run(self, command: list[str], *, label: str, env: dict | None = None,
            stdout_path: Path | None = None, expected_nonzero: bool = False,
            timeout: int = 120) -> subprocess.CompletedProcess:
        print(f"[{label}] {' '.join(shlex.quote(part) for part in command)}", flush=True)
        try:
            result = subprocess.run(
                command, cwd=ANALYSIS_DIR, env=env, capture_output=True,
                text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            self.records.append({
                "label": label, "command": command, "status": "timeout",
                "timeout_seconds": timeout,
            })
            raise RuntimeError(f"{label} timed out after {timeout}s") from error
        combined = result.stdout + result.stderr
        if stdout_path is not None:
            stdout_path.parent.mkdir(parents=True, exist_ok=True)
            # Keep diagnostic content while avoiding generator/runtime trailing
            # whitespace that would make the retained evidence fail diff checks.
            stdout_path.write_text("\n".join(line.rstrip() for line in combined.split("\n")))
        else:
            self.analysis_lines.append(f"$ {label}: {' '.join(command)}\n{combined}")
        okay = result.returncode != 0 if expected_nonzero else result.returncode == 0
        self.records.append({
            "label": label,
            "command": command,
            "return_code": result.returncode,
            "status": "pass" if okay else "fail",
            "expected_nonzero": expected_nonzero,
            "stdout_path": str(stdout_path.relative_to(ANALYSIS_DIR)) if stdout_path else None,
            "stderr_bytes": len(result.stderr.encode()),
        })
        if not okay:
            raise RuntimeError(
                f"{label} exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result


def sanitizer_environment(shim: Path | None) -> dict[str, str]:
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1:abort_on_error=1:symbolize=1"
    env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    if shim is not None:
        env["DYLD_INSERT_LIBRARIES"] = str(shim)
    return env


def main() -> None:
    GENERATED.mkdir(parents=True, exist_ok=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    build = RESULTS / "build"
    build.mkdir(parents=True, exist_ok=True)
    runner = Runner()
    cc = os.environ.get("CC", "clang")

    runner.run([sys.executable, "static_audit.py"], label="static raw-byte audit")
    runner.run([sys.executable, "generate_c_layouts.py"], label="generate shared C layouts")
    runner.run([sys.executable, "unicorn_harness.py"], label="Unicorn raw instructions")

    common_flags = [
        "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-pedantic",
        "-fno-omit-frame-pointer", "-Igenerated",
    ]
    ubsan = build / "host_model_ubsan"
    asan_ubsan = build / "host_model_asan_ubsan"
    runner.run(
        [cc, *common_flags, "-fsanitize=undefined", "-fno-sanitize-recover=all",
         "host_model.c", "-o", str(ubsan)],
        label="compile UBSan model",
    )
    runner.run(
        [cc, *common_flags, "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
         "host_model.c", "-o", str(asan_ubsan)],
        label="compile ASan+UBSan model",
    )

    shim = None
    if sys.platform == "darwin":
        shim = build / "asan_dyld_shim.dylib"
        runner.run(
            [cc, "-dynamiclib", "-O2", "-Wall", "-Wextra", "-Werror",
             "asan_dyld_shim_macos.c", "-o", str(shim)],
            label="compile host-only macOS ASan startup shim",
        )
    env = sanitizer_environment(shim)

    runner.run([str(ubsan), "matrix"], label="UBSan 66-case matrix",
               env=env, stdout_path=RESULTS / "host_matrix_ubsan.txt")
    runner.run([str(asan_ubsan), "matrix"], label="ASan+UBSan 66-case padded matrix",
               env=env, stdout_path=RESULTS / "host_matrix_asan_ubsan.txt")
    ubsan_matrix = (RESULTS / "host_matrix_ubsan.txt").read_text()
    asan_matrix = (RESULTS / "host_matrix_asan_ubsan.txt").read_text()
    if len(ubsan_matrix.splitlines()) != 66 or ubsan_matrix != asan_matrix:
        raise RuntimeError("sanitizer matrices must each contain the same 66 observations")

    exact_records = []
    safe_log = []
    exact_cases = []
    for key in ("shared_crc_hash", "update_cmdline", "get_pmic", "write_pmic", "force_dtid"):
        exact_cases.extend((key, n) for n in LAYOUT_BY_KEY[key]["max_suffixes"])
    exact_cases.extend(("asus_lock", n) for n in (0, 35, 36, 40, 44, 47))
    for key, n in exact_cases:
        result = runner.run(
            [str(asan_ubsan), "exact", key, str(n)],
            label=f"ASan exact in-frame {key} n={n}", env=env,
        )
        safe_log.append(f"$ exact {key} {n}\n{result.stdout}{result.stderr}")
        exact_records.append({
            "layout": key, "n": n, "return_code": result.returncode,
            "expected": "pass", "observed": "pass",
        })
    (RESULTS / "host_exact_safe_asan_ubsan.txt").write_text("\n".join(safe_log))

    expected = runner.run(
        [str(asan_ubsan), "exact", "asus_lock", "51"],
        label="ASan expected exact-frame asus_lock n=51 overflow",
        env=env, stdout_path=RESULTS / "host_asan_expected_asus_lock_51.txt",
        expected_nonzero=True,
    )
    evidence = expected.stdout + expected.stderr
    if "AddressSanitizer" not in evidence or "heap-buffer-overflow" not in evidence:
        raise RuntimeError("nonzero asus-lock run did not contain the expected ASan overflow report")
    exact_records.append({
        "layout": "asus_lock", "n": 51, "return_code": expected.returncode,
        "expected": "ASan heap-buffer-overflow", "observed": "ASan heap-buffer-overflow",
    })
    (RESULTS / "host_exact_results.json").write_text(json.dumps(exact_records, indent=2) + "\n")

    version_text = runner.run([cc, "--version"], label="compiler version")
    tools = {
        "python": sys.version,
        "platform": platform.platform(),
        "compiler_command": cc,
        "compiler_version": version_text.stdout.strip(),
        "capstone": capstone.__version__,
        "unicorn": unicorn.__version__,
        "target_sha256": hashlib.sha256(TARGET.read_bytes()).hexdigest(),
        "target_sha256_matches": hashlib.sha256(TARGET.read_bytes()).hexdigest() == EXPECTED_SHA256,
        "macos_asan_startup_shim_used": shim is not None,
        "macos_shim_scope": "host sanitizer processes only; not target firmware",
        "leak_detection_disabled_for_cross_platform_reproduction": True,
    }
    assert tools["target_sha256_matches"]
    (RESULTS / "tool_versions.json").write_text(json.dumps(tools, indent=2) + "\n")
    (RESULTS / "reproduction_commands.txt").write_text("\n".join(runner.analysis_lines))
    (RESULTS / "reproduction_results.json").write_text(json.dumps(runner.records, indent=2) + "\n")
    print(f"PASS: {len(runner.records)} reproduction steps; target hash preserved")


if __name__ == "__main__":
    main()
