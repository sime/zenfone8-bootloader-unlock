# Command-line conversion analysis artifacts

Read **`REPORT.md`** for the evidence and conclusions. Everything created for
this task is confined to `work/cmdline_analysis/`.

The target is `../raw/zf10_52_linuxloader.efi`, SHA-256
`c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`.

## Reproduce

```sh
python3 run_reproduction.py
```

This performs the raw Capstone assertions, actual-instruction Unicorn tests,
and host C UBSan/ASan tests. Generated host binaries and logs stay under
`results/`; no complete target image is generated or run on a device.

On affected macOS versions the runner uses a host-only ASan startup shim. See
`REPORT.md` section 9 and `asan_dyld_shim_macos.c` for its scope and provenance.

## Main files

- `REPORT.md` — reachable bounds, stack layouts, canary/PC/state conclusions.
- `static_audit.py` — target-byte and direct-caller verification.
- `common.py` — shared stack layouts and thresholds.
- `host_model.c` — instruction-faithful host conversion model.
- `unicorn_harness.py` — raw ARM64 conversion and epilogue emulation.
- `run_reproduction.py` — clean rebuild and complete test runner.
- `results/static_results.json` — machine-readable static evidence.
- `results/unicorn_results.json` — per-case memory and epilogue results.
- `results/host_asan_expected_asus_lock_51.txt` — expected host-model overflow.
- `results/reproduction_results.json` — final step and exit-status inventory.

Negative reachability statements are bounded to the documented direct paths.
The unbounded non-table converter in `0x53540` remains a stated coverage limit,
not an assertion of safety. No device behavior, controlled RET, or unlock is
claimed.
