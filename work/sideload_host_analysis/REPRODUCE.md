# Reproduction

Run from the repository root `/Users/smales/Development/zenfone8` on the host only. The scripts require Python 3, Capstone, and Unicorn; they do not install dependencies. The recorded run used Python `3.14.7`, Capstone `5.0.7`, and Unicorn `2.1.4`.

Setting `PYTHONDONTWRITEBYTECODE=1` prevents `__pycache__` creation. Do not run these commands against a device or substitute another firmware artifact: each script checks the expected target SHA-256.

## 1. Regenerate deliverables

```sh
PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/run_verification_suite.py \
  work/recovery_analysis/root/system/bin/recovery \
  --output work/sideload_host_analysis/verify_results.json \
  --random-cases 192
```

Expected summary: 306 cases, 306 oracle passes, 306 digest passes, zero oracle failures, zero unexpected emulation errors, 306 verification failures, zero successes, 39 rejecting-RSA cases, two injected update failures continuing to crypto, and zero natural out-of-bounds update failures.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/run_fuse_suite.py \
  work/recovery_analysis/root/system/lib64/libfusesideload.so \
  work/recovery_analysis/root/system/bin/minadbd \
  --output work/sideload_host_analysis/fuse_results.json
```

Expected summary: 37 cases, 37 oracle passes, zero failures/errors, 15 guard cases and passes, 15 provider reads, 12 socket reads, 13 SHA-256 calls, and two error-only replies.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/generate_disassembly.py \
  work/recovery_analysis/root/system/bin/recovery \
  work/recovery_analysis/root/system/bin/minadbd \
  work/recovery_analysis/root/system/lib64/libfusesideload.so \
  --output work/sideload_host_analysis/disassembly.txt
```

This writes text only. It does not invoke Ghidra, Hopper, REA, a device, a mount, or a real transport.

## 2. Check deterministic, byte-identical reproduction

The following uses a dedicated directory in the approved OpenCode temporary area and compares all three products without altering the retained results.

```sh
CHECK=/private/var/folders/c6/gyqrgq092qgc8jh_nfjh2k8h0000gr/T/opencode/zf10_sideload_repro_check
mkdir -p "$CHECK"

PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/run_verification_suite.py \
  work/recovery_analysis/root/system/bin/recovery \
  --output "$CHECK/verify_results.json" --random-cases 192

PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/run_fuse_suite.py \
  work/recovery_analysis/root/system/lib64/libfusesideload.so \
  work/recovery_analysis/root/system/bin/minadbd \
  --output "$CHECK/fuse_results.json"

PYTHONDONTWRITEBYTECODE=1 python3 work/sideload_host_analysis/generate_disassembly.py \
  work/recovery_analysis/root/system/bin/recovery \
  work/recovery_analysis/root/system/bin/minadbd \
  work/recovery_analysis/root/system/lib64/libfusesideload.so \
  --output "$CHECK/disassembly.txt"

cmp work/sideload_host_analysis/verify_results.json "$CHECK/verify_results.json"
cmp work/sideload_host_analysis/fuse_results.json "$CHECK/fuse_results.json"
cmp work/sideload_host_analysis/disassembly.txt "$CHECK/disassembly.txt"
```

All three `cmp` commands must produce no output and return zero. Byte identity is established for the recorded dependency versions and artifact hashes; other Capstone/Unicorn versions may require a separate comparison.

## 3. Validate summary invariants

```sh
python3 - <<'PY'
import json
from pathlib import Path
root = Path('work/sideload_host_analysis')
v = json.loads((root / 'verify_results.json').read_text())['totals']
f = json.loads((root / 'fuse_results.json').read_text())['totals']
assert v['cases'] == v['oracle_pass'] == v['digest_oracle_pass'] == 306
assert v['oracle_fail'] == v['unexpected_emulation_errors'] == 0
assert v['verify_return_failure'] == 306 and v['verify_return_success'] == 0
assert v['reached_mock_rsa'] == 39
assert v['update_failure_injections'] == 2
assert v['continued_to_crypto_after_injected_update_failure'] == 2
assert v['natural_out_of_bounds_update_failures'] == 0
assert v['continued_to_crypto_after_natural_out_of_bounds_update_failure'] == 0
assert f['cases'] == f['oracle_pass'] == 37
assert f['oracle_fail'] == f['unexpected_emulation_errors'] == 0
assert f['guard_cases'] == f['guard_pass'] == 15
assert f['fail_closed_error_replies'] == 2
print('verified: 306 verifier + 37 FUSE/provider case oracles')
PY
```

## 4. Deliverable boundary

Only new text/source/JSON files under `work/sideload_host_analysis/` are deliverables. Generated package contents, recovered firmware, binaries, object files, compiled harnesses, `__pycache__`, `.pyc`, and `.dSYM` data must not be added to that directory. Temporary AOSP model files remain labeled caches outside the deliverable and are not required by these scripts.

No command here performs a commit, push, device experiment, physical write, package installation, signature forgery, or unlock operation.
