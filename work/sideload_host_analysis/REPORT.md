# ZF10 `.52` host-only `verify_file` and sideload/FUSE analysis

**Date:** 2026-11-30<br>
**Scope:** Deferred host-only pre-verification research for `work/RECOVERY_SIDELOAD_AUDIT.md` §7 P0/P1.<br>
**Deliverable:** Reproduction harnesses, deterministic observations, and bounded text disassembly only.

## 1. Evidence rules and headline

- **[S]** means a direct observation of hash-verified shipped AArch64 instructions.
- **[E]** means an observation from executing selected shipped instructions under Unicorn with explicitly mocked interfaces. It is not a device result.
- **[I]** means a bounded interpretation. It is not proof of runtime exploitability.
- AOSP `android-13.0.0_r74` source cached in approved OpenCode temporary storage was used only as a labeled behavioral model. It is not evidence for an ASUS-specific result and is not claimed to be the exact shipped source.
- Addresses in this report and `disassembly.txt` are **ELF virtual addresses**. For recovery/minadbd, the earlier Ghidra convention is ELF VA + `0x100000`.

**Headline:** the tests resolved parser/hash-callback behavior, FUSE size/count gates, block consistency, zero filling, and transport failure handling. They also exposed a real 64-to-32-bit block-count narrowing observation. They did **not** establish an accepted forged signature, an unsigned installation, a physical write, or a bootloader-unlock primitive. **[S/E/I]**

## 2. Artifact identity

| Artifact | SHA-256 |
|---|---|
| `work/recovery_analysis/root/system/bin/recovery` | `487ee127f4d939eb43cb4e6fc249c0fc6943f70fc0ae9c4738eb6a6b553de7da` |
| `work/recovery_analysis/root/system/bin/minadbd` | `ef774bc704808bba58bc1098c23badc8ca1e630d4def3f83210997e22d10e0ea` |
| `work/recovery_analysis/root/system/lib64/libfusesideload.so` | `8db54a660c27ba54a7e43a9b0c00dd91ca1df0883be4cd93bc5d4b9f95935683` |

Every generator checks the expected digest before analysis. No artifact was copied into this deliverable.

## 3. Methods and mock boundary

### Shipped instruction selection

| Target | ELF VA / range | Role |
|---|---|---|
| recovery `verify_file` | `[0x1ced5c,0x1cfc6c)` (Ghidra entry `0x2ced5c`) | Footer, EOCD, ASN.1, package-hash and key-iteration control flow |
| recovery callback emplacement | `0x1cfc90–0x1cfca4`, stride update at `0x1cfcac` | Hash-callback object layout |
| minadbd `RunAdbFuseSideload` | entry `0x11408` (Ghidra `0x111408`) | Argument and signed-size gates |
| libfusesideload initializer | entry `0x6238`; post-count sentinel `0x6300` | Block-size, block-count, and hash-vector initialization |
| libfusesideload `fetch_block` | `[0x6d10,0x6fa8)` | Provider read, padding, hashing, and consistency checks |
| libfusesideload read slice | entry `0x6534`, reply blocks near `0x6a80` | Request slicing and captured FUSE replies |
| minadbd ADB provider | `0x12448`; exact-read helper `0x1251c` | Numeric block request and exact transport reads |

### Explicitly mocked operations

- Package reads, sizes, seeks/updates as exposed by the package interface, imported SHA implementations, and RSA/ECDSA calls. RSA and ECDSA always reject. No private key or accepted signature exists in the tests.
- FUSE provider calls, vector allocation, `umount2`, SHA-256, memory primitives, and `write`/`writev` reply capture.
- ADB request writes and socket reads, including deterministic fragmentation, EOF, `EINTR`, and other errors.
- The initializer stops at named gate/sentinel addresses. Reaching `0x6300` does not execute the subsequent FUSE-opening call and is not a successful function return.

No real block device, `/dev/fuse`, mount, socket, installer, update engine, physical partition, donor/unlocked ZF10, ASUS key/token, downgrade/RSA/EDL route, or Hopper session was used.

## 4. `verify_file` findings

### 4.1 Correct hash-callback layout and digest oracle

**[S]** The emplacement code copies the 16-byte `{hash function, context}` pair to callback-object offset `+8` and advances the destination vector by `0x30` bytes. The keyed update callback therefore uses 48-byte objects with the relocated SHA target at `+8`; the earlier 32-byte/`+24` interpretation was a harness defect, not shipped behavior.

**[E]** After that correction, all **306/306 digest assertions** pass. Assertions independently accumulate the bytes delivered by successful package updates and compare the 32-byte value presented to the RSA/ECDSA mocks. Updates record exactly `["sha256"]` for the keyed SHA-256 cases and no callbacks for the empty-key case. The previous empty-callback/empty-SHA results are superseded by `verify_results.json`.

### 4.2 Directed coverage and final verification result

**[E]** The 306-case run has 306 oracle passes, zero oracle failures, and zero unexpected emulation errors:

- sizes 0–5; footer markers; signature-start/comment/EOCD inconsistencies; duplicate or misplaced EOCD markers;
- the maximum 16-bit comment boundary;
- every truncation and every single-byte zeroing mutation of the minimal accepted ASN.1 shape, plus directed length encodings and 192 deterministic DER-confined mutations;
- short reads and explicit read failures, declared-size mismatch, and an empty trusted-key vector;
- exact SHA-update boundaries at signed lengths `16 MiB - 1`, `16 MiB`, and `16 MiB + 1`, producing update lengths `[16777215]`, `[16777216]`, and `[16777216, 1]`;
- cryptographically invalid but structurally accepted inputs that reach the always-rejecting RSA mock.

All **306** cases returned verification failure (`1`), **39** reached the rejecting RSA mock, and **zero** returned verification success. This establishes the tested rejection/control-flow behavior under the mocks; it does not claim that a real trusted key accepted anything.

The retained address set hits **415 of 964** static instruction positions in the `verify_file` range. This is address coverage, not complete CFG/path coverage, and imported logging/crypto implementations are outside that claim.

### 4.3 Ignored hash-update failures

**[S/E]** The shipped caller does not consume the boolean result of `UpdateHashAtOffset`. Two deliberately injected update failures continued to the always-rejecting RSA call:

1. failure of the first update;
2. failure of the second update after a successful 16 MiB first update.

The digest oracle still matched the bytes actually accumulated. The totals separate these two injected failures from **zero natural out-of-bounds update failures** and **zero natural-out-of-bounds cases continuing to crypto** in the final corpus.

This observed ignored return value is not, by itself, a signature bypass. No accepted forgery was produced, and every crypto mock rejected. A signature-bypass claim would require independent evidence of verification acceptance.

## 5. Sideload/FUSE findings

### 5.1 Host-facing numeric gates

**[S]** `RunAdbFuseSideload` requires exactly two 24-byte string objects (`0x30` bytes of vector storage). Its numeric paths require a positive signed-64-bit file size and a block size representable as, and greater than zero in, signed int32 before the FUSE/install calls.

**[S/E]** The downstream library independently accepts block sizes only in **`0x1000..0x400000`** (4096–4,194,304). The initializer tests confirm rejection at 4095 and 4,194,305 and the boundary paths at 4096 and 4,194,304. A direct library file size of zero follows its zero-size branch, but minadbd's separate positive-file-size gate must not be conflated with that direct fixture.

### 5.2 Count arithmetic and narrowing

**[S]** For nonzero file size, the library computes `ceil(file_size / block_size)` in 64-bit arithmetic, stores `w2` (the low 32 bits), compares `w2` against `0x40000`, and uses the zero-extended low 32 bits for hash-vector initialization. Ordinarily, more than 262,144 blocks is rejected and the accepted count has one 32-byte digest slot per block.

The 13 initializer cases confirmed the ordinary boundary at 262,144/262,145 blocks and these wrap cases with 4096-byte blocks:

| 64-bit quotient | Stored/checked count | Observed initialization path |
|---:|---:|---|
| `2^32` | 0 | Passed the count gate; no hash-vector append call |
| `2^32 + 1` | 1 | Passed the count gate; one 32-byte digest slot requested |
| `2^32 + 0x40001` | 262,145 | Rejected by the narrowed count gate |

These are instruction-level arithmetic and mocked-allocation observations. Passing the sentinel does not establish FUSE startup, mounting, installation, memory safety, or verification acceptance.

### 5.3 Block fetch, consistency, and read replies

**[E]** The block/read tests show:

- a cached current block returns without another provider or SHA call;
- an out-of-range block zero-fills the block buffer without a provider or hash call;
- the final 904-byte host fragment of a 5000-byte file is zero padded to 4096 bytes, and SHA-256 covers the complete padded block;
- a provider failure returns `-EIO` without hashing or committing the block/digest;
- a first-seen digest is learned, identical repeated bytes pass, and changed repeated bytes return `-EIO`, preserve the original saved digest, and invalidate the current-block cache;
- one-block and cross-block reads return the requested byte ranges; cross-block replies use separate payload vectors;
- bytes past the declared file size read as zeroes in the tested within-last-block and cross-block requests;
- a second-block provider disconnect or hash mismatch emits only a 16-byte `-EIO` FUSE header, not a partial success payload.

All **15 block/read cases with guard bytes** passed their guard assertions. Zero Unicorn invalid-memory errors occurred in the modeled slices. This is not a proof of memory safety outside the fixtures or imported/mock boundaries.

### 5.4 Direct fixtures for narrowed-state reads

**[E]** Two separately labeled fixtures initialize the same `file_size`/`file_blocks` fields produced by the narrowing observations:

- stored count zero: a 64-byte read returned zeroes, with no provider or SHA call;
- stored count one: a 32-byte read crossing the first block returned four supplied bytes followed by 28 zeroes, with only one provider fetch.

These fixtures isolate post-narrowing read semantics. They are deliberately **not** represented as continuous initializer-to-FUSE-startup-to-read execution, package verification, or installation. In particular, no conclusion is made about what a full recovery process would do with such a declared package.

### 5.5 ADB transport behavior

**[E]** The nine provider cases captured the numeric block argument and `%08u` format at the mocked request-write boundary, then executed the shipped exact-read helper. `host_modeled_request_text` in the JSON is host-rendered; it is not a capture of the unexecuted `WriteFdFmt` implementation. The transport cases show:

- one exact read and fragmented reads complete only after all requested bytes arrive;
- request read lengths shrink to the remaining byte count, with no extra read after completion;
- zero-length input performs no socket read;
- immediate EOF and partial-data-then-EOF fail;
- a non-`EINTR` error fails;
- `EINTR` is retried, but retry followed by EOF still fails;
- request-write failure returns before any socket read.

The provider exposes only a boolean to `fetch_block`, so transport truncation/disconnect is modeled at this boundary rather than mislabeled as a separate internal `fetch_block` socket operation.

## 6. Final totals and security boundary

| Suite | Result |
|---|---|
| `verify_file` | 306 cases; 306 oracle and digest passes; 0 unexpected emulation errors; 306 verification failures; 0 successes |
| FUSE/provider | 37 cases; 37 oracle passes; 0 unexpected emulation errors; 15 provider reads; 12 mocked socket reads; 13 SHA-256 calls |

Across both suites, **343/343 case oracles pass**. These passing oracles mean the observations matched the recovered shipped behavior; they do not mean packages passed Android package verification.

**[I] Bounded conclusion:** the block-count narrowing deserves to remain a concrete arithmetic/resource-semantics finding for future isolated analysis. Its demonstrated effects are limited to the initializer gate/allocation behavior and direct narrowed-state zero-fill reads above. There is no demonstrated write, OTA acceptance, installation, signature bypass, unlock-state mutation, or controlled unlock. Error, truncation, corruption, and resource behavior must not be relabeled as an unlock primitive.

## 7. Unresolved coverage

- No real trusted-key acceptance test or valid ASUS signature was attempted.
- ASN.1 helper internals, cryptographic implementations, ZIP64, every arithmetic edge, and full CFG/path coverage remain unresolved.
- Full minadbd command/connection state machines, disconnect/cancellation timing, recovery early exit, FUSE daemon startup, mount behavior, installer callbacks, and update-engine writes were not executed.
- The wrapped count was not dynamically carried through real startup into a full package verification.
- Host memory mocks cannot establish kernel FUSE behavior, process-level allocation limits, device enforcement, or physical effects.

## 8. Reproduction files

- `run_verification_suite.py`, `unicorn_verify.py`, `verify_results.json`
- `run_fuse_suite.py`, `unicorn_fuse.py`, `fuse_results.json`
- `generate_disassembly.py`, `disassembly.txt` (selected and complete ranges are labeled)
- `REPRODUCE.md` for exact commands, dependency versions, determinism checks, and deliverable restrictions

Generated JSON retains per-case calls, result categorization, oracle checks, and executed-address sets so that the summary claims can be independently falsified.
