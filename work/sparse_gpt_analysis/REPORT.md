# ZF10 `.52` sparse/GPT RAM-write audit

**Date:** 2026-11-30<br>
**Review/integration:** 2026-12-01<br>
**Target:** `work/raw/zf10_52_linuxloader.efi`<br>
**Size:** 2,949,136 bytes (`0x2d0010`)<br>
**SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Address convention:** PE `ImageBase=0`; audited VA equals file offset. Runtime addresses in the Unicorn tests are explicitly synthetic.

## 1. Conclusion

One constrained RAM-corruption defect is demonstrated in GPT repair function `0x447f0`:

- When the entry-repair loop stops at index zero, including an empty first entry or a zero entry count, it computes `index * 128 - 88` as `0xffffffa8` rather than rejecting the absence of a preceding entry.
- Eight one-byte stores are then made to each of two entry-array destinations: **16 byte-store operations total**. The destinations are outside the supplied GPT image allocation for this index-zero case.
- The stored 64-bit value is a media-derived repaired LBA, not arbitrary input bytes. Its value and both destinations are constrained by media parameters, the image base, entry count, and entry span.
- Real target AArch64 instructions produced and read back all 16 out-of-allocation bytes when only the required destination pages were separately mapped. With those pages unmapped, execution stopped at the first bad store, `0x44d40`; that fault is not presented as a security impact by itself.

This is **not** a demonstrated arbitrary write, program-counter control, backend write acceptance, persistent modification, or bootloader unlock. Real heap placement and a useful victim object remain unestablished.

No additional sparse-worker RAM overwrite or PC-control primitive was demonstrated within the bounded analysis. Sparse media calls and GPT block-I/O calls are kept strictly separate from backend acceptance and persistence.

## 2. Evidence rules and scope

Labels used in this report:

- **[F]** Fact decoded from the exact target instructions or data.
- **[E]** Observed in a reproducible emulated execution of target instructions.
- **[M]** Observed only in the independent host model/oracle comparison.
- **[I]** Inference bounded by the stated call context.
- **[U]** Not established by this audit.

The evidence layers are intentionally distinct:

| Layer | Result |
|---|---|
| Parser/repair reachability | This follow-up invokes repair directly with parsed-equivalent arguments; the separate full-path suite in `work/ZF10_SPARSE_GPT_HOST.md` covers the GPT parser and outer route under its mocks. Neither establishes every outer security-state precondition. |
| RAM mutation | Sixteen constrained out-of-allocation bytes demonstrated under separately mapped destinations for each of three index-zero cases. |
| Media-write attempts | Sparse calls observed with mocked `0x129b0`; GPT call sites identified statically. The GPT repair emulator executes no media call. |
| Backend acceptance | Not demonstrated. Mock success is only a driver assumption. |
| Persistence | Not demonstrated; no physical or emulated storage backend was used. |
| PC control | Not demonstrated. |
| Cached or persistent unlock | Not demonstrated; no destination alias with unlock state was found. |

Only the named target was audited. Generic-crash inflation, device commands, donor material, RSA/signature or downgrade topics, and EDL paths are outside this report. No device was contacted and no target patch was produced.

## 3. Reachability and component review

### 3.1 Entry points and callers

**[F]** The bounded direct-call inventory finds:

- GPT front end `0x3ccc0`, called at `0x2763c` and `0xa0118`;
- GPT write engine `0x3d190`, called by the front end at `0x3ceb4`;
- repair `0x447f0`, called by the write engine at `0x3d724`;
- sparse worker `0x9a6c8`, called at thread adapter `0x9a670` and direct call site `0xa0d44`.

The front end calls validator dispatcher `0x3d0a0` at `0x3ccf8`. Its selector-one route reaches `0x3ceb4`; this route sets byte `0x2c4168` first at `0x3cea4`. These instructions establish code reachability only. They do not establish downstream storage behavior or every outer security-state precondition.

Sparse magic `0xed26ff3a` is recognized outside the worker at `0x9f560`–`0x9f568`. The worker itself does not test magic; corpus case `worker_ignores_magic` captures that exact entry-point distinction. The generic route enters launcher `0x9b6e0` at `0x9f664`, whose thread main reaches `0x9a670`. The direct edge at `0xa0d44` is suppressed by the branch at `0xa0d28`–`0xa0d34` when byte `0x2cbede==1` and resolved partition size exceeds downloaded size global `0x2cbf50`; the remaining direct edge is not removed by that condition.

### 3.2 Sparse worker `0x9a6c8`

**[F]** The reviewed worker performs source and partition arithmetic before its raw/fill operations. The tested checks include the 28-byte file-header size, nonzero and media-aligned block size, 12-byte chunk-header size, declared partition contribution, per-chunk source bounds, exact raw/fill `total_sz`, known chunk types, output-block overflow, and final expanded-block count.

Two cursor details matter and are modeled exactly:

1. **DONT_CARE (`0xcac3`)** at `0x9af30` ignores `total_sz` and leaves the source cursor immediately after the 12-byte chunk header. It consumes no padding/payload from the source cursor.
2. **CRC32 (`0xcac4`)** at `0x9af4c` requires `total_sz==12`. `0x9af74 add x23, x23, w24, uxtw` advances by only the low 32 bits of the 64-bit `chunk_blks * block_sz` product, followed by the source-end comparison at `0x9af7c`–`0x9af84`.

The low-32-bit behavior is confirmed by `crc_cursor_low32_advance`: logical chunk data is `0x100000200`, while the observed source advance is `0x200`. This is a parser-semantics discrepancy, not by itself a demonstrated out-of-bounds access or unlock primitive.

**[F/E]** Raw chunks call `0x129b0` at `0x9aeb4`. Fill chunks allocate a block-sized buffer, repeat the supplied 32-bit pattern at `0x9affc`, and call `0x129b0` at `0x9b050`. Successful terminal processing invokes the indirect flush at `0x9b184`. The selected real-instruction runs made four mocked media-write attempts:

| Case | Attempts |
|---|---:|
| `valid_raw` | one raw attempt at `0x9aeb4`, LBA 0, size `0x200` |
| `valid_fill` | one fill attempt at `0x9b050`, LBA 0, size `0x200` |
| `valid_mixed_four_chunks` | one raw attempt at LBA 0 and one fill attempt at LBA 1, each size `0x200` |

**[E]** Across 11 selected sparse runs, nine inputs were accepted by the real worker, two short CRC32 inputs returned `0x8000000000000002`, 1,024 fill-store bytes remained inside the requested 512-byte fill blocks, and no emulated memory fault occurred. The two rejected CRC32 cases made no media attempt and did not flush; accepted terminal cases flushed once. Since external services were mocked, none of these observations proves provider execution, backend acceptance, or persistence.

### 3.3 GPT front end, parser, and write engine

**[F]** The write engine obtains the partition and media-block parameters, rejects inadequate image sizing, and calls GPT header parser `0x43c80` for the primary header at `0x3d40c` and backup header at `0x3d634`. Before the latter it sets repair-context byte `0x2c416a` at `0x3d620`.

The reviewed header checks cover:

- `EFI PART` signature;
- minimum/maximum representable header size and CRC32;
- current and backup LBA bounds against partition size;
- entry size exactly 128 and entry count at most 128;
- revision handling conditional on the repair-enabled context.

Consequently the six repair corpus images use syntactically valid primary headers for the independent model, rather than arbitrary bytes that could not model an accepted header. This focused Unicorn harness then invokes repair directly with parsed-equivalent arguments; it does **not** itself execute the GPT parser or outer caller. The separate full-path suite documents that route under its own mocks. The `revision_zero_repair_enabled` model case is specific to this enabled context; it is not a claim that every caller disables revision checks.

**[F]** The write engine uses the parsed count and entry size to derive the entry span at `0x3d4e4`–`0x3d510`. With validated 128-byte entries, the modeled expression is:

```text
product = count * 128                  (32-bit target arithmetic)
span    = product if product >> 14 else 0x4000
        = 0x4000 for every accepted count 0..128
```

It calls repair at `0x3d724`. On repair success, later full-path GPT block-I/O call sites are `0x3d820`, `0x3d920`, `0x3da64`, `0x3dbb8`, and `0x3dd14`, followed by flush at `0x3ddf8`. These are indirect protocol calls with checked status results. They establish possible **write attempts**, not provider-visible commits.

The repair Unicorn harness stops at `0x4504c`, before the repair function's indirect CRC/backend call at `0x45084`, and therefore never executes these caller-side GPT media calls. In the complete path, the corrupting stores precede a return to `0x3d728` and any first media attempt at `0x3d820`. RAM corruption must therefore not be conflated with persistence.

## 4. Finding: zero-index underflow causes two constrained out-of-allocation LBA writes

### 4.1 Root cause

**[F]** Repair scans entries at `0x44c50`–`0x44d00`, stopping at an entry whose first two 64-bit fields are both zero, or at the declared count. At `0x44d04`–`0x44d10` it calculates:

```text
offset_u32 = zero_extend_32(index * 128 - 88)
```

There is no intervening rejection of `index==0`. Entry position zero therefore yields:

```text
0 * 128 - 88 = -88 = 0xffffffa8 mod 2^32
```

`0x44d38 mov w10, w8` zero-extends that value into `x10`. The first store is:

```text
0x44d40  strb w8, [x9, x10]
```

Seven following stores complete the first 64-bit value. Eight analogous stores place the same value relative to the second entry array. For the parsed 128-byte-entry layout, define:

```text
E         = image_base + 2 * block_size
D(array)  = E + zero_extend_32(index * 128 - 88) + array * span
array     = 0 or 1
value     = floor(partition_bytes / block_size)
            - (floor(0x4500 / block_size) + 2)   (mod 2^64)
```

For index zero, each `D(array)` is far outside the supplied GPT image allocation. For a positive stop index, the same formula addresses the preceding entry's Last-LBA field; all three nonempty/later-empty controls stayed within the supplied image in the tests.

### 4.2 Concrete validated example

For the synthetic cases, Unicorn uses `image_base=0x20000000`, `block_size=512`, `span=0x4000`, and repaired LBA `0x1f`. Index zero gives:

| Destination | Image-relative address | Unicorn address | Eight stored bytes |
|---|---:|---:|---|
| First array | `0x1000003a8` | `0x1200003a8` | `1f 00 00 00 00 00 00 00` |
| Second array | `0x1000043a8` | `0x1200043a8` | `1f 00 00 00 00 00 00 00` |

The store PCs are `0x44d40`, `0x44d74`, `0x44da8`, `0x44ddc`, `0x44e08`, `0x44e34`, `0x44e60`, `0x44e8c` for the first value, and `0x44ec4`, `0x44f00`, `0x44f3c`, `0x44f78`, `0x44fac`, `0x44fe0`, `0x45014`, `0x45048` for the second.

These values are specific to the synthetic partition geometry. They illustrate the constraint; they are not universal addresses or a claim that `0x1f` is attacker-selected on device.

### 4.3 Execution results and the attempted/committed distinction

**[E]** `unicorn_results.json` records 12/12 passing runs over six corpus cases, with nominal and alternative mappings for each:

| Group | Runs | Result |
|---|---:|---|
| Index-zero OOB, nominal mappings | 3 | Each has one first-store `MEM_WRITE` event followed by `MEM_INVALID` at PC `0x44d40`; no out-of-allocation store commits. |
| Index-zero OOB, destination pages added | 3 | Each completes 16 out-of-allocation writes through `0x45048`; all 16 destination bytes match readback, with no memory fault. |
| Nonempty/later-empty controls, both mapping modes | 6 | Each completes 16 writes, all within the supplied GPT image. |

The three OOB cases are `empty_first_count_1`, `zero_count`, and `empty_first_count_128`. The controls are `nonempty_count_1_control`, `empty_second_count_2_control`, and `nonempty_count_2_control`.

Six runs contain expected OOB destinations. Nine runs complete all 16 expected stores. The aggregate 147 repair-store hook events consist of 144 completed stores plus the three nominal first-store events that Unicorn reports before rejecting the write. This is why raw hook-event count is not treated as committed-write count.

The independently mapped pages are a diagnostic technique that lets execution continue past an otherwise fatal first access. They are not a claim that those pages alias a useful device object. The nominal unmapped faults are likewise only boundary evidence, not additional vulnerability findings.

### 4.4 Security boundary and remediation

The demonstrated primitive is limited to two copies of one media-derived 64-bit LBA, laid out bytewise, at out-of-allocation destinations derived from the image base and entry geometry. Arbitrary data selection, repeatability on a physical heap, victim selection, control-flow influence, and persistence are all **[U]**.

A fix should avoid forming a previous-entry pointer when `index==0`; reject or safely skip that repair case. It should also use checked arithmetic and validate both complete eight-byte destinations against their actual allocations before the first store. No fix is applied or tested here.

## 5. Unlock-related mutable state

**[F]** Cached unlock getter `0x18830` reads byte `0x2b313d` at `0x18844`–`0x18848` and returns it at `0x1886c`. Setter `0x19070` compares the requested byte with the cached value and writes the new byte at `0x190b0` before calling downstream helper `0x12480` at `0x190bc`.

**[F]** None of the selected sparse/GPT function ranges contains a direct call to `0x18830`, `0x19070`, or adjacent setter `0x191e0`. The sparse worker has unresolved indirect control transfers `0x9ae74 br x9` (its bounded four-type dispatch) and `0x9b184 blr x8` (flush); this absence of direct calls is not a proof about every possible indirect or corrupted control flow.

No audited evidence aliases either repair destination with `0x2b313d`, changes the cached getter's result, invokes the setter, or demonstrates downstream persistent state. No PC overwrite was observed. Real heap layout, all concrete unlock-state consumers, and any state change after mocked external calls remain **[U]**. Accordingly, this audit does **not** claim a locked-state bypass or unlock.

## 6. Validation inventory and negative results

### 6.1 Independent C model and safe-arithmetic oracle

`model.c` separately models sparse parsing, GPT-header validation, and the repair store arithmetic. `corpus.py` constructs deterministic inputs and computes expected results with independent safe arithmetic. C repair **safe mode** records all `store_ops` but suppresses out-of-allocation host stores; `committed_stores` never means media persistence.

Fresh native arm64 UBSan execution produced:

| Result | Count |
|---|---:|
| Total model/oracle cases | 99 |
| Passed / failed | 99 / 0 |
| Sparse cases | 76 |
| GPT-header cases | 17 |
| GPT-repair cases | 6 |
| Accepted model/oracle results | 49 |
| Index-zero underflow repair cases | 3 |
| Positive-index in-allocation controls | 3 |
| UBSan diagnostics | 0 |

The 76 sparse cases combine directed boundaries and 30 seeded malformed/valid mutations. The six repair cases each report 16 `store_ops`; safe mode reports zero committed host stores for the three index-zero OOB cases and 16 for each in-allocation control. These C results validate arithmetic and the oracle, not target memory safety.

### 6.2 Real sparse target instructions

`unicorn_sparse.py` executes worker instructions from the audited PE while intercepting direct external calls. It injects fake block-I/O/media objects, a bounded fill allocation, successful external return values, and a return-only flush stub.

The 11/11 passing runs comprise nine accepted inputs and the two expected CRC32 source-truncation rejects. They record four media attempts, 1,024 bounded fill-store bytes, and zero memory faults. All fill-store bounds checks passed. A zero return from mocked `0x129b0` or flush is not backend acceptance; broad behavior of unmodeled externals and the real allocator remains unknown.

### 6.3 Sanitizer limitation

The completed sanitizer result is **native UBSan only**. ASan did not produce a usable target-model run in this environment:

- native Apple/MacPorts ASan attempts hung before `main`;
- the x86_64 attempt exited `132 (SIGILL)` during interceptor startup;
- Simulator and Docker control-plane attempts hung.

These are local tooling/control-plane failures, not target findings and not negative target-safety evidence. `validate.py` retains optional `simulator` and `docker` ASan/UBSan routes and an intentional unsafe negative control for environments where ASan starts successfully, but **no ASan clean bill or successful ASan negative control is claimed here**. The UBSan result's zero ASan-report counter simply reflects that this was not an ASan run.

### 6.4 Bounded unknowns

This report does not assert exhaustive safety. In particular:

- only selected real-instruction sparse cases were emulated; the 99-case model/oracle agreement is not 99 executions of target code;
- linear Capstone ranges and direct callers do not constitute an exhaustive whole-image indirect-call proof;
- the real heap layout and allocator behavior are not modeled;
- repair emulation stops at `0x4504c`, before `0x45084`, and sparse emulation relies on explicit external-service mocks;
- media-provider execution, storage acceptance, persistent state, PC control, and unlock effects are not tested;
- altered mappings prove the OOB instructions can mutate mapped synthetic RAM, not that a useful physical-device victim is located at those addresses.

## 7. Reproduction

Run from this directory on a system with Python 3, Capstone, Unicorn 2, and a working Clang/UBSan. The recorded environment used Python 3.14.7, Capstone 5.0.7, Unicorn 2.1.4, and Apple Clang 17.0.0.

```sh
cd work/sparse_gpt_analysis
export PYTHONDONTWRITEBYTECODE=1

# Revalidate the exact target hash and regenerate static Capstone evidence.
python3 disassemble.py

# Rebuild the host model, regenerate all corpus inputs, and run UBSan/oracle checks.
python3 validate.py --backend ubsan

# Execute actual GPT repair and sparse-worker target instructions under Unicorn.
python3 unicorn_audit.py
python3 unicorn_sparse.py

# Independently confirm the sole audited firmware target.
shasum -a 256 ../raw/zf10_52_linuxloader.efi
```

Expected final summaries:

```text
validate.py:       total=99 passed=99 failed=0; UBSan diagnostics=0
unicorn_audit.py:  total_runs=12 passed=12 failed=0; nominal_first_oob_faults=3
unicorn_sparse.py: total_runs=11 passed=11 failed=0; memory_faults=0
```

`validate.py` removes `.runtime` after a successful full run. The scripts rewrite their named JSON/text evidence outputs. Static and Unicorn products are byte-deterministic in the recorded environment; host pointers embedded in model JSON/stdout transcripts can vary with ASLR, so model reruns require semantic record/oracle comparison rather than raw JSON identity. Every script checks the required target SHA-256 before analysis. No firmware is copied into the Docker image by `Dockerfile.sanitizer`.

### Evidence map

| File | Contents |
|---|---|
| `static_disasm.txt` | Annotated raw Capstone instructions, target ranges, bounded callers, and direct-call inventory. |
| `static_inventory.json` | Structured instructions, stores, calls, indirect branches, constants, and range hashes. |
| `model.c` | Independent host arithmetic/store model with guarded repair destinations. |
| `corpus.py` | Deterministic malformed/valid corpus and safe-arithmetic oracle. |
| `validate.py` | Build/run/sanitizer harness and exact expected/observed comparison. |
| `model_results.json`, `model_results.txt` | 99-case structured results and complete transcript. |
| `unicorn_audit.py` | Real-instruction GPT repair harness and destination/readback oracle. |
| `unicorn_results.json`, `unicorn_results.txt` | Twelve repair traces with store attempts, completed writes, faults, and readback. |
| `unicorn_sparse.py` | Real-instruction sparse harness with explicit external mocks. |
| `unicorn_sparse_results.json`, `unicorn_sparse_results.txt` | Eleven sparse traces, media attempts, fill stores, statuses, flushes, and faults. |
| `disassemble.py` | Reproducible target-hash-checked static evidence generator. |
| `Dockerfile.sanitizer` | Optional Linux sanitizer toolchain definition; not a completed ASan result in this audit. |

The scoped findings are indexed in `work/ZF10_SPARSE_GPT_HOST.md`. Firmware, generated executables, dSYMs, and Python/runtime caches remain excluded from git. This follow-up adds independent model and focused target-instruction evidence; it does not replace or weaken the full-path suite's stated boundaries.
