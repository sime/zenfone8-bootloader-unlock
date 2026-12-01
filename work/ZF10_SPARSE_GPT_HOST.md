# ZF10 sparse/GPT host-only analysis

**Date:** 2026-11-30<br>
**Target:** `zf10_52_linuxloader.efi`<br>
**Target size:** 2,949,136 bytes (`0x2d0010`)<br>
**Target SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Address convention:** PE VA equals file offset; ImageBase is zero.<br>
**Scope:** sparse worker `0x9a6c8`, GPT front end `0x3ccc0`, GPT write engine `0x3d190`, and the focused parser/patch helpers below.

## 1. Result and safety boundary

The strongest demonstrated result is a **bounded, input-relative RAM-write candidate** in GPT patch helper `0x447f0`. An accepted empty partition table can make the original ARM64 code attempt sixteen byte stores: eight little-endian bytes at each of two out-of-image addresses derived from the input allocation base, media block size, and media geometry. Host-mapped witnesses complete all sixteen stores. Without those synthetic mappings, emulation stops at the first attempted store.

This is **not** a demonstrated arbitrary-address or arbitrary-value write, PC control, persistent storage modification, or bootloader unlock. The address is controlled only through the fixed relationship to the input buffer and accepted GPT geometry. The stored value is recomputed media geometry, not attacker-selected payload data. No attached device was accessed, no device write was made, and no real UFS/keymaster/security-state transition was tested.

The input-to-PC-control hypothesis is **withdrawn**. The indirect `BlockIo` call targets come from mocked provider `0x3c230`, not from MBR offset `+0x40`. Neither the focused cases nor the seeded sweep demonstrated an input-controlled instruction-fetch destination.

### Evidence labels

- **[F]** decoded target instruction/data or an explicitly described host-emulation observation;
- **[I]** inference bounded by the stated mock/runtime conditions;
- **[U]** unresolved without real allocation-layout, consumer, provider, or device evidence.

Reachability, a RAM store, an ABL protocol request, mock backend acceptance, physical persistence, and unlock state are reported separately throughout. In particular, `accepted=true` in a result record means only that the Python `WriteBlocks` mock accepted its arguments and returned success.

## 2. Static scope and decoded facts

Raw bytes and Capstone instructions are authoritative. Ghidra was used for semantic cross-checking. The complete hash-pinned instruction listing is `work/zf10_sparse_gpt_disasm.txt`; its generator refuses to analyze a different target hash.

| Routine | Decoded body | Instructions | Body SHA-256 |
|---|---:|---:|---|
| sparse worker `0x9a6c8` | `0x9a6c8..0x9b6e0` | 1,030 | `93f2ec093976a74ded508da4ba227ab841358c4d6784c7ce66690125db9fe9d5` |
| GPT front end `0x3ccc0` | `0x3ccc0..0x3d0a0` | 248 | `abea289a9fe9fe2cd5344d625882bf1554a6acbf062f474d92d69282bae1ebd9` |
| GPT type validator `0x3d0a0` | `0x3d0a0..0x3d190` | 60 | `06290a553fcd0d0b49d59ef4033d622be0a2e3d77e33a104b8392d90a27e2463` |
| GPT write engine `0x3d190` | `0x3d190..0x3dff8` | 922 | `fbb617a32975f1de3747612093242ed27538f6a82f8776a1c9a50fc1d6763916` |
| MBR signature/size validator `0x43900` | `0x43900..0x43b1c` | 135 | `362bf418020b551e84f985590d2d2b4b68a24955f02198cc19aac6f7996f0719` |
| MBR partition-type reader `0x43b20` | `0x43b20..0x43c74` | 85 | `0adc26feb3b5b2133c178ea31b354099915536ac39fb6eece2b86ca4a6a97735` |
| GPT header parser/validator `0x43c80` | `0x43c80..0x447ec` | 731 | `173de6437bac69f05245441c88736b1ee957502adfbc86f12f04d4d28f9eb2d1` |
| GPT patch helper `0x447f0` | `0x447f0..0x455a4` | 877 | `c519a566349398fad09d4f3a9852bf946b33bfe758d222e6ecab431c770bed03` |

Ghidra semantic observations are retained in REA Evidence IDs `ev_a4c015969fec12b1e02876d94a78586341569310c9aa3af9d5f066c3c1159732`, `ev_e27379dbab94a92ad810c40586e3c552d97de650018c8aebbb86eb8cabaeea6f`, and helper batch `ev_51b431b4e988ec5004b6dec6372d537dc8af2753aa6c6764901a122e7c90095d`. The exported provider-neutral evidence is `work/zf10_sparse_gpt_rea_evidence.json`.

**[F] Aligned direct-call scan.** The image-wide four-byte-aligned `BL` scan found focused entries at `0x9a6c8: 0x9a670, 0xa0d44`, `0x3ccc0: 0x2763c, 0xa0118`, `0x3d190: 0x3ceb4`, and `0x447f0: 0x3d724`. Unlock setters `0x19070` and `0x191e0` have callers only at `0x18dac/0x18e18` and `0x18dbc/0x18e3c`, respectively—none in the focused sparse/GPT paths. This is a direct-call negative, not an exclusion of every possible indirect effect.

**[F] GPT geometry limits close the suspected entry-array multiplication-overflow route.** Header parser `0x43c80` requires entry size exactly `0x80` at `0x445cc..0x445d8`, then requires `entry_count <= 0x4000 / entry_size` at `0x446ac..0x446c4`. Both parsed table counts therefore are at most 128 and each entry is 128 bytes. The multiplication in write engine `0x3d4e4..0x3d4f0` is consequently bounded to `0x4000`; accepted array span `T` is `0x4000`. Focused controls rejecting count 129 with size 128 and count 128 with size 256 agree with these checks.

## 3. Sparse worker `0x9a6c8`

**[F] Static semantics.** The worker performs partition lookup at `0x9a774`, validates sparse header/chunk bounds and expanded sizes, and calls common ABL block-I/O helper `0x129b0` at `0x9aeb4` and `0x9b050`. Valid raw chunks supply their downloaded bytes to write requests. Valid fill chunks allocate exactly one sparse block, expand the supplied 32-bit pattern into that temporary allocation, and issue writes from it. Skip and CRC chunk classes do not supply an alternative controlled write source in the reviewed path. These are provider attempts after lookup and validation, not proof of locked-media acceptance.

**[F] Host results: 24/24 focused sparse cases passed their assertions.** Coverage included:

- valid one- and two-block raw chunks, a two-block fill chunk, a mixed raw/skip/fill image, skip-only, and zero-chunk/zero-block input;
- truncated raw data, bad raw total size, truncated fill word, allocation failure, unknown chunk type, and nonzero-size CRC input;
- short headers of lengths 0, 1, and 27, file/chunk-header size mismatches, zero block size, and expanded-size/partition mismatches;
- a valid write followed by an unknown chunk, explicit provider rejection, and a declared `pointer + size` wrap case.

Across those sparse cases the mocks recorded seven accepted writes and one explicitly rejected write. No unexpected emulated RAM write, provider read beyond the declared input, instruction-fetch fault, or watched unlock-state canary change occurred. The pointer-plus-size wrap was rejected before an exploitable memory effect was observed.

These cases validate specific malformed and boundary behaviors; they are not exhaustive proof for every sparse integer or byte sequence. No physical write or unlock inference follows from them.

## 4. GPT patch-helper RAM-write candidate

### 4.1 Source of the offset and value

**[F]** Write engine `0x3d190` calls patch helper `0x447f0` at `0x3d724`, supplying the input image, media size, accepted array span `T`, parsed backup-header metadata on the stack, and media block size `S`.

In the patch helper:

1. `0x44c50..0x44c68` points the scan at the **primary entry array**.
2. `0x44c70..0x44c84` loads the loop bound from metadata offset `+0x10`, which is the **backup header's entry count**.
3. `0x44c90..0x44cd0` tests the primary entry's 16-byte type GUID and advances while entries are nonempty.
4. At the first empty entry, `0x44d04..0x44d10` computes a 32-bit offset `i * 0x80 - 0x58`. For `i=0`, this is `0xffffffa8`.
5. `0x44d28..0x44d40` zero-extends that offset and performs the first original `strb` at `0x44d40`.
6. The subsequent byte stores at `0x44d40..0x44ec4` and `0x44edc..0x45048` write the same eight-byte value to the primary- and backup-array-relative destinations.

The distinction between the two counts matters. A zero backup-header count reaches this code and underflows the index-zero destination even when every one of the 128 primary entries has a nonempty type GUID. Conversely, empty backup-array contents do not suppress the scan when the count is positive, because the scan reads the primary array. Independently valid primary/backup counts and contents were used to test both directions.

Let `B` be the input image allocation base, `S` the media block size, and `T=0x4000`. For a first empty entry at index `i`, the two destinations are:

```text
D0 = B + 2*S + zero_extend_32(i*0x80 - 0x58)
D1 = D0 + T
```

Only `i=0` produces the out-of-image `0xffffffa8` displacement. For accepted geometry, a later positive index addresses within the declared arrays instead.

Let `N = media_size / S`. The helper sets `P = floor(0x4500 / S) + 1` at `0x44824..0x44834` and stores the eight-byte little-endian geometry value:

```text
V = N - floor(0x4500/S) - 2
  = (N - 1) - P
```

`V` is computed from media geometry, not selected from arbitrary input bytes.

### 4.2 Exact host witnesses

| Media block size | Mock geometry | `D0` for `B=0x10000000` | `D1` | Eight bytes at each destination |
|---:|---|---:|---:|---|
| 4,096 | 8 GiB, `N=0x200000`, `T=0x4000` | `0x110001fa8` | `0x110005fa8` | `V=0x1ffffa`, `faff1f0000000000` |
| 512 | 1 GiB, `N=0x200000`, `T=0x4000` | `0x1100003a8` | `0x1100043a8` | `V=0x1fffdc`, `dcff1f0000000000` |

These absolute addresses are harness addresses, not measured ZF10 runtime addresses. Relative to `B`, the 4 KiB destinations are `+0x100001fa8` and `+0x100005fa8`; the 512-byte destinations are `+0x1000003a8` and `+0x1000043a8`.

**[F] Unmapped runs demonstrate an attempted store, not a completed mutation.** Six focused unmapped runs stop at original instruction `0x44d40`, with the first faulting destination shown above. They issue no later GPT provider writes because execution does not reach them.

**[F] Mapped runs demonstrate completed RAM effects only because the harness deliberately maps the two witness locations.** Eight runs complete sixteen byte stores and return success under the mocks. Each includes five accepted mock write requests and one mock flush after the RAM effects. The provider payloads and hashes are logged, but the out-of-image values are not thereby written to GPT media.

### 4.3 Bounded consumer and layout conclusions

**[F]** Witness-read hooks observed **zero reads** of either out-of-image word in all 50 focused cases and all 1,200 seeded executions. Thus the emulated GPT route does not read either overwritten word back before returning under these configurations.

**[U]** The harness does not model the real download allocator, heap adjacency, mappings, or unrelated runtime consumers. It fixes `B=0x10000000` and creates synthetic witness pages around `B+4 GiB`. Consequently this work does not identify a real object at `D0/D1`, determine whether those addresses are mapped on hardware, or establish a security consequence from corrupting such an object. The demonstrated bound is input-relative, not a claim about the actual ZF10 memory map.

**[F] Negative control behavior.** A nonempty first primary entry prevents the index-zero underflow and produces no witness event. This holds for one active entry followed by empty entries and for all 128 active entries. Explicit positive-count, zero-backup-count, independent-count, and 512-byte controls distinguish loop/count semantics from a blanket claim that every empty table faulted.

## 5. GPT emulation and structured sweep

### 5.1 Mock model and its limits

The probe executes original target ARM64 instructions in Unicorn. It explicitly mocks partition/protocol lookup, UEFI allocation, CRC32 boot services, `CopyMem`, the post-update callback, and final `BlockIo` methods. Header tests use real host `zlib.crc32` through the mocked boot-service ABI. Mocks log calls and enforce the stated mock media ID, block alignment, size, LBA, write-status, and allocation conditions.

The principal input base is `0x10000000`; the mock block device normally represents 8 GiB with last LBA `0x1fffff` at 4 KiB. The emulator caps execution at 500,000 instructions per case. RAM hooks classify writes into input, stack, known flags, witness ranges, and unexpected destinations. Host canaries cover cached unlock `+0xd`, unlock-critical `+0xe`, verity `+0x90`, and authorization flags A/B. They are **not** real security state.

The watched authorization addresses are `0x2b3ea2` and `0x2b3ea3`, respectively mirror offsets `+0xd72/+0xd73`; the validator pins every watch address so a page-plus-offset transcription error cannot silently remove them from the oracle.

The model does not execute UFSDxe, SCSI, keymaster TA, the original allocation implementation, or unrelated consumers. Mock success and provider-attempt counts must not be relabeled as device success.

### 5.2 Focused GPT results

**[F] 26/26 GPT cases passed their assertions**, including:

- entry counts 0, 1, and 128, mapped and unmapped index-zero underflow witnesses, and all-128-active boundary coverage;
- independent primary/backup counts and contents, including primary empty/backup count 128, primary count 128/backup count 1, zero backup count with active primary entries, all-128-active primary with zero backup count, and empty backup content with positive count;
- 512-byte mapped/unmapped witnesses and active-entry control;
- bad primary CRC, bad MBR signature/type, rejected count/entry-size geometry, and provider-write rejection.

The combined focused summary is **50/50 passed**: 24 sparse and 26 GPT. Fourteen GPT runs recorded witness events: eight mapped runs with sixteen stores each and six unmapped runs stopping at the first attempted store. Across the whole focused suite, mocks accepted 77 provider writes (70 GPT plus seven sparse), with zero fetch faults, zero witness readbacks, and zero watched unlock-canary changes. A provider-rejection case records a denied request and no flush.

### 5.3 Deterministic seeded sweep

`work/zf10_gpt_structured_fuzz.py` uses seed `ZF10-GPT-0x447f0-v1` and reruns the original GPT path for 1,200 executions: 600 raw byte mutations and 600 structured entry/header mutations. Structured CRC-bearing header edits are resealed over 92 bytes so the field under test, rather than only its checksum, determines reachability.

The executions comprise **1,008 distinct input hashes**. Seventy-four executions equal the unchanged baseline because some random structured edits are no-ops. The count is therefore deliberately reported as executions, not 1,200 unique malformed images.

| Measurement | Result |
|---|---:|
| front end `0x3ccc0`, write engine `0x3d190`, parser `0x43c80` reached | 1,200 each |
| patch helper `0x447f0` reached | 1,067 |
| returned zero after reaching patch helper | 1,058 |
| returned `0x800000000000000a` after patch helper | 9 |
| rejected or faulted class | 133 |
| sixteen-store witness cases / no-witness cases | 1,005 / 195 |
| provider attempts / mock-accepted writes | 5,326 / 5,317 |
| mock flushes | 1,058 |
| unexpected-write cases, witness reads, unlock-canary changes, anomalies | 0 each |

The sweep oracle treats an unexpected RAM write outside declared regions, any unmapped RAM access, any witness readback, an unlock-canary change, or an emulator exception as an anomaly. It is a bounded deterministic campaign over this generator, not exhaustive parser verification or proof that no other GPT input has a different effect.

## 6. Provider, persistence, PC, and unlock conclusions

| Question | Bounded answer |
|---|---|
| Is the empty-table path reachable in original instructions? | **[F] Yes**, in the host model with accepted GPT geometry and the stated mocks. |
| Are unintended host-RAM stores demonstrated? | **[F] Yes.** Sixteen byte stores complete at two fixed input-relative synthetic witnesses in eight focused mapped runs. |
| Does an unmapped fault prove real RAM changed? | **[F] No.** Six unmapped runs prove an attempted first store at `0x44d40`; Unicorn stops before that store completes. |
| Can the input choose an arbitrary address/value? | **[F] No such capability was demonstrated.** Accepted counts/sizes and the formula fix the candidate displacement; `V` comes from media geometry. |
| Is input-controlled PC established? | **[F] No.** The earlier hypothesis is withdrawn; no fetch fault or other input-controlled PC observation occurred. |
| Are provider write attempts demonstrated? | **[F] Yes**, where logged. Provider calls use the mocked `BlockIo` interface. |
| Does mock `accepted=true` prove persistence? | **[F] No.** It records host backend argument acceptance only. There was no physical device or media readback. |
| Is any unlock-state effect established? | **[F] No.** No focused-path direct setter call was found and no host canary changed. Real authoritative state remains **[U]**, with no positive unlock claim. |

No donor image, unlocked-device method, RSA/downgrade result, unauthenticated-EDL route, or attached-device experiment was used or reopened.

## 7. Independent focused follow-up

The separately retained `work/sparse_gpt_analysis/REPORT.md` adds a second, target-hash-pinned host suite without changing the security verdict above. Its evidence levels are deliberately distinct:

- **99/99 host model/oracle cases passed with native UBSan:** 76 sparse, 17 GPT-header, and six repair cases. This is an independent C model, not 99 executions of target instructions. No successful ASan run or ASan negative control is claimed; the earlier Docker/Simulator control-plane failures remain tooling limitations.
- **12/12 focused repair-instruction runs passed:** six inputs each ran with nominal and alternative mappings. Three nominal index-zero runs faulted at the first out-of-allocation store; three runs with only the destination pages additionally mapped completed and read back all sixteen out-of-allocation byte stores. Three nonempty/later-empty controls in each mapping mode completed sixteen in-image stores. This harness invokes `0x447f0` directly with parsed-equivalent arguments and stops before its indirect CRC/backend call; it does not itself execute the GPT parser or any media provider. The validated count/entry-size geometry makes the passed array span `0x4000` for every accepted count from zero through 128.
- **11/11 focused sparse-worker runs passed with explicit external mocks:** nine reached successful worker returns, two truncated CRC32 cases returned `0x8000000000000002`, four mocked media-write attempts were recorded, and 1,024 pattern-fill bytes stayed within the requested 512-byte fill blocks. Mock success is not provider or backend acceptance.

The sparse follow-up also demonstrates two cursor semantics at real worker instructions: DONT_CARE ignores `total_sz` and consumes no payload/padding, while CRC32 advances by only the low 32 bits of the 64-bit `chunk_blocks * block_size` product. The latter is an arithmetic/parser-semantics discrepancy, not a newly demonstrated out-of-bounds access or write primitive.

Independent review reran all four generators. Static disassembly/inventory and both Unicorn JSON/text product pairs regenerated byte-for-byte; all 99 model summaries, inputs, expected/observed oracles, exits, diagnostics, and pass states matched, with ASLR-dependent host pointers accounting for raw model-file differences. Raw Capstone decoding independently confirmed the repair offset, store sequence, and entry-span arithmetic. These are reproducibility checks, not evidence of real heap placement, persistence, or unlock-state influence.

## 8. Reproduction and artifact index

With the sole ignored target binary available, run from the repository root:

```sh
export ZF10_LOADER=/path/to/zf10_52_linuxloader.efi
python3 work/zf10_sparse_gpt_disasm.py > work/zf10_sparse_gpt_disasm.txt
python3 work/zf10_sparse_gpt_emulate.py > work/zf10_sparse_gpt_run.txt
python3 work/zf10_gpt_structured_fuzz.py --count 1200 > work/zf10_gpt_structured_fuzz.txt
python3 work/zf10_sparse_gpt_validate.py > work/zf10_sparse_gpt_validation.txt
```

The validator itself reruns the disassembler, all 50 focused cases, and the 1,200-case seeded sweep; requires byte-identical generated artifacts; checks target/function hashes and exact witness addresses/values; and asserts independent-count, block-size, provider-rejection, readback, exact security-watch addresses, and no-unlock-canary behavior. The preserved final run is **PASS, 133/133 checks** on Python 3.14.7, Capstone 5.0.9, Unicorn 2.1.4, macOS arm64. This is reproducibility success, not proof of a device security outcome.

| Artifact | Purpose |
|---|---|
| `work/zf10_sparse_gpt_disasm.py` | target-pinning Capstone extractor and aligned direct-call scan |
| `work/zf10_sparse_gpt_disasm.txt` | authoritative focused instructions and scan transcript |
| `work/zf10_sparse_gpt_emulate.py` | 50-case Unicorn harness and witnesses |
| `work/zf10_sparse_gpt_results.json` | complete focused structured results, events, and checks |
| `work/zf10_sparse_gpt_results.txt` | human-readable detailed focused transcript |
| `work/zf10_sparse_gpt_run.txt` | concise emulation run transcript |
| `work/zf10_gpt_structured_fuzz.py` | fixed-seed raw/structured mutation driver |
| `work/zf10_gpt_structured_fuzz_results.json` | complete 1,200-record sweep and per-case mutations |
| `work/zf10_gpt_structured_fuzz.txt` | concise sweep transcript |
| `work/zf10_sparse_gpt_validate.py` | deterministic end-to-end validator |
| `work/zf10_sparse_gpt_validation.json` | final 133/133 validation record, artifact hashes, and environment |
| `work/zf10_sparse_gpt_validation.txt` | final validator stdout transcript |
| `work/zf10_sparse_gpt_rea_evidence.json` | exported REA/Ghidra semantic evidence bundle |
| `work/ZF10_SPARSE_GPT_HOST_SHA256SUMS.txt` | final scoped evidence hashes |
| `work/ZF10_SPARSE_GPT_HOST_CLOSURE.json` | target identity, validation, and REA closure metadata |
| `work/sparse_gpt_analysis/REPORT.md` | independently reviewed model, focused repair, sparse-instruction, and reproduction evidence |

Firmware, extracted payloads, compiled binaries, dSYMs, caches, and REA analysis snapshots are not included in git. The retained follow-up sources and JSON/text products are scoped to `work/sparse_gpt_analysis/`; `work/abl_command_matrix*` remains unchanged.
