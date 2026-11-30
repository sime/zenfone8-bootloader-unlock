# ZF10 `.52` ABL fastboot command matrix

**Target:** `work/raw/zf10_52_linuxloader.efi`

**SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`

**Address convention:** ARM64 PE RVA = file offset; ImageBase 0.

**Evidence:** static instruction analysis only. No ZF10 was attached and no device command or write was issued.

## Result and evidence boundaries

The table at `0x1062d8` contains exactly **100** `{name, handler}` records. Entries 70 and 71 intentionally share handler `0xa7b00`; all command names are distinct. The raw recovery pass covers **12,571 directly reachable instructions** and records 17 indirect-control-flow sites, with no undecoded/data-suspect sites and no conditional branch escaping its selected bounds.

This inventory did **not** find a new tokenless path to set the cached unlock (`+0xd`) or unlock-critical (`+0xe`) fields. The ordinary unlock/critical handlers retain the secure/authorization gate, and ASUS/RD/watermark routes still require their verifiers. Several other commands do reach mutable state without one of those gates. Those are separate capabilities—not unlocks—and their RAM changes, protocol write requests, backend acceptance, persistent commits, and consumers must remain distinct.

The matrix is deliberately conservative:

- **Input** is the host-controlled data relevant to triage. `—` means a fixed request/no meaningful payload, not a formal proof that no argument is parsed.
- `S`, `U`, `C`, `A`, `B`, and `W` mean the values returned by `0x137d0` (secure/VB), `0x18830` (unlock), `0x18880` (unlock-critical), `0x1ae10` (authorization A), `0x1ae60` (authorization B), and `0x1aeb0` (watermark/authorization 3). These are not aliases for one another.
- **`S/A/B`** is the repeated gate: when `S!=0`, both `A==0` and `B==0` cause rejection; `S==0`, `A!=0`, or `B!=0` proceeds. The direct call may be through outlined thunk `0xac048 -> 0x137d0`.
- **none** in the gate column means no direct call to those six getters before the classified effect in the reviewed handler/thunks. It does not negate protocol, format, mode, or callee-specific checks. Calls used only to print a result are labelled rather than misreported as authorization.
- **state request** means an ABL mirror mutation and/or `0x12480(1, mirror, 0xec8)` request through VerifiedBootDxe. On the fused configuration this reaches keymaster-TA command `0x203`; TA field acceptance and authoritative persistence remain unresolved until the trustlet audit is complete.
- **raw/GPT request** means a provider-visible BlockIo/UFS or GPT operation. It is not independent evidence that media changed. No persistent outcome is inferred from a fastboot `OKAY` response.
- The raw CFG is a triage aid bounded from each handler to the next higher table entry. Direct `BL`/`BLR` callees, shared/outlined code, indirect effects, and persistence require the separate reviews cited below. In particular, the last/highest handler has a coarse upper bound and its shared epilogue is not a distinct semantic effect.

Priority evidence already integrated here: `FASTBOOT_PREAUTH_SURFACE.md`, `FIRMWARE_PRECHECK_HARNESS.md`, `ABL_SPECIAL_FLASH_PATHS.md`, `RD_XTS_AUDIT.md`, `HW_FENCE_AUDIT.md`, `PERMISSIVE_RESET_AUDIT.md`, and `ZF10_PORTABILITY.md` §§5.8–5.9.

## 1. Core fastboot and authorization commands (0–18)

| # | Command / handler | Input | Gate before relevant effect | Reviewed effect and unlock boundary |
|---:|---|---|---|---|
| 0 | `flash:` / `0x9e810` | name, bytes, length | Name/path dependent; precheck precedes ordinary `S/A/B` rejection | RAM bookkeeping; pre-authorization firmware reads (invalid-read/DoS only); exceptional raw, sparse, GPT, metadata, custom-key, verity, and signed-FRP requests. Six indirect sites are recorded separately. No direct `+0xd`/`+0xe` setter or proven persistent unlock. |
| 1 | `erase:` / `0xa1a24` | partition name | `S/A/B`, with special-name handling | Erase/raw-format and optional boot-attribute/GPT requests after gates. Provider acceptance/persistence unknown; no unlock setter. |
| 2 | `set_active` / `0x9bb18` | slot argument | `S/A/B` plus mode/name checks | Slot-record and GPT-attribute/synchronization requests. Not an unlock-state transition; persistence unknown. |
| 3 | `flashing get_unlock_ability` / `0xa1d6c` | — | none | Formats global unlock-ability value `0x2cbef0`; response/RAM read only. |
| 4 | `flashing unlock` / `0xa1dc4` | — | **`S/A/B`** | If not already unlocked, `0xac958 -> 0x18d30` requests `+0xd=1`. Locked secure retail `S!=0,A=B=0` rejects before the setter. |
| 5 | `flashing lock` / `0xa1e70` | — | **`S/A/B`** | Clears `+0xd` when previously set and increments lock count. This is relocking, not an unlock primitive. |
| 6 | `flashing unlock_critical` / `0xa1f24` | — | **`S/A/B`** | Requests `+0xe=1` only after the same standard gate; separate from `+0xd`. |
| 7 | `flashing lock_critical` / `0xa1fd0` | — | **`S/A/B`** | Clears `+0xe` when previously set; no unlock escalation. |
| 8 | `boot` / `0xa2078` | downloaded image | **`U!=0` required before header parsing** | Locked devices reject before attacker-header reads. Unlocked path validates/loads/boots the image; no unlock-state write. |
| 9 | `oem enable-charger-screen` / `0xa21f0` | — | `S/A/B`, additionally `U` on the otherwise-locked branch | Calls charger-screen setter `0x18a30(1)` after authorization; not an unlock setter. |
| 10 | `oem disable-charger-screen` / `0xa22b8` | — | same as 9 | Calls `0x18a30(0)` after authorization; independent option state, not unlock. |
| 11 | `oem off-mode-charge` / `0xa2380` | mode argument | `S/A/B/U` branches before effect | Off-mode-charge configuration/reset path; no direct unlock write. |
| 12 | `oem select-display-panel` / `0xa252c` | panel argument | none in direct handler | Display/panel variable and five indirect protocol calls; no unlock writer identified. Indirect persistence remains provider-dependent. |
| 13 | `oem set-hw-fence-value` / `0xa2898` | value string | none | Builds ` msm_hw_fence.enable=` value and requests a nonvolatile UEFI-variable write; later command-line consumer has a 32-byte buffer. It does not set ABL unlock state. |
| 14 | `oem device-info` / `0xa29e8` | — | getters supply output, not authorization | Reads and formats unlock, critical, authorization, rollback, battery, identity, and related state. No state setter in the handler. |
| 15 | `continue` / `0xa30e0` | — | none | Continues normal boot through loader path; no unlock-state write. |
| 16 | `reboot` / `0xa3160` | — | none | Reset request; no persistent security-state change identified. |
| 17 | `reboot-bootloader` / `0xa31d4` | — | none | Cold-reset request with bootloader reason; no unlock-state write. |
| 18 | `getvar:` / `0xa324c` | variable name | none | Variable lookup/format response, including partition and slot data; no persistent unlock effect. |

## 2. Download, provisioning, maintenance, and identity (19–55)

| # | Command / handler | Input | Gate before relevant effect | Reviewed effect and unlock boundary |
|---:|---|---|---|---|
| 19 | `download:` / `0xa34e8` | numeric length, subsequent bytes | none before parse/setup | Accepts only `0 < length <= max-download-size`, allocates/prepares download and invokes three transfer-protocol indirect sites. No size-based gate bypass established. |
| 20 | `oem crc32check_` / `0xa3758` | partition/CRC fields | none | Resolves/reads partition data and compares calculated CRC; RAM/response effects, not unlock state. |
| 21 | `oem hashsize_` / `0xa3a64` | numeric/string argument | none | Reports the selected hash size; no persistent state write identified. |
| 22 | `oem asusfwck` / `0xa3ba4` | — | none | Formats broad firmware/version information; no unlock setter. |
| 23 | `oem asusfwck-dvp-info` / `0xa3fd4` | — | none | Formats DVP information only. |
| 24 | `oem record-info` / `0xa402c` | — | none | Reads/formats record information through `0x339c0`; no direct state writer. |
| 25 | `oem maskid` / `0xa4194` | — | none | Reads/formats mask and related identity data; no unlock write. |
| 26 | `oem cpuid` / `0xa43dc` | — | none | Reads/formats CPU identity; no unlock write. |
| 27 | `oem asus-lock` / `0xa45cc` | subcommand string | argument/substate checks; `A`/`U` affect branches | ASUS lock/management flow clears authorization/unlock-related fields on selected branches, including `+0xd=0`; not a route to set unlock. |
| 28 | `oem asus-unlock` / `0xa484c` | staged token state | requires argument state and `A==0` to enter verifier | Calls `verify_RD_unlock` `0xaf530`; success sets authorization A and the companion field via `0x1cc60`, but this handler does not directly set `+0xd`. RSA verification is mandatory. |
| 29 | `oem disable_checkfw` / `0xa49ac` | — | **`A!=0` required** | Sets RAM-only firmware-precheck bypass `0x2cbee0=1`. Locked `A==0` rejects; no unlock write. |
| 30 | `oem asus-wm-unlock` / `0xa4a40` | staged watermark token state | `W==0` enters verifier | Calls watermark verifier `0xaf818`; success sets authorization-3/watermark state through `0x1b1e0`, not `+0xd`/`+0xe`. |
| 31 | `oem xts-unlock` / `0xab818` | `asuskey` RD token | verifier required unless already authorized/unlocked | `0xaf530` performs RSA-2048/e=65537 verification and device-value comparison. Only success sets A then `+0xd=1`; no tokenless bypass found. |
| 32 | `oem enable-enforcing` / `0xabb0c` | — | none | Requests verity state `1` and updates managed-verity configuration. This hardens/enforces rather than sets unlock; TA/UEFI persistence remains separate. |
| 33 | `oem partition` / `0xa4b40` | partition/name fields | none in direct handler | Partition lookup/format and RAM response work plus two indirect protocol calls. No direct unlock or raw-write setter; indirect providers require separate resolution before claiming persistence. |
| 34 | `oem gpt-info` / `0xa5330` | optional selector | none | GPT enumeration/read/response through `0x3a5f0`; no GPT write or unlock setter in this handler. |
| 35 | `oem adb_enable` / `0xa59e0` | — | none | Cold reset with reason `7`; reset-reason consumers are separate from ABL unlock state. |
| 36 | `oem logcat-asdf-on` / `0xa5a58` | — | none | Calls `0x1cab0(1)` for logcat/ASDF option state; no `+0xd`/`+0xe` write. |
| 37 | `oem logcat-asdf-off` / `0xa5ac4` | — | none | Calls `0x1cab0(0)`; same independent option-state boundary. |
| 38 | `oem shutdown` / `0xabda4` | — | none | Reads PMIC status, waits/reports, then requests shutdown via `0x49590`; no unlock write. |
| 39 | `oem get-dtid` / `0xa5b30` | — | none | Reads/formats DTID via `0x19c50`; no state mutation. |
| 40 | `oem get-hwid` / `0xa5cf8` | — | none | Reads/formats HWID via `0x1ed70`; no state mutation. |
| 41 | `oem get-prjid` / `0xa5ea8` | — | none | Reads/formats project ID; no state mutation. |
| 42 | `oem get-skuid` / `0xa5ff8` | — | none | Reads/formats SKU ID; no state mutation. |
| 43 | `oem get-rfid` / `0xa61c0` | — | none | Reads/formats RF ID; no state mutation. |
| 44 | `oem get-featureid` / `0xa6328` | — | none | Reads/formats feature ID; no state mutation. |
| 45 | `oem get-jtagid` / `0xa6460` | — | none | Reads/formats JTAG ID; no state mutation. |
| 46 | `oem get-lgfid` / `0xa658c` | — | none | Reads/formats LGF ID; no state mutation. |
| 47 | `oem get-cpuidhash` / `0xa66f4` | — | none | Computes/formats CPU-ID hash; no state mutation. |
| 48 | `oem get-toolid` / `0xa6838` | — | none | Reads/formats tool ID; no state mutation. |
| 49 | `oem isn-info` / `0xa695c` | — | none | Reads/formats ISN; no state mutation. |
| 50 | `oem ssn-info` / `0xa6a80` | — | none | Reads/formats SSN; no state mutation. |
| 51 | `oem system-info` / `0xa6ba4` | — | none | Emits static/system information strings; no state mutation. |
| 52 | `oem get_build_version` / `0xa6e90` | — | none | Emits build version; no state mutation. |
| 53 | `oem get-batcap` / `0xa6f84` | — | none | Queries battery capacity through `0x5ef80`; no security-state mutation. |
| 54 | `oem get-batvol` / `0xa708c` | — | none | Queries battery voltage; no security-state mutation. |
| 55 | `oem get-bootcount` / `0xa7180` | — | none | Reads/formats boot counter through `0x1c180`; no reset/write. |

## 3. Factory, diagnostic, FAC, and command-line commands (56–78)

| # | Command / handler | Input | Gate before relevant effect | Reviewed effect and unlock boundary |
|---:|---|---|---|---|
| 56 | `oem factory-reset` / `0xa7258` | — | none | Calls factory-reset worker `0x1b690`; on success requests a reset through `0x493a0`. This is a potentially destructive provider operation, **not** a safe probe. No `+0xd`/`+0xe` setter occurs in the handler/worker call path reviewed here. Backend behavior and persistence were not tested. |
| 57 | `oem factory-reset2` / `0xa72e8` | — | none | Calls `0x1ba40(0)` (mirror `+0xd78=0` and whole-state write request), then the same factory-reset worker. It changes an independent field and can reset; it does not set unlock. |
| 58 | `oem reboot-recovery` / `0xa7384` | — | none | Checks recovery state through `0x4f990` and requests reset reason `0` through `0x493a0`. No unlock-state write. |
| 59 | `oem set-permissive` / `0xa7418` | — | none | Selects reset reason `0xc`; the later boot path appends a permissive option. `PERMISSIVE_RESET_AUDIT.md` traces the complete path and finds no ABL unlock-state setter or usable locked-boot bypass. |
| 60 | `oem enter-dload` / `0xa74b4` | — | none | Requests download mode and resets. Entry into another transport does not bypass its authentication; no ABL unlock-state setter. |
| 61 | `oem check-s3` / `0xa752c` | — | none | Reads/formats S3/provider status through `0x343f0`; no state write identified. |
| 62 | `oem EnterShippingMode` / `0xa75c8` | — | none | Requests shipping mode through `0x35aa0`; provider side effect only, no unlock-field setter. |
| 63 | `oem check-nrfuse` / `0xa7638` | — | none | Reads/formats NRFuse status through `0x47fe8`; no state write identified. |
| 64 | `oem check-fuse` / `0xa76e8` | — | `S` supplies output only | Formats the secure/VB-state getter result; this is not an authorization gate and has no setter. |
| 65 | `oem fuse-info` / `0xa7740` | — | none | **Stub:** after prologue/stack-check handling it immediately returns through the epilogue; no fuse backend call, response formatter, or state write is present in the handler. |
| 66 | `oem show-barcode` / `0xa775c` | — | none | Draws barcode/display content through `0x1a010`/`0x53ef0`; no unlock-state setter. |
| 67 | `oem checksetupwizard` / `0xa77c4` | — | format/mode comparisons | Checks and formats setup-wizard state. No persistent security-state setter found in this handler. |
| 68 | `oem asus-csc_lk` / `0xa797c` | — | **`U!=0` required** | On an already-unlocked device, calls `0x18d30(...,0)` and resets lock-count-related state through `0x1c350`. This is a relock/reset path; it cannot establish unlock from `U==0`. |
| 69 | `oem rsa_test_` / `0xa79e0` | diagnostic numeric input | argument/range checks | Runs RSA diagnostic helper `0x2d090` and reports its result. No authorization or unlock-state setter was found. |
| 70 | `oem crc32_` / `0xa7b00` | partition/range arguments | format/range checks | Shared checksum/hash handler; parses the operation and calls worker `0x30550`. Read/computation/response only in the reviewed path; no unlock setter. |
| 71 | `oem hash_` / `0xa7b00` | partition/range arguments | same shared-dispatch checks | Uses exactly the same `0xa7b00` body as entry 70 with the selected hash operation. No unlock-state write. |
| 72 | `oem gen-random` / `0xa7c18` | numeric/count arguments | size/range checks | Generates/formats random data through `0x9dea4`; no persistent unlock-state effect. |
| 73 | `oem get-imeiauth` / `0xa7dac` | — | none | Reads/formats IMEI-authentication data through `0x1a210`/`0x1a410`; no state setter. |
| 74 | `oem slot_b_enable` / `0xa7f94` | — | none | Writes byte `1` to RAM global `0x2cbed8` and returns `OKAY`. This is not the device-state mirror and no persistence request is made; no unlock-state effect was established. |
| 75 | `oem get-verify_vbmeta_ret` / `0xa7fc4` | — | none | Reads/formats verification results through `0x1c780`; no state setter. |
| 76 | `oem update-cmdline_` / `0xa818c` | command-line argument | length/format checks | Updates staged command-line data in RAM. Downstream signed-caller and locked-boot constraints are covered by `PERMISSIVE_POSTBOOT_AUDIT.md`; no direct unlock-state setter. |
| 77 | `oem backup-fac` / `0xa85cc` | — | none | **Success-response stub:** no backup worker, BlockIo operation, or state setter occurs before the `OKAY` path. |
| 78 | `oem restore-fac` / `0xa85e8` | — | none | **Success-response stub:** no restore worker, BlockIo operation, or state setter occurs before the `OKAY` path. A successful response is not evidence of a FAC restore. |

## 4. PMIC, state resets, rollback, UART, and AVB (79–99)

| # | Command / handler | Input | Gate before relevant effect | Reviewed effect and unlock boundary |
|---:|---|---|---|---|
| 79 | `oem get-pmic-reg_` / `0xa8604` | PMIC/register selector | **`S/A/B`** | Reads/formats a PMIC register through `0x343f0` after authorization. No unlock-state write. |
| 80 | `oem write-pmic-reg_` / `0xa8804` | PMIC register/value | **`S/A/B`** | Reaches PMIC write helper `0x34960` only after authorization. This is a hardware write request, not an unlock-state setter; do not use it as a probe. |
| 81 | `oem reset-boot_count` / `0xa8a14` | — | **`S/A/B`** | `0x1c1d0(0)` sets mirror `+0xd8c=0` and requests whole-state persistence. Independent boot counter, not unlock. |
| 82 | `oem reset-lock_count` / `0xa8a88` | — | **`S/A/B`** | `0x1c350(0)` sets mirror `+0xd90=0` and requests persistence. Resetting a lock-attempt counter does not set `+0xd`. |
| 83 | `oem reset-a_retry_count` / `0xa8afc` | — | **`S/A/B`** | `0x1bd50(0)` sets mirror `+0xd84=0` and requests persistence; slot health counter only. |
| 84 | `oem reset-a_unbootable_count` / `0xa8b70` | — | **`S/A/B`** | `0x1bbd0(0)` sets mirror `+0xd7c=0` and requests persistence; slot health counter only. |
| 85 | `oem reset-b_retry_count` / `0xa8be4` | — | **`S/A/B`** | `0x1c050(0)` sets mirror `+0xd88=0` and requests persistence; slot health counter only. |
| 86 | `oem reset-b_unbootable_count` / `0xa8c58` | — | **`S/A/B`** | `0x1bed0(0)` sets mirror `+0xd80=0` and requests persistence; slot health counter only. |
| 87 | `oem force-dtid_` / `0xa8ccc` | DTID string | **`S/A/B`** | Parses/compares DTID input and reaches DTID helpers `0x19c50`/`0x19ca0` after authorization. No unlock-field setter. |
| 88 | `oem reset-dev_info` / `0xa8eb0` | — | **none; no direct `S/A/B` rejection** | Sets reset/request option `+0x90=1` through `0x18bc0(1)`, then clears/resets several authorization and configuration fields (`+0xd72`, `+0xd73`, `+0xd94`, `+0xd98`, `+0xe7f`, `+0xec4`) through their setters. Each relevant helper requests whole-state persistence, but **none sets unlock `+0xd` or critical `+0xe` to 1**. TA field acceptance and actual commits remain unresolved. |
| 89 | `oem reset-auth2` / `0xa93fc` | — | **`S/A/B`** | After authorization, `0x1b070(0)` clears the B/authorization-2 mirror byte at `+0xd73` and requests whole-state persistence. No unlock-field write. |
| 90 | `oem reset-auth3` / `0xa9584` | — | **`W!=0` required** | `0x1b1e0(0)` clears the authorization-3/watermark byte at mirror `+0xde0` and requests persistence. Already-zero state rejects/returns without a useful setter; no unlock-field write. |
| 91 | `oem disable-verity` / `0xa9708` | — | **`S/A/B`** | Calls managed-verity configuration helper `0x24ba0` after authorization. This changes verity configuration, not the ABL unlock flags; helper/provider persistence remains separate. |
| 92 | `oem enable-verity` / `0xa97f4` | — | **`S/A/B`** | Calls managed-verity helper `0x253a0` after authorization; enforcement/configuration, not unlock. |
| 93 | `oem enable-vbmeta` / `0xa98e0` | — | **`S/A/B`** | Calls VBMeta configuration helper `0x24390` after authorization; no direct unlock setter. |
| 94 | `oem read-vbmeta` / `0xa99cc` | — | none | Reads/formats VBMeta state through `0x23cd0`; no setter in this handler. |
| 95 | `oem read-rollback` / `0xa9aa4` | — | none | Reads/formats rollback state through `0x1d690`; no setter in this handler. |
| 96 | `oem reset-rollback` / `0xa9b8c` | — | **none; no direct `S/A/B` rejection** | Calls `0x1d8e0(2,0)`. The helper selects qword `mirror + 0x8a8` (`base + index*8 + 0x898`, index 2), stores zero, and requests whole-state persistence. It does not touch `+0xd`/`+0xe`; whether the backend accepts this field is unresolved. |
| 97 | `oem uart-on` / `0xa9c44` | — | **none; no direct `S/A/B` rejection** | Sets mirror byte `+0xe7f=1` via `0x1ce20`, then `+0xec4=0x55` via `0x1cfb0`, with whole-state write requests. UART/diagnostic controls only; no unlock-field setter. |
| 98 | `oem uart-off` / `0xa9cb8` | — | **none; no direct `S/A/B` rejection** | Sets mirror byte `+0xe7f=0`, then `+0xec4=0xaa`, with whole-state write requests. No unlock-field setter. |
| 99 | `oem check-avb` / `0xa9d2c` | image/AVB data | format/provider checks | Verifies AVB data and reports the result; no `+0xd`/`+0xe` setter. A verification result is not a persistent unlock transition. |

### Additional reset/rollback helper evidence

These corrections come from following the actual handler callees, rather than interpreting command names:

- There is no whole-mirror `memset` in `reset-dev_info`, `reset-auth2`, or `reset-auth3`. `reset-dev_info` is a sequence of independent field setters. The other two commands clear only their selected authorization fields.
- Offsets above are relative to mirror base `0x2b3130`. For example, authorization A/B use actual addresses `0x2b3ea2`/`0x2b3ea3`, hence mirror offsets `+0xd72`/`+0xd73`; direct getters express the same addresses as page `0x2b3000 + 0xea2/0xea3`. The watermark getter's actual address `0x2b3f10` corresponds to mirror `+0xde0`.
- `reset-rollback` is no longer target-unresolved at the RAM layer: its fixed arguments select mirror `+0x8a8` and write zero. Only backend acceptance, persistence, and the field's full consumer semantics remain unresolved. No effect on unlock state follows from this write.
- UART `on`/`off` are straightforward device-state setters, not allocation or control-flow primitives. They are still locked-state protocol-visible write requests, so no device experiment was performed.
- `factory-reset`, `factory-reset2`, `write-pmic-reg_`, and the reset/UART commands illustrate why “pre-standard-gate” must not be read as “safe” or “useful for unlock.” Field-by-field review found no setter that establishes unlock, and destructive/provider effects have not been invoked.

## Reproduction and validation

```sh
python3 work/abl_command_matrix.py
python3 work/abl_command_matrix.py --output /tmp/abl_command_matrix_raw.recheck.json
cmp work/abl_command_matrix_raw.json /tmp/abl_command_matrix_raw.recheck.json
```

The generator ignores the host's unreliable ABL procedure database, dispatches Capstone at table-supplied addresses, follows only direct reachable branches, treats `BL` targets as callees, records `BR`/`BLR` separately, and stops after the non-returning stack-check failure call. Semantic conclusions above additionally resolve relevant outlined thunks and named helpers; the raw direct-call list alone is not the gate model.
