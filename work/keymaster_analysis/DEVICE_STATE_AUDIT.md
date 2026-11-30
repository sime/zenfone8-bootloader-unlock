# ZF10 `.52` device-state static audit

**Date:** 2026-11-30

**Scope:** ABL `avb_custom_key` and unlock effects, same-package VerifiedBootDxe state I/O, keymaster TA commands `0x202`/`0x203`, and the bounded `tz` storage-dispatch trace.

**Method:** read-only, hash-pinned static analysis. No device, donor/unlocked ZF10, device write, or runtime persistence test was used.

Labels: **[F]** decoded instruction/data fact; **[I]** bounded interpretation; **[U]** unresolved beyond the decoded target.

## 1. Results

- **[F] The TA handlers are present.** Dispatch indices 20 and 21 implement commands `0x202` and `0x203`; the old absent-handler statement is incorrect for this keymaster image.
- **[F] They are fixed-size raw shared-buffer transports.** Each fully decoded 196-instruction handler uses 16 sectors of `0x200` bytes at sector offset zero, for `0x2000` bytes. The reviewed handlers do not decode or validate the ABL custom-key, unlock, authorization, or version fields.
- **[F] VerifiedBootDxe writes through read/modify/write.** For a `0xec8`-byte ABL request it allocates `0x2000` bytes, issues `0x202`, overlays at most the caller's `0xec8` bytes, and issues `0x203` for the full `0x2000` buffer.
- **[F] Lower storage errors can be masked at the provider boundary.** The handler stores `0xfffffff8` at response `+8`, but the outer `0x202`/`0x203` dispatcher subsequently overwrites that word with the handler return. Successful shared-buffer cleanup therefore makes that response word zero even after a lower storage error. This does **not** make every request-validation or cleanup error disappear.
- **[F] Provider success is not a persistent commit.** A separate allocation-failure edge can also return zero without issuing a TA request. Neither edge proves what was stored.
- **[F] `avb_custom_key` accepts `0..0x800` bytes and does not directly call the normal unlock setters.** The bounded consumer audit found the custom-key getter's only direct caller in recovery-type-2 fingerprint hashing, not general AVB key selection.
- **[U] The secure service implementation below `qsee_stor_*` is not recovered here.** Persistent contents, MAC/write-counter checks, replay rejection, atomicity, and rollback protection are neither established nor denied.

## 2. Exact artifacts and coordinates

| Artifact | Size | SHA-256 |
|---|---:|---|
| ABL `.52` | `0x2d0010` | `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b` |
| keymaster TA | `0x65000` | `11273404d1eee4a9193674ebc79991318bc576e9950a5986887184cf4d4eccc7` |
| UEFI source | `0x29e000` | `8ddc93ab162be155e4da5a0552d657e729acaae6f7d156c01912a9f02ce64c20` |
| same-package VerifiedBootDxe PE | `0xf000` | `916ef3141394e780007aebf850af6789ee6a6bbe43f17e2616d49fdb87e86a95` |
| `uefisecapp` | `0x2c000` | `b9fba1c7369d63347d989d3fa15c55b4d967eccd018c4057469f8cae6c02d536` |
| `tz` | `0x3c1000` | `91e75e027337c265aab31814a7333faa6f30f76181ea8e476bc6dd927cb3884e` |

The partition fetch sidecars record manifest and per-operation HTTP-range hashes. `inspect_provider.py` independently recovers VerifiedBootDxe in memory from the verified UEFI: GUID-defined section at file `0x49010`, decompressed-FV SHA-256 `d2a09ac0323e46d161e1a55b07f274d4422daa9b8f366607b4640f9faabaf1f2`, provider PE offset `0x8389c`. The analyzer requires that recovery again rather than accepting a stale provider hash.

TA addresses below are analysis VAs: stored ELF VA plus `0x100000`; primary text file offset is analysis VA minus `0x100000` plus `0x1000`. ABL and provider addresses are ImageBase-zero PE RVAs. `tz` addresses are outer-ELF VAs and can be mapped through its `PT_LOAD` records by `inspect_tz_storage.py`.

## 3. ABL state and custom-key handling

### 3.1 Whole-state request, not an unlock-byte request

The ABL mirror is `0xec8` bytes at `0x2b3130`.

| Field | Mirror offset |
|---|---:|
| unlock | `+0xd` |
| unlock-critical | `+0xe` |
| custom-key length | `+0x94` |
| custom-key data | `+0x98` |
| authorization A/B | `+0xd72` / `+0xd73` |

`0x1dc10` rejects custom-key lengths above `0x800`, stages the accepted bytes and length in the mirror, then calls `0x12480(1,0x2b3130,0xec8)` at `0x1de2c`. Clear helper `0x1df50` zeroes the key bytes and length and makes the same whole-state request. These are RAM changes followed by a provider request, not proof of persistent storage or unlock.

Normal unlock setters `0x19070` and `0x191e0` do write mirror `+0xd` and `+0xe`, respectively, before their own `0xec8` provider calls (`0x190ac..0x190bc`, `0x1921c..0x1922c`). The custom-key setter contains no direct call to these setters. Raw TA command `0x203` is a transport operation and is not equivalent to either setter.

The decoded ordinary and critical fastboot paths compare the cached unlock bytes and use the value-one stub at `0xac958` to reach dispatch `0x18d30`. This establishes how the normal ABL paths request unlock state, not that an arbitrary raw `0x203` request reaches an accepted persistent transition.

### 3.2 Bounded indirect custom-key consumers

- Getter `0x1e1b0` has only direct caller `0x4d20c` in the scanned `.text`; that recovery-type-2 path hashes the returned key bytes.
- Whole-state pointer getter `0x18970` has only direct caller `0x9d848`, which reads only version offsets `+0x10` and `+0x50`.
- No raw little-endian 64-bit pointers to the enumerated getter/setter/state helpers were found.
- No general AVB key-selection or unlock consumer was established within those direct-call and raw-pointer searches.

**[I] Bounded conclusion:** persistence of an `avb_custom_key` update and use of that key for general AVB verification are separate propositions. The searches do not exclude every possible indirect runtime data flow.

A case-insensitive literal-ASCII search of the verified `uefisecapp` image found no `devinfo`, `avb`, `avb_custom_key`, or `unlock` markers. Generic printable strings `TA_CUSTOM_PROPERTIES_NUM` and `ta_customProperties` remain as controls; this is not a claim that “custom” is absent. The result covers neither encoded strings nor indirect/runtime consumers. Reproduce it with `inspect_uefisecapp.py`; the retained output is `output/uefisecapp_string_audit.txt`.

## 4. VerifiedBootDxe provider

The fused selection is retained: `.52` `SecurityFlag=0xC4` becomes negative after `sxtb`, selecting the keymaster route in `RWDeviceState` at `0x15a4`. Plain-devinfo helpers `0x28cc` and `0x2a70` are alternatives, not evidence that the fused route uses raw `devinfo`.

For the selected route:

| Step | Evidence |
|---|---|
| allocate `0x2000` | `0x17c0`/`0x17d0` for write; `0x1874`/`0x1884` for read |
| initial whole-buffer read | command `0x202` at `0x1808..0x1830` |
| overlay caller bytes | bounded copy at `0x19b0..0x19c4`; destination length `0x2000`, source/request length supplied by caller |
| full-buffer write | command `0x203` at `0x19cc..0x19f0`; transport length `0x2000` |
| read-only route | command `0x202` at `0x18a8..0x18d4`, then bounded copy to caller at `0x1a14..0x1a24` |
| success checks | transport `x0` and response word `+8`, e.g. write `0x19fc..0x1a00` |

For the ABL's `0xec8`-byte writes, the buffer after the overlaid prefix is `0x2000-0xec8 = 0x1138` bytes. That tail is **conditionally retained from the initial read buffer**, not independently recovered old state. If the read failed and its error was masked, the contents supplied by that failed read—and therefore the apparent tail preservation—are unestablished.

The provider response template at file `0x97cc` is `{0xffffffff,0,0}`, with status word `+8` initially zero. On allocation failure, `0x1974..0x1984` clears `x22` without issuing the TA operation, and the return path can still yield zero. These provider-return edges must stay separate from backend acceptance and persistent commit.

## 5. TA command handlers and status propagation

### 5.1 Dispatch and raw transport

The 89 dispatch records represent 86 unique commands. Their format is 16-byte `<IIQ`; both selected second words are `0x100`.

| Command | Record file offset | Stored handler ELF VA | Analysis VA | Diagnostic name |
|---|---:|---:|---:|---|
| `0x202` | `0x5c720` | `0x1a8d4` | `0x11a8d4` | `READ_KM_DEVICE_STATE` |
| `0x203` | `0x5c730` | `0x1abe4` | `0x11abe4` | `WRITE_KM_DEVICE_STATE` |

Both ranges contain exactly 196 decoded instructions. They check the 12-byte request/response descriptors, fuse and storage-availability gates, a nonzero shared-buffer address, and declared capacity of at least 16 sector-size units (`0x2000`). They register that shared buffer and call the read/write primitive for 16 sectors of `0x200` bytes at sector offset zero.

ELF `JMPREL` type `0x402` binds read stub `0x1003c0`/GOT analysis VA `0x15b1e8` to dynamic symbol 110 `qsee_stor_read_sectors`, and write stub `0x1003d0`/GOT `0x15b1f0` to symbol 6 `qsee_stor_write_sectors`. Internal calls are `0x11d208` and `0x11d2ac`, respectively.

The complete reviewed handler ranges contain no decoded field access or comparison for ABL offsets `+0xd`, `+0xe`, `+0x94`, `+0x98`, `+0xd72`, `+0xd73`, mirror length `0xec8`, or custom-key capacity `0x800`. The diagnostic command names do not turn these functions into field-aware state validators.

### 5.2 Lower error, cleanup result, response word, and transport result

On lower storage failure:

1. read response bytes at `0x11ab5c..0x11ab7c`, or write at `0x11ae6c..0x11ae8c`, set `0xfffffff8` (`-8`) at response `+8`;
2. both paths converge on shared-buffer cleanup (`0x1195ac`), and copy its return into the handler result (`0x11aba4..0x11aba8`, `0x11aeb4..0x11aeb8`);
3. outer dispatch recognizes either command by `(command & ~1) == 0x202` at `0x10b1d4..0x10b1dc` and, after the handler call, overwrites response `+8` with the returned `w0` at `0x10b1f0..0x10b208`;
4. VerifiedBootDxe then checks its command transport return and that post-dispatch response word.

**[F] Consequence:** if lower storage returns an error but cleanup returns zero, the response word observed by VerifiedBootDxe is zero. A nonzero cleanup result remains visible. This corrects both the idea that the handler leaves success untouched on lower failure and the opposite idea that `-8` always survives to reject at the provider.

Separately, the read primitive's not-ready arm returns zero at `0x11d25c` without issuing its sector-read call. No runtime storage failure was observed. These are decoded status paths, not claims that failure occurred or that a successful status indicates stored data.

### 5.3 Separate keymaster boot-state RAM

Command `0x208` (diagnostic name `SET_BOOT_STATE`) dispatches to `0x10bbd0`; the reviewed setter/getter manipulate separate TA RAM globals around `0x15ca58`/`0x15ca7c`. Those reviewed functions contain no direct call to the `0x202`/`0x203` handlers or their sector primitives. This does not establish persistence of that separate RAM state or an ABL mirror-unlock transition.

## 6. Bounded `tz` storage-backend trace

The keymaster storage initializer calls its imported storage-device initializer with type `3`, null second argument, and an output-handle pointer at `0x11dbc8..0x11dbd8`.

In the same `tz`, exported `qsee_stor_device_init` at `0xd863a034` branches type 3 to exported `qsee_rpmbw_init` at `0xd86411ac`. This is an entry-name and control-flow observation, not proof of RPMB protocol guarantees.

The returned handle matters: `qsee_stor_read_sectors` and `qsee_stor_write_sectors` load the handle's first word and route values `0x10..0x8e` to `qsee_rpmbw_{read,write}_sectors`; other accepted handle ranges branch to alternate helpers (`0xd863babc`/`0xd863bbf8`). Handle initialization and its returned contents come from the service side, so this audit cannot select the later read/write branch statically.

For the named RPMB-wrapper branch, init, read, and write place selector values `-0x23`, `-0x28`, and `-0x29` in `w0` and reach common service stub `0xd8695900`; `0xd8695960` executes `svc #0x1400`. The decoded target service implementation below that boundary is not present in this trace. Generic `dh_rpmb_*` strings and other storage clients in `tz` are not evidence that this particular request passed through those routines.

Accordingly, API names containing `RPMB` do **not** establish authenticated storage, write-counter verification, replay rejection, atomic replacement, or rollback protection.

## 7. Remaining unknowns

- Concrete service-side stored bytes and whether any request produces a persistent commit.
- Verification of MACs/write counters, replay rejection, atomicity, and rollback protection.
- Which later handle-selected storage branch runs on a real device.
- Whether any lower storage failure occurs during real firmware execution.
- Every possible indirect runtime custom-key consumer beyond the enumerated static audit.
- Any externally supplied raw command that reaches a persistent mirror mutation and later ABL reload with accepted unlock semantics.

## 8. Reproduction and retained outputs

From the repository root, with Python 3 and Capstone 5:

```sh
python3 -B work/keymaster_analysis/analyze_device_state.py \
  --json work/keymaster_analysis/device_state_evidence.json
python3 -B work/keymaster_analysis/inspect_tz_storage.py \
  > work/keymaster_analysis/output/tz_storage_dispatch.asm.txt
python3 -B work/keymaster_analysis/inspect_ta_metadata.py \
  work/raw/zf10_52_keymaster.img \
  > work/keymaster_analysis/output/ta_metadata.txt
python3 -B work/keymaster_analysis/inspect_uefisecapp.py \
  > work/keymaster_analysis/output/uefisecapp_string_audit.txt
```

The successful consolidated run passes **474 focused assertions**, re-derives VerifiedBootDxe from the verified UEFI, and writes deterministic `device_state_evidence.json`. The focused `tz` run validates 10 selected exports and 32 instruction assertions. `inspect_handlers.py` and `inspect_provider.py` reproduce the instruction ranges retained under `output/`.

Capstone supplied bounded instruction evidence only; no REA/Ghidra decompilation was needed for these focused claims. No procedure coverage beyond the listed ranges is implied by these scripts.
