# ZF10 ABL exceptional `flash:` paths — locked-state audit

**Date:** 2026-11-30<br>
**Target:** `work/raw/zf10_52_linuxloader.efi`<br>
**Size:** 2,949,136 bytes (`0x2d0010`)<br>
**SHA-256:** `c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b`<br>
**Address convention:** VA = file offset; ImageBase `0`.<br>
**Primary handler:** `0x9e810`; ordinary rejection: `0x9f0d4`; firmware precheck: `0x9b904`.

## 0. Evidence rules and bottom line

Labels used below:

- **[F]** Fact decoded from the target's instructions or data.
- **[I]** Inference from call context, interface shape, or surrounding semantics.
- **[U]** Unknown without downstream implementation evidence or runtime evidence.

A call to a block-I/O or device-state protocol is a **write attempt**, not proof of a persistent commit. This report keeps five layers separate:

1. **RAM effects:** downloaded buffers, stack buffers, hashes, cached fields, and the device-state mirror at `0x2b3130`;
2. **ABL-visible calls:** direct or indirect protocol requests made by the ABL;
3. **provider-visible behavior:** the decoded UFSDxe/VerifiedBootDxe implementation and the status it returns;
4. **backend acceptance:** the SCSI device, keymaster TA, FRP interface, erase protocol, or another downstream component accepting the operation; and
5. **persistent commit:** independently established media or authoritative security-state contents after the operation.

Provider-reported success, including synchronous SCSI completion or a zero TA response status, belongs to layer 3/4 as stated; it is not independent evidence of layer 5. RAM initialization, hashing, and scratch use by UEFI services are not persistent writes. A downloaded buffer, stack buffer, or RAM key buffer is not persistent merely because it survives part of the handler.

The **fresh/default secure-retail locked/no-authorization case** below means nonzero secure/VB state, firmware-precheck bypass byte `0x2cbee0==0`, ASUS authorization flags A/B clear, and the normal `super` lookup predicate `0x8fd0()!=0` needed for the `userdata` ordinary-rejection result. `secure=yes` is not treated as a synonym for the Android unlock byte. This is a static reachability configuration, not a runtime measurement of a device.

### Findings in one paragraph

**[F]** The ordinary rejection at `0x9f0d4` is not a universal name check: names for which `0xaa914` returns zero branch around it at `0x9ebf8`. The firmware-content precheck applies only to 16 recognized names; all five focused names (`boot`, `asuskey`, `devinfo`, exact `partition`, and `userdata`) skip that content check. In the stated fresh/default case, `boot`, `asuskey`, direct `devinfo`, and exact `partition` bypass ordinary rejection and reach their later raw/GPT routes, whereas `userdata` is rejected before its special zero/erase branch. The reviewed raw UFS provider chain contains no ABL lock/authorization gate, but a returned success is still not independent proof of changed media. Direct `devinfo` is raw partition I/O, not the TA-backed VerifiedBoot state store. Exact `frp` has an independent locked-state rejection. Exact `sig` verifies an RSA-2048 signature over a SHA-256 digest of the formatted SSN and, only after verification succeeds, calls a separate FRP interface operation that attempts to overwrite 4 KiB with zeros. That operation is neither a demonstrated successful erasure nor a bootloader-unlock setter. Exact `signature` is not an alias for `sig` and has no special persistent write.

### Security conclusions

1. **[F] No exceptional `flash:` path examined here directly calls the cached-unlock setters `0x19070` or `0x191e0`.** No bootloader unlock is proven. A custom-key or metadata-state update is security-relevant state handling, but is not thereby an unlock transition.
2. **[F] Direct `flash:frp` fails closed in the stated locked case.** With secure/VB state set, both authorization flags clear, and helper `0x2d9a0()` returning its decoded zero, execution reaches `Can not flash frp` at `0x9fcf0`.
3. **[F] `flash:sig` is cryptographically gated.** The FRP call is after, not before, successful RSA verification. No signature-free edge from this handler's `sig` branch to `0x27820` was found. RSA verification, attempted FRP overwrite, successful FRP erasure, and bootloader unlock remain four distinct propositions.
4. **[F] `asuskey2` has a proven RAM-copy effect only.** `asuskey` and `asuskey3` have no corresponding dedicated dispatch and fall into generic handling. Generic write machinery does not prove a persistent token write or an unlock primitive.
5. **[F] The common-tail `system` action conditionally attempts to set verity state to `1`, not to disable verity or unlock the device.** It is conditional on current verity state being zero and the operation status being zero.
6. **[F] Ordinary ABL raw/GPT writes and UFSDxe `WriteBlocks` do not consult the ABL lock state, authorization flags A/B, `BlockIo.Media.ReadOnly`, or the UFS write-protect helper family in the reviewed chains.** They do perform protocol, bounds, media-ID, SCSI-completion, and sense/status handling. This resolves the software provider path, not physical-media acceptance.
7. **[F] The unmodified `.52` `SecurityFlag=0xC4` selects VerifiedBootDxe's keymaster-TA route for device-state I/O.** TA handlers `0x202`/`0x203` are present and implement fixed `0x2000`-byte shared-buffer sector transport, not decoded field-aware validation. Their lower storage status can be masked by cleanup plus outer dispatch; provider-visible success and service-side persistent acceptance remain distinct and **[U]**. See `work/keymaster_analysis/DEVICE_STATE_AUDIT.md`.
8. **[U] No persistent on-device outcome is proven by this static audit.** Successful FRP erasure, raw/sparse media changes, GPT replacement, device-state commits, and slot changes remain unproven even where ABL and provider write calls exist.

## 1. Entry gates: what the ordinary rejection does and does not cover

### 1.1 Firmware precheck precedes special dispatch

**[F]** At `0x9eb00`–`0x9eb28`, when `0x137d0()!=0` and byte `0x2cbee0==0`, the handler calls:

```text
0x9eb20: bl 0x9b904        ; downloaded data and size
0x9eb28: b.ne 0x9ebe0     ; nonzero: continue
```

A zero result follows the `check %s fail` path at `0x9eb2c`–`0x9eb90`. The precheck therefore occurs before the ordinary name rejection and before the special-name dispatch discussed below. A nonzero `0x2cbee0` follows the separate `disable_checkfw=1,skip fw check` path at `0x9eb94`–`0x9ebdc`.

**[F] Exact precheck scope.** Exhausting the second recognized-name table branches directly to `0x9ebe0`, skipping `0x9b904`; it is not a precheck success. The complete 16-name content-check scope is:

```text
abl, uefi, multiimgoem, imagefv, aop_config, devcfg,
tz, featenabler, cpucp, shrm, aop, qupfw,
xbl_config, uefisecapp, keymaster, storsec
```

Consequently `boot`, `asuskey`, `devinfo`, exact `partition`, and `userdata` all skip this content check. This does not bypass later name, lookup, size, format, protocol, or backend gates. The precheck instruction audit and fresh/default gate analysis are recorded in `work/FIRMWARE_PRECHECK_HARNESS.md`; no precheck-derived write or unlock primitive is claimed here.

### 1.2 Ordinary rejection predicate

**[F]** Rejection at `0x9f0d4` requires all of the following:

```text
0x8fd0()  != 0
0xaa914(name) != 0
0x137d0() != 0
0x1ae10() == 0
0x1ae60() == 0
```

The decisive edges are:

- `0x9ebe0`–`0x9ebe8`: `0x8fd0()==0` skips this rejection logic.
- `0x9ebec`–`0x9ebf8`: `0xaa914(name)==0` branches to `0x9ec20`, bypassing `0x9ebfc`–`0x9f0d4`.
- `0x9ebfc`–`0x9ec1c`: secure state and the two authorization helpers determine whether the final branch to `0x9f0d4` is taken.

**[F]** In the table-driven mode (`(0x4eff0() & ~1) == 2` at `0xaa964`–`0xaa970`), `0xaa914` returns one only for the four UTF-16 names at `0x1069d8`:

```text
misc, metadata, userdata, asdf
```

Otherwise, and after all four entries fail to match, it returns zero at `0xaa9b4`. Thus special and generic names outside that table can avoid ordinary rejection. This is a control-flow fact, not proof of persistent access.

**[F]** `0x137d0` is the secure/VB-state helper used here. It is not the cached-unlock getter `0x18830`, and `0x1ae10`/`0x1ae60` are separate authorization helpers. These states must not be collapsed into one “unlocked” variable.

### 1.3 Focused fresh/default UFS matrix

This table assumes the configuration defined in section 0 and exact names as shown. “Reaches” is a static control-flow result after the two entry checks, not a payload-format or runtime-success guarantee.

| Exact `flash:` name | Entry result in stated case | ABL-visible effect after entry | Provider/backend and persistent result | Unlock result |
|---|---|---|---|---|
| `boot` | Skips 16-name content precheck; `0xaa914==0`, so bypasses ordinary rejection | Generic raw/sparse attempts after lookup and format checks; a successful raw write can lead to the boot-record GPT-attribute update in section 5.4 | Reviewed UFSDxe path submits writes without an ABL lock/authorization check; media commit **[U]** | No setter call; GPT attributes are not active-slot selection |
| `asuskey` | Same entry result as `boot` | Generic raw/sparse handling only; no `asuskey2` RAM-token copy or dedicated token operation | Partition existence, payload route, SCSI/device acceptance, and media commit are not established | No token verifier or unlock setter in this `flash:` route |
| direct `devinfo` | Same entry result as `boot` | Generic raw partition I/O; does **not** call `0x12480` and does not address the VerifiedBoot state mirror | Raw UFSDxe path, not keymaster-state acceptance; raw media commit and any effect on authoritative TA state **[U]** | Raw partition bytes are not a demonstrated `+0xd`/`+0xe` state transition |
| exact `partition` | Skips content precheck and ordinary rejection | Raw fallback or validated GPT-image update attempts in section 6 | UFSDxe/GPT status and media commits remain distinct; full GPT replacement **[U]** | No slot selection or unlock setter |
| `userdata` | Skips content precheck, but `0xaa914!=0`; secure state plus clear A/B flags reaches `0x9f0d4` | Special `0xaa9d0` zero/erase branch is **not reached** in this configuration | No zero write or erase request from this path in the stated case | None |

The `userdata` special branch remains relevant under other gate configurations and is documented in section 8.2. Metadata-bundle handling is different again: bundle records named `devinfo` or `partition` are independently rejected by the 24-name critical gate when `0x18880()==0` (section 7.1).

## 2. Dispatch and effect matrix

Except for the explicit fresh/default `userdata` result, rows after the entry gates are conditional on actually reaching the stated comparison. “Attempt” does not mean “committed.” Provider-reported success and independently verified persistence are separate outcomes.

| Name or class | Proven incoming edge | RAM / computational effect | ABL/provider-visible write attempt | Proven persistent outcome |
|---|---|---|---|---|
| `avb_custom_key` | compare `0x9ec6c`–`0x9ec7c`; call `0x1dc10` at `0x9ed3c` | for lengths `0..0x800`, stages custom-key data at `+0x98` and length at `+0x94` in the device-state mirror | `0x12480(1,0x2b3130,0xec8)` at `0x1de2c`; fused `.52` provider routes to keymaster TA | **[U]** TA acceptance/state commit unknown; **not unlock** |
| `userdata` | special compare `0x9ec9c`–`0x9ecac` and call `0xaa9d0` at `0x9ed9c`, but the fresh/default locked case is rejected earlier at `0x9f0d4` | if reached under another configuration, allocates and zeroes a 4 KiB RAM buffer | if reached: 4 KiB zero write via `0x13290` at `0xaab4c`; separate erase tail `0x13a20` at `0xaabe0` | no request in stated default case; otherwise media result **[U]**; **not unlock** |
| `partition:0` … `partition:6` | comparisons `0x9eef0`–`0x9effc` | calculated CRCs stored at `0x2b2338`–`0x2b2350` | none from the CRC-bookkeeping operation itself | none |
| exact `partition` | comparison `0x9f3bc`–`0x9f3cc` to `0x9f9fc` | storage-type setup and cached GPT updates | raw fallback `0xaabe8` at `0xa00fc`, or GPT-image update `0x3ccc0` at `0xa0118` | **[U]** backend-dependent |
| `sha256` | `0x9f438`–`0x9f448` to `0x9f680` | SHA-256 of downloaded data and formatted response | none found | none |
| `sig` | `0x9f45c`–`0x9f46c` to `0x9f914` | SSN formatting, SHA-256, DigestInfo construction, RSA verification | after valid RSA only: FRP interface operation through `0x27820`, including a zeroed 4 KiB buffer | **[U]** erasure unknown; **not bootloader unlock** |
| `asuskey2` | `0x9f48c`–`0x9f49c` to `0x9fa6c` | zeroes `0x41` bytes at `0x2cc2f5`; copies `0x40` downloaded bytes there | none found | none |
| `asuskey`, `asuskey3` | no dedicated comparison in this handler; generic fallthrough `0x9f554` | generic receive/bookkeeping | generic raw/sparse machinery if lookup and checks pass | **[U]** no token persistence or unlock proven |
| `frp` | `0x9f4b4`–`0x9f4c4` to independent gate `0x9fc7c` | diagnostics/gate only before decision | permitted cases return to generic handling at `0x9f4c8`; locked unauthorized case is rejected | direct locked write not reached; authorized backend result **[U]** |
| `CRC` | `0x9f4d8`–`0x9f4e8` to `0x9fcfc` | writes supplied value to `0x2b2358` | none found | none |
| `CRC_` prefix | `0x9f508`–`0x9f520` to `0xa01b8` | supplied/expected CRC bookkeeping, including `0x2b2354`/`0x2b2358` | none found in this special operation | none |
| exact `signature` | `0x9f53c`–`0x9f550` directly to common tail `0xa1834` | common-tail processing only | no special persistent write; no RSA/FRP path | none |
| other generic names | fallthrough `0x9f554` | slot-aware lookup, receive and variable bookkeeping | raw, sparse, or format-specific handlers depending on data and partition | **[U]** locked-storage acceptance unknown |
| `system` common tail | exact-name test `0xa1838`–`0xa1864` after prior processing | if verity is zero and status is zero, cached verity byte becomes `1` | `0x18bc0(1)` via `0xaca24` at `0xa18a0`, then `0x12480` at `0x18c0c` | **[U]** verity-state commit unknown; **not unlock** |

## 3. Hash, token, CRC, and look-alike names

### 3.1 `sha256`: response processing, not a write

**[F]** The `sha256` branch starts at `0x9f680`. It takes the downloaded data pointer and size at `0x9f6c8`–`0x9f6cc`, zeroes a 32-byte digest buffer, and calls `0xac89c` at `0x9f86c`. Success reaches the hex-format/response sequence at `0x9fb80`–`0x9fc2c`. No partition or device-state write call occurs in this branch.

### 3.2 `asuskey2`: bounded RAM-token result

**[F]** At `0x9fac8`–`0x9fae4`, the handler:

1. forms destination `x26+0x3ad`, resolving to `0x2cc2f5`;
2. zeroes `0x41` bytes;
3. copies exactly `0x40` bytes from the downloaded buffer to that destination.

The later reference at `0x9fb2c` passes `0x2cc2f5` to the diagnostic format `mmc_hash_buf = %a`. There is no partition lookup or persistent-write call in the `asuskey2` branch before it goes to the common tail.

**Bounded negative:** a full linear `.text` scan covering **261,757 instructions** found no direct reference into this token-buffer range other than that diagnostic reference; the writer itself uses a computed base plus offset. This excludes direct references within the decoded scan, not every possible indirect consumer.

**[F]** No dedicated `asuskey3` comparison exists in handler `0x9e810`–`0xa1a20`. `asuskey`, `asuskey3`, and other unrecognized names reach generic handling at `0x9f554`. Reaching generic raw/sparse code is not evidence that an `asuskey` token partition exists, that a locked backend accepts the write, or that any unlock verifier consumes the downloaded bytes.

### 3.3 `CRC`, `CRC_`, and `partition:0`–`partition:6`

**[F]** The CRC32 calculator used for the initial `partition` data is `0x352f0`, called at `0x9ee9c`. The seven per-index calculated values are stored at:

```text
partition:0 -> 0x2b2338    partition:1 -> 0x2b233c
partition:2 -> 0x2b2340    partition:3 -> 0x2b2344
partition:4 -> 0x2b2348    partition:5 -> 0x2b234c
partition:6 -> 0x2b2350
```

Exact `CRC` stores the supplied four-byte value at `0x2b2358` (`0x9fd94`–`0x9fdb4`). The `CRC_` path stores its supplied value at `0xa0274` and calculated/comparison state at `0x2b2354` (`0xa03bc`–`0xa03c8`). The completion sequence compares calculated and supplied state at `0xa13cc`–`0xa1408`; when its value and terminal-index conditions match, it writes RAM byte `0x2cbee1=1` at `0xa140c`.

These are RAM bookkeeping effects. They do not themselves establish a GPT write, active-slot change, or unlock.

### 3.4 `signature` is not `sig`

**[F]** Exact `signature` is compared at `0x9f53c`–`0x9f548`; a match branches at `0x9f550` to `0xa1834`. It does not enter generic handling at `0x9f554`, does not execute the `sig` branch at `0x9f914`, and does not call the RSA verifier or FRP helper. Since the name is not `system`, the common-tail verity condition does not supply a special persistent write either.

## 4. Direct `frp` versus signed `sig`

### 4.1 Direct `frp` has an independent locked-state rejection

**[F]** The gate at `0x9fcc4`–`0x9fcec` returns to generic handling at `0x9f4c8` if any of these permits it:

- `0x137d0()==0`;
- `0x1ae10()!=0`;
- `0x1ae60()!=0`;
- `0x2d9a0()!=0`.

Otherwise execution reaches:

```text
0x9fcf0: ... "Can not flash frp"
0x9fcf8: b 0xa11d8
```

**[F]** In the decoded `0x2d9a0` routine, the return value comes from the stack slot initialized to zero at `0x2d9b4`–`0x2d9bc` and returned at `0x2dd58`–`0x2dda8`; no nonzero assignment to that return slot was found. Therefore the secure-state/both-authorization-flags-clear case is statically rejected by this gate.

The signed `sig` path below does not go through this direct-`frp` name gate.

### 4.2 `sig`: exact signed message and key

**[F]** The `sig` handler begins at `0x9f914`:

1. `0x19e10` formats the global SSN string at `0x2b3fb1` with format `"%a"` at `0xeb447`, using maximum length `0x10`.
2. `0x9de84` tails to string-length routine `0x20a8`.
3. `0xac89c` at `0x9f9a0`, resolving to hash routine `0x467f0`, hashes those formatted SSN bytes into a 32-byte digest.
4. `0x9fdf8`–`0x9fed4` constructs a `0x33`-byte SHA-256 DigestInfo message at `sp+0xb0`: a `0x13`-byte prefix followed by the 32-byte digest.
5. `0x9fee4`–`0x9fef0` copies exactly `0x100` downloaded bytes as the candidate signature.
6. `0x9ff04` selects certificate selector `1`; `0x9ff08` calls `0x471c0` with signature length `0x100` and message length `0x33`.

**Data-flow correction:** outline thunk `0xac0d4` overwrites `x19`. Consequently the length passed at `0x9f99c` is the formatted-string length returned through `0x9de84`, not the original partition-name pointer. This conclusion comes from disassembling the thunk, not from register appearance at the call site.

**[F]** Verification continues through:

```text
0x471c0 -> 0x46d80 -> 0x46010
```

Selector `1` resolves to DER certificate `0x121b4c`, length `0x361`. Parsed properties are:

- RSA-2048 public key, exponent 65537;
- self-signed certificate with subject and issuer `C=AU, ST=Some-State, O=Internet Widgits Pty Ltd`;
- serial `CAFCE5C05B9A73D0`;
- validity 2017-06-22 02:32:06 UTC through 2048-06-23 02:32:06 UTC;
- DER SHA-256 `1d96ae883c228bd27bfbc92bd9837ccee87af81323938c6fecec29487f9f7de7`;
- SubjectPublicKeyInfo (SPKI) SHA-256 `4b6b8d9c03a0b467ce43fa372580fedb91012345652307423c11a33e019c1041`;
- RSA-modulus SHA-256 `e3a64cfd5c6baba89a0250dee4b8d7148441900e40f4c6c2f6efe6bb86307ac6`.

This is **not** the AsusUnlock DER at `0x121438`. The `sig` key and bootloader-unlock authorization must therefore remain separate concepts. The OpenSSL-default-looking subject fields are not key provenance; exact public-key comparisons are in section 4.4.

### 4.3 Verification success reaches an FRP overwrite attempt

**[F]** At `0x9ff0c`, a zero verification result branches to `0xa0440`; `0xa0440` calls `0x27820`. A nonzero result instead produces `Verify FRP Unlock Signature Failed!!` at `0x9ff10`–`0x9ff18`.

Inside `0x27820`:

- `0x11010` is called at `0x27988` to obtain the interface;
- a `0x1000`-byte buffer is allocated at `0x27c2c`–`0x27c3c`;
- interface method `+0x18` is called at `0x27d40` with that buffer;
- the buffer is zeroed at `0x27d48`–`0x27d6c`;
- interface method `+0x20` is called at `0x27d90` with offset zero, length `0x1000`, and the zeroed buffer;
- the second method's status is returned through the helper's status path.

**[I]** In this caller context, the second operation is an attempted FRP overwrite with zeros. The nearby `FRP Unlock` strings do not prove the plaintext signed, the key's purpose beyond this selected path, successful erasure, or bootloader unlock.

**[U]** The implementation behind the interface returned by `0x11010` was not resolved. Even a zero return status would establish only backend-reported success at this layer, not independently verified media contents. No call to `0x19070` or `0x191e0` occurs in this chain.

### 4.4 `sig` test-key comparison and provenance boundary

**[F]** The DER, SPKI, and modulus hashes below were calculated from the actual public-key material. Comparing SPKI and modulus avoids treating a certificate-encoding difference as a key match. Every listed value differs from the corresponding `sig` value in section 4.2.

| Comparator | DER SHA-256 | SPKI SHA-256 | RSA-modulus SHA-256 |
|---|---|---|---|
| canonical AOSP `testkey.x509.pem` | `a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc` | `ef57b690165cb561b5026922c00d2d6574e8b184fa7d161e076f06e06e6d35db` | `9be0d75bd0a4947485e874b0b8ca5be4cc938a3cb9b0594d724acaa75aa81ef7` |
| qtestsign `ROOT_KEY` public key | — (private-key source, no certificate compared) | `42f96c3459a8d8cb924350e05acf4fd2959fdc1e82e330030c60f6921b577a78` | `22621a37bd6ecb248fe9247cce8b93edf90a72a4b32f3cbfe0e5792403aa2a5b` |
| qtestsign `ATT_KEY` public key | — (private-key source, no certificate compared) | `21b8459b1c0f28fa08ad0a07e63748114c77fe87961d64711390d3085dc3f29b` | `b40bfcbddf2ea2686b16fd95b4a8baf644fd7fefa318cc504761c43a654eacd2` |
| inspected ASUS recovery `CN=AI2302` certificate | `ed4a0871794665c52589bf41ac9cfe7f03627c579d960a94cf6f67c2be2ba874` | `fae4fde5d84bb56209f36ac217de92e45e55870830fc55f51e2c1f71d58b9b39` | `0bba89e6fe635239d7d16e17c9dda20ab00073de31f9932220c514d1e033c101` |

Exact public comparator sources and inspected revisions:

- AOSP: [`target/product/security/testkey.x509.pem`](https://android.googlesource.com/platform/build/+/045a3d6a3e359633a14853a5a5e1e4f2a11cbdae/target/product/security/testkey.x509.pem), revision `045a3d6a3e359633a14853a5a5e1e4f2a11cbdae` (the inspected `main`).
- qtestsign: [`mbn/cert.py`](https://github.com/msm8916-mainline/qtestsign/blob/0eef3b552b1ada848f22bad38ab2e40407307c5b/mbn/cert.py), revision `0eef3b552b1ada848f22bad38ab2e40407307c5b` (the inspected `main`), and its [README](https://github.com/msm8916-mainline/qtestsign/blob/0eef3b552b1ada848f22bad38ab2e40407307c5b/README.md). The README describes a dummy chain and explicitly says actual signatures are not generated. qtestsign is a public Qualcomm-format test-signing comparator, not evidence of an ASUS or Qualcomm production key.

**Conclusion:** no exact match was found to these applicable canonical AOSP and qtestsign public test keys, so this audit does **not** label the `sig` certificate an AOSP/Qualcomm test key. The non-match is bounded to the listed comparators; it is not a claim to have enumerated every public key. The certificate's origin and the corresponding private key's availability remain **[U]**. This provenance question does not change the independently proven RSA gate or the distinction between FRP erasure and bootloader unlock.

## 5. Generic raw and sparse writes, slots, and GPT side effects

### 5.1 Slot-aware lookup is not a slot-state write

**[F]** `0x9a490` performs slot-aware partition lookup. It uses slot byte `0x2cbedd`, slot counter `0x2b2360`, and per-slot records based at `0x2b9280` with record stride `0xcf8` (`0x9a4c0`–`0x9a514`). It returns lookup/status data; it does not write active-slot state.

Generic RAM cleanup at `0xa0f88`–`0xa1120` unlinks and frees fastboot-variable records, including `has-slot`, `current-slot`, slot-status variables, and system-partition variables. This is linked-list/variable-cache bookkeeping, not proof of a persistent slot switch.

### 5.2 Raw route

**[F]** Generic raw helper `0xaabe8`:

- calls slot-aware lookup `0x9a490` at `0xaac54`;
- checks partition size against the requested length at `0xaaca0`–`0xaacb4`;
- calls `0x13290` at `0xaaccc`, resolving to common block-I/O helper `0x129b0`;
- only after a successful write and applicable boot/slot checks calls `0xaafc8` at `0xaad0c`.

Thus an arbitrary generic name reaching this code establishes a raw-write **attempt**, subject to lookup, size, format, protocol, and backend outcomes.

**[F] ABL BlockIo boundary.** `0x129b0` invokes BlockIo method `+0x20` (`WriteBlocks`) at `0x12dd0`–`0x12dfc` in its block loop. Its unaligned-tail path uses method `+0x18` (`ReadBlocks`) at `0x13010`–`0x13030`, then method `+0x20` at `0x13144`–`0x13164`. Wrapper `0x13290` calls method `+0x28` (`Flush`) at `0x132f4`–`0x132fc` only after `0x129b0` returns zero; write/flush errors are propagated. Sparse call sites that enter `0x129b0` directly are not thereby claimed to execute the `0x13290` flush wrapper.

### 5.3 Sparse route and both worker entries

**[F]** Sparse magic `0xed26ff3a` is tested at `0x9f560`–`0x9f568`. Two worker-entry routes exist:

1. threaded: `0x9f664 -> 0x9b6e0`, with thread main `0x9a60c` supplied at `0x9b700`–`0x9b708`, then worker call `0x9a670`;
2. direct: `0xa0d44 -> 0x9a6c8`.

At `0xa0d28`–`0xa0d34`, the direct worker call is suppressed when `0x2cbede==1` and the resolved partition size is greater than downloaded size global `0x2cbf50`; otherwise the alternate direct edge remains relevant.

Worker `0x9a6c8` performs its own partition lookup at `0x9a774`, validates sparse header/chunk bounds and expanded sizes, and directly calls `0x129b0` at `0x9aeb4` and `0x9b050`. Those are sparse payload-write attempts. They are not proof that locked storage accepts either raw chunks or expanded fill data.

### 5.4 Boot post-write GPT attribute update

**[F]** After a successful raw write and the applicable boot/slot tests, `0xaafc8` locates the slotted boot record and modifies its GPT attribute field at `0xab098`–`0xab0b4`:

```text
new = (old & 0xff3fffffffffffff) | 0x003b000000000000
```

It then calls `0x3af10(1)` at `0xab0b8`.

**[F]** `0x3af10` is a GPT synchronization/write routine: flag bits 0 and 1 control cached-record merge behavior, BlockIo writes occur at `0x3bfb4` and `0x3bfe0`, and flush occurs at `0x3c0ec`. A UBI-side route calls `0x3af10(3)` at `0xa097c`, followed by `0x3cb10` and `0xaa050` at `0xa0980`–`0xa0984`.

**Conclusion:** the boot helper attempts a persistent partition-attribute update after a successful raw write. It is not active-slot selection merely because the record is slotted, and it is not an unlock setter. Whether the GPT write commits remains **[U]**.

### 5.5 Resolved UFSDxe `WriteBlocks` provider path

The provider is the `UFSDxe` PE32 extracted from the same `.52` `uefi` image, SHA-256 `20393543369865b1256c1f4944c60838af6ef5e7029f07639c59a9f06deeb9fe`. Addresses in this subsection are relative to that module with ImageBase 0, not ABL addresses.

**[F]** The traced path is:

```text
BlockIo.WriteBlocks
  -> UFSDxe 0x15ac
  -> dispatcher 0x4a10 with operation 2
  -> 0x316c (called at 0x4b3c)
  -> 0x9808 / 0xa3d0
  -> synchronous submission 0xd218 (called at 0xa504)
```

At `0x3238`–`0x3248`, `0x316c` requires byte-count alignment to the block size. At `0x3270`–`0x328c` it bounds the LBA range by the media's last-block value, and at `0x3290`–`0x3298` it checks the media ID. A zero-length request returns success at `0x3354`; nonzero work is chunked. The `0xa3d0` path constructs SCSI WRITE(10), including opcode `0x2a` at `0xa460`, and submits it through `0xd218`. The return path handles submission/completion errors, CHECK CONDITION/sense processing, and nonzero device status rather than unconditionally returning success.

**[F] Bounded lock-gate negative.** The reviewed ABL raw/GPT paths and this UFSDxe write chain do not consult ABL secure/unlock state, authorization flags A/B, `BlockIo.Media.ReadOnly`, or the UFS LBA/power-on/secure write-protect helper family before the ordinary write. This means those ABL states are not an additional software gate in this provider path. It does not mean that device firmware, LU configuration, write protection, hardware errors, or other lower mechanisms must accept the command.

**Provider-success boundary:** a zero `WriteBlocks` result establishes provider-reported success after the decoded synchronous command/status path. It is stronger than merely observing an ABL indirect call, but it is still not an independent readback or other proof that the requested physical-media contents persist. All raw, sparse, boot-attribute, direct-`devinfo`, and GPT media commits therefore remain **[U]** in this static audit.

## 6. Exact `partition`: raw fallback versus GPT-image replacement

**[F]** Exact-name handling begins with the comparison at `0x9f3bc`–`0x9f3cc`. Storage-type setup starts at `0x9f9fc` and includes UFS/EMMC handling. Two write-attempt routes are present:

- raw fallback through `0xaabe8` at `0xa00fc`, after the check at `0xa00e4`–`0xa00e8`;
- GPT-image update through `0x3ccc0` at `0xa0118`.

For the GPT-image route:

1. `0x3ccc0` calls validator `0x3d0a0` at `0x3ccf8` to validate image/storage type;
2. the applicable type-1 path sets byte `0x2c4168=1` at `0x3ce9c`–`0x3cea4`;
3. `0x3d190` is called at `0x3ceb4`.

**[F]** `0x3d190` contains separate media-write attempts for:

| Structure | Call site |
|---|---:|
| protective MBR | `0x3d820` |
| primary GPT header | `0x3d920` |
| secondary GPT header | `0x3da64` |
| primary GPT entries | `0x3dbb8` |
| secondary GPT entries | `0x3dd14` |
| flush | `0x3ddf8` |

The success diagnostic is at `0x3df98`. Reaching any of these calls is still only an ABL-visible attempt. A full GPT-image write is distinct from the single boot-record attribute update in section 5.4, and neither proves active-slot selection or unlock.

**Host-emulation supplement.** `work/ZF10_SPARSE_GPT_HOST.md` records 50 focused original-instruction cases and a 1,200-execution seeded GPT sweep. It confirms a bounded input-relative RAM-write candidate in patch helper `0x447f0`: at empty entry index zero, two eight-byte geometry values are stored at `B + 2*S + 0xffffffa8` and `B + 2*S + T + 0xffffffa8` when witness pages are mapped. Unmapped runs stop at the first attempted store. This is not an arbitrary address/value primitive, persistent GPT write, PC control, or unlock; actual runtime allocation layout, consumers after return, and device persistence remain unresolved. Mock `WriteBlocks.accepted=true` is host-backend acceptance only.

## 7. Metadata/meta-image bundles and `devinfo`

### 7.1 Critical-name gate before record writes

**[F]** Bundle records are bounds-checked and then passed to raw helper `0xaabe8` at `0xa14cc`. Immediately before that write loop, `0x18880()` is called at `0xa14b0`:

- nonzero: proceed toward record writes;
- zero: scan the critical-name table at `0x1069f8` before permitting each write.

`0x18880` reads cached byte `0x2b313e`, distinct from cached-unlock byte `0x2b313d` read by `0x18830`.

All 24 critical names decoded from the `0xc0`-byte pointer table are:

```text
abl, rpm, tz, sdi, xbl, hyp, pmic, bootloader,
devinfo, partition, devcfg, ddr, frp, cdt, cmnlib, cmnlib64,
keymaster, mdtp, aop, multiimgoem, secdata, imagefv, qupfw, uefisecapp
```

A match follows rejection at `0xa1514`–`0xa1528`. A nonmatch after the full table reaches the record write at `0xa14bc`–`0xa14cc`. Thus `devinfo`, `frp`, `partition`, and the other listed critical records have a separate metadata-bundle lock even when the earlier ordinary name gate was bypassed. Noncritical records still have only a proven raw-write attempt, not proven locked persistence.

### 7.2 Post-bundle device-state update is not an unlock-byte write

**[F]** After record processing, `0xa16c0` calls `0x19350`; this is its only direct incoming call found in the target scan. The helper compares its name argument with exact `bootloader` at `0x1937c`–`0x1938c` and constructs a bounded `"kalama-" + bundle_string` value in one of two state-mirror destinations:

| Name argument | State offset | Address |
|---|---:|---:|
| exact `bootloader` | `+0x10` | `0x2b3140` |
| every nonmatching name | `+0x50` | `0x2b3180` |

It then calls:

```text
0x196cc: 0x12480(1, 0x2b3130, 0xec8)
```

This is a whole-state I/O request associated with bundle metadata, not evidence that every state field changed. The helper does not directly write unlock byte `+0xd`, unlock-critical byte `+0xe`, authorization flag A `+0xd72`, or authorization flag B `+0xd73`, and it does not call either unlock setter. For the unmodified `.52` configuration the request takes the VerifiedBootDxe keymaster-TA route described in section 8.4; TA acceptance and authoritative persistence remain **[U]**.

### 7.3 Direct `flash:devinfo` is not this state-store operation

**[F]** Exact direct `devinfo` has no special comparison in this handler and reaches generic raw/sparse handling. It does not call `0x19350`, `0x12480`, the unlock setters, or the VerifiedBoot device-state protocol as part of its generic write operation. Its payload is supplied to raw partition I/O after lookup and format checks.

This distinction is decisive for the fused `.52` configuration: raw bytes written or attempted at offsets in a partition named `devinfo` are not automatically writes to the same logical offsets in the keymaster-maintained authoritative state. No raw-to-TA synchronization, authoritative `+0xd`/`+0xe` change, or unlock is established. A metadata-bundle record named `devinfo` follows section 7.1 instead and is rejected in the stated critical-state configuration.

## 8. `avb_custom_key`, `userdata`, and verity state

### 8.1 `avb_custom_key`: bounds, state write, and bounded consumers

**[F]** `0x1dc10` accepts lengths `0..0x800`; its `length - 0x801` unsigned test at `0x1dd14`–`0x1dd1c` rejects larger values. On the accepted path, `0x1ddec`–`0x1de20` copies the supplied bytes to state offset `+0x98` (data address `0x2b31c8`) and stores the length at `+0x94` (`0x2b31c4`). It then requests `0x12480(1,0x2b3130,0xec8)` at `0x1de2c`. These copy/length stores are RAM-mirror effects before the protocol result; the whole-state request is a separate provider/TA operation.

The companion clear helper `0x1df50` zeroes all `0x800` custom-key bytes at `0x1e04c`–`0x1e078`, sets the length to zero at `0x1e07c`–`0x1e084`, and issues the same whole-state write at `0x1e090`.

**[F] Getter and direct caller.** Getter `0x1e1b0` returns status zero with data pointer `0x2b31c8` and length from `0x2b31c4` at `0x1e2a4`–`0x1e2c8`. The only four-byte-aligned direct `BL 0x1e1b0` caller found is `0x4d20c`, in recovery-type-2 `GetCertFingerPrint` handling. On getter success (`x0==0`), that path hashes the returned custom-key bytes with the AVB SHA-256 sequence at `0x4d320`–`0x4d350`. Recovery type 1 instead invokes VerifiedBoot method `+0x48` at `0x4d35c`–`0x4d36c`; it is not this getter call.

**Bounded consumer negative:** raw little-endian pointer searches and scans for statically formed data references found custom-key data/length accesses only in the setter, clear, and getter paths described above. No general AVB verification/key-selection consumer was established. This is not a mathematical exclusion of every indirect runtime flow, and the recovery fingerprint result must not be equated with general AVB key selection.

This is custom-key/device-state handling, not a call to an unlock setter. Even a successful TA-reported state update would not, from this code alone, establish a `+0xd`/`+0xe` transition or bootloader unlock.

### 8.2 `userdata`

**Fresh/default reachability correction:** although `userdata` skips the 16-name content precheck, it is one of the four names for which `0xaa914` returns one. With secure/VB state nonzero and authorization flags A/B clear, the handler therefore reaches ordinary rejection `0x9f0d4` before the special comparison at `0x9ec9c`. The following zero/erase operations are **not reached by exact `flash:userdata` in the stated fresh/default locked/no-authorization case**.

**[F]** Under a configuration that reaches it, `0xaa9d0` first resolves the partition through `0x9a490` and calls `0x13c90` at `0xaaa44`. On the applicable route it allocates and zeroes a 4 KiB RAM buffer at `0xaab20`–`0xaab34`, then attempts a 4 KiB zero write through `0x13290` at `0xaab4c`. After that write reports success and the exact `userdata` check at `0xaaba4`–`0xaabb4` passes, the helper tails to protocol erase routine `0x13a20` at `0xaabe0`.

These are two distinct operations: an attempted leading zero write and a separate erase-protocol call. Neither path calls `0x19070` or `0x191e0`; neither proves erased media without downstream evidence.

### 8.3 Common-tail `system`: conditional verity enable attempt

**[F]** The common tail tests exact `system` at `0xa1838`–`0xa1864`. It proceeds only if:

- `0x188d0()==0` at `0xa188c`–`0xa1894`, where `0x188d0` reads cached verity byte `0x2b31c0`; and
- operation status at `0x2cbf70` is zero at `0xa1898`–`0xa189c`.

It then calls `0xaca24` at `0xa18a0`; that thunk supplies `w0=1` and branches to `0x18bc0`.

**[F]** If the requested value differs from current state, `0x18bc0` writes cached byte `0x2b31c0=1` at `0x18bf4`–`0x18c00`, then attempts `0x12480(1,state,0xec8)` at `0x18c04`–`0x18c0c`. No rollback of the RAM byte was found on the I/O-error path in this helper.

Therefore this path can produce a **RAM verity-state change** and a **device-state write attempt**. It does not universally run for every flash, does not disable verity, and does not set bootloader unlock.

### 8.4 Resolved VerifiedBootDxe state provider and TA boundary

**[F] ABL facade.** `0x12480(op,buf,len)` locates VerifiedBoot protocol GUID `8E5EFF91-21B6-47D3-AF2B-C15A01E020EC` and invokes interface method `+0x8` at `0x125a4`–`0x125b8`, forwarding the operation, buffer, and length. This is not BlockIo and is not the direct raw `devinfo` route.

The provider is the `VerifiedBootDxe` PE32 from the same `.52` `uefi` image, SHA-256 `916ef3141394e780007aebf850af6789ee6a6bbe43f17e2616d49fdb87e86a95`. Addresses in the rest of this subsection are module-relative with ImageBase 0. Its method resolves to `RWDeviceState` at `0x15a4`. `work/keymaster_analysis/inspect_provider.py` re-derives this exact `0xf000`-byte PE from verified UEFI SHA-256 `8ddc93ab162be155e4da5a0552d657e729acaae6f7d156c01912a9f02ce64c20`.

**[F] Provider selection.** `RWDeviceState` reads the `devinfo` configuration item and `SecurityFlag` at `0x1660`–`0x16e4`. A nonzero secure-state byte together with a signed-negative `SecurityFlag` selects keymaster setup at `0x16e4`–`0x17a0`. The unmodified `.52` `uefiplat.cfg` carries `SecurityFlag=0xC4`; `sxtb` makes it negative, so the stated fused configuration takes this TA route. Runtime replacement values were not measured, but plain raw `flash:devinfo` is not evidence that this signed configuration or the TA state changed.

For the selected secure route:

| Operation | Provider-visible command sequence | Success checks |
|---|---|---|
| write (`op==1`) | TA command `0x202` at `0x182c`–`0x1830`, then `0x203` at `0x19c8`–`0x19f0` | transport return and TA response status must both be zero to follow the success/copy/return edges |
| read (`op==0`) | TA command `0x202` at `0x18a4`–`0x18d4` | transport return and TA response status must both be zero before the returned bytes are copied |

The provider checks command-transport and response-status edges, with error/fallback handling through helper `0x38e4`. Plain-devinfo alternatives are `0x28cc` for reads and `0x2a70` for writes. The write helper checks `(LastBlock+1)*BlockSize` against the requested length at `0x2b4c`–`0x2b50`, performs BlockIo read/modify/write operations, and propagates BlockIo errors; it is not evidence that the fused TA route used raw `flash:devinfo`.

**Read/modify/write extent.** On the secure write route, the provider first reads `0x2000` bytes through `0x202`, overlays at most the caller's requested bytes at `0x19b0`–`0x19c4`, and writes all `0x2000` bytes through `0x203`. For the ABL's `0xec8` requests this leaves a `0x1138`-byte tail taken from the initial read buffer. That is conditional preservation of buffer contents, not independently established old stored state: if the initial read failed and its status was masked, the tail contents supplied by that read are unknown.

**Status and masking caveats:** on the secure route, failure of the `0x2000`-byte allocation branches to `0x1974`; `x22` is cleared at `0x1984` and again at `0x1abc` before the function returns it. Thus this allocation-failure path can return zero without issuing the TA operation. Separately, the TA's lower-storage-error arms write response status `0xfffffff8` (`-8`) at read `0x11ab5c`–`0x11ab7c` and write `0x11ae6c`–`0x11ae8c`, but then converge on shared-buffer cleanup and return its result. The outer command dispatcher recognizes `0x202`/`0x203` and overwrites response `+8` with that return at `0x10b1d0`–`0x10b208`. Successful cleanup can therefore make a lower storage error provider-visible as zero; a nonzero cleanup result remains visible. This is a decoded status-masking edge, not proof that any runtime failure occurred. Independently of either edge, zero transport/response results are not an independent verification of authoritative persistent contents.

**Resolved TA framing, [U] remaining backend.** Keymaster dispatch records at file `0x5c720`/`0x5c730` map `0x202`/`0x203` to analysis handlers `0x11a8d4`/`0x11abe4`; both records have second word `0x100`. Each fully decoded 196-instruction handler uses a 12-byte descriptor, shared-buffer registration, and 16 sectors of `0x200` bytes at sector offset zero. No custom-key, unlock, authorization, or version-field access was found in the reviewed handler ranges. The calls resolve through ELF relocation records to external `qsee_stor_read_sectors`/`qsee_stor_write_sectors`, so the handlers establish raw whole-buffer transport rather than field acceptance or a persistent commit.

Same-`tz` tracing reaches a further boundary: type-3 device initialization selects exported `qsee_rpmbw_init`, while later reads/writes dispatch on the service-returned handle. The candidate RPMB-named wrappers reach `svc #0x1400` at `0xd8695960`; handle contents and service-side implementation are not established. Consequently this audit does not establish concrete stored bytes, replay/MAC/write-counter verification, atomic commit, or rollback protection. A whole-state write request does not imply modification of every field or an unlock-state transition. Full coordinates and reproduction commands are in `work/keymaster_analysis/DEVICE_STATE_AUDIT.md`.

## 9. Unlock/authorization negative results and their bounds

### 9.1 Relevant state helpers

| Helper | Cached byte / role |
|---|---|
| `0x18830` | reads `0x2b313d` (`+0xd`), cached unlock getter |
| `0x18880` | reads `0x2b313e` (`+0xe`), metadata critical-state getter |
| `0x188d0` | reads `0x2b31c0` (`+0x90`), cached verity getter |
| `0x19070` | unlock-state setter |
| `0x191e0` | unlock-critical-state setter |
| `0x1ae10` | reads `0x2b3ea2` (`+0xd72`), authorization flag A |
| `0x1ae60` | reads `0x2b3ea3` (`+0xd73`), authorization flag B |
| `0x137d0` | separate secure/VB-state helper used by flash gates |

The fresh/default gate analysis uses A/B clear; it does not treat `0x137d0` as either of those flags or as cached unlock. The post-meta and custom-key whole-state requests do not directly store to `+0xd`, `+0xe`, `+0xd72`, or `+0xd73` in their ABL helper code.

### 9.2 Bounded direct-call scan

**[F]** The flash handler and relevant raw/sparse, userdata, custom-key, FRP, GPT, metadata, verity, and state-I/O routines identified above contain no direct call to unlock setters `0x19070`/`0x191e0` or cached-unlock getter `0x18830`.

This negative is deliberately bounded:

- it does not deny the whole-state protocol writes through `0x12480`;
- it does not exclude indirect consumers of changed RAM state;
- it does not prove that a downstream secure-world/storage component ignores every request;
- it does prove that the reviewed ABL paths do not directly invoke the normal cached-unlock setter functions.

### 9.3 FFBM is not a ZF10 `flash:` route here

**[F]** The separately checked FFBM applier at `0x81de0` requires `0x154c0()==2` (NAND). The ZF10 UFS storage query returns `1`. It is therefore not an applicable FFBM route on this target and does not change the conclusions above.

## 10. Coverage, resolved providers, unresolved backends, and residual cases

### Covered

- Incoming edges through handler `0x9e810`, including the exact 16-name firmware-precheck scope, ordinary rejection, special-name comparisons, generic fallthrough, common tail, and the focused fresh/default matrix.
- All special dispatch targets listed in section 2, with `sig` and `signature` treated separately and `userdata` distinguished by its earlier fresh/default rejection.
- Raw helper `0xaabe8`, slot lookup `0x9a490`, sparse worker `0x9a6c8` and both its threaded/direct entries; ABL BlockIo helper `0x129b0` and flush wrapper `0x13290`. The supplement adds 24 focused sparse-emulation cases, including malformed chunks, truncation, allocation/provider failure, accounting errors, and pointer-plus-size wrap.
- UFSDxe `WriteBlocks` through operation-2 dispatch, bounds/media checks, SCSI WRITE(10), synchronous submission, and completion/sense status propagation.
- Boot post-write attribute helper `0xaafc8`, GPT synchronization `0x3af10`, GPT-image front end `0x3ccc0`, and write engine `0x3d190`. The supplement adds the complete focused MBR/GPT parser and patch-helper disassembly, 26 focused GPT-emulation cases, independent primary/backup counts, block-size controls, witness-read tracking, and the 1,200-execution seeded sweep.
- Metadata record gate and writes at `0xa14b0`–`0xa1528`, plus both name-dependent destinations of post-bundle state helper `0x19350`; direct raw `devinfo` distinguished from VerifiedBoot state I/O.
- ABL `0x12480`, same-package VerifiedBootDxe `RWDeviceState`, fused keymaster-TA selection, fixed-size `0x202`/`0x203` handlers and relocation bindings, read/modify/write extent, cleanup/outer-dispatch status masking, allocation-failure behavior, plain-devinfo fallback helpers, and the bounded same-`tz` storage-service trace.
- Signed FRP path through `0x471c0` and `0x27820`, direct `frp` gate, `userdata`, `avb_custom_key` bounds/set/clear/getter/recovery consumer, and verity helper `0x18bc0`.
- Exact `sig` certificate hashes and bounded comparisons against canonical AOSP, qtestsign, and inspected ASUS recovery comparators.
- Direct-call/direct-reference negatives explicitly bounded in sections 3.2, 8.1, and 9.2.

### Remaining downstream behavior

The ordinary raw BlockIo and VerifiedBoot provider layers are resolved as described above. The following outcomes remain outside the proven static result:

1. physical UFS device acceptance and persistent media contents after raw, sparse, GPT, metadata, or direct-`devinfo` requests, including after provider-reported SCSI success;
2. service-side behavior below the keymaster's external `qsee_stor_*` boundary, including actual stored contents, persistent acceptance, replay/MAC/write-counter checks, atomicity, and rollback protection for `0x202`/`0x203` requests;
3. the FRP interface returned by `0x11010` and its methods `+0x18`/`+0x20`, including actual erasure after valid `sig`;
4. userdata erase protocol `0x13a20` and related storage helper `0x13c90` under configurations that reach them;
5. UBI protocol/backend internals on the recorded UBI-side GPT synchronization route.

Consequently, this report does not claim successful locked persistence for raw, sparse, GPT, metadata, FRP, custom-key, verity, or erase operations. It also does not convert unresolved TA/storage behavior into a claim of failure: the supported result is that provider calls and status handling are visible, while final acceptance and persistent contents are not independently established.

### Residual cases and limits

- Runtime values of snapshot/dynamic mode, `disable_checkfw`, authorization flags, slot state, `SecurityFlag`, and protocol status determine which decoded edges execute; no runtime state was assumed beyond the conditions stated for each branch and the unmodified `.52` configuration.
- Generic names are covered as a class through `0x9f554`; it is not useful to enumerate every unrecognized string as a separate special name.
- Sparse and GPT malformed-image coverage is the bounded host-emulation set documented in `work/ZF10_SPARSE_GPT_HOST.md`, not exhaustive input-space verification. Real BlockIo/provider behavior and backend acceptance were not exercised by those mocks.
- Direct-reference scans do not exclude every indirect use of `asuskey2`, CRC state, custom-key state, verity state, or fastboot-variable records. In particular, the custom-key scan did not establish a general AVB key-selection consumer; that is not proof that no indirect consumer can exist.
- The `sig` key non-match is limited to the listed comparators; certificate provenance and private-key availability are unknown.
- No unlocked ZF10 image, donor ABL, shared REA analysis, or on-device test was used. Raw Capstone/local scripts and extracted same-target provider modules supplied the instruction evidence. All conclusions are for the exact target hash above.

## 11. Final classification

| Question | Result |
|---|---|
| Can special names bypass the ordinary `0x9f0d4` rejection? | **[F] Yes**, when `0xaa914(name)==0`; this only reaches later code. |
| What happens to the five focused names in the fresh/default case? | **[F]** `boot`, `asuskey`, direct `devinfo`, and exact `partition` reach their raw/GPT routes; `userdata` is rejected before its special branch. All five skip the 16-name content precheck rather than automatically passing every later gate. |
| Do ordinary raw/GPT and UFSDxe writes add an ABL lock/authorization gate? | **[F] No such gate was found in the reviewed chains.** Protocol/bounds/SCSI checks remain, and physical-media persistence is **[U]**. |
| Is direct `flash:devinfo` a VerifiedBoot/TA state write? | **[F] No.** It is generic raw partition I/O. Authoritative TA-state change and unlock are not established. |
| Are `0x202`/`0x203` field-aware validators, and does their reported success prove persistence? | **[F] No such field validation was decoded, and reported success is not persistence.** They transport `0x2000` raw bytes; cleanup/outer dispatch can mask lower errors, while service-side committed bytes and rollback guarantees remain **[U]**. |
| Is direct locked `flash:frp` an unsigned erase route? | **[F] No** under secure state with both authorization flags clear; its independent gate rejects it. |
| Is `flash:sig` unsigned FRP erasure? | **[F] No.** RSA verification precedes the FRP interface call. |
| Is successful FRP erasure proven after valid `sig`? | **[U] No.** A zeroed 4 KiB overwrite attempt is visible; backend success/media state are not. |
| Does `sig` unlock the bootloader? | **[F] No unlock setter is called; [U] no indirect unlock outcome is claimed.** |
| Is the `sig` certificate a matched AOSP/qtestsign test key? | **[F] No exact match to the listed comparators.** Origin/private-key availability remains **[U]**; subject strings are not provenance. |
| Is `signature` another spelling of the RSA/FRP route? | **[F] No.** It goes to common tail `0xa1834`. |
| Does `asuskey2` persist a token? | **[F] Only the RAM copy is proven; no persistent write was found.** |
| Do generic `asuskey`/`asuskey3` prove a locked token write? | **[F] No.** They reach generic handling; persistence remains **[U]**. |
| Do raw/sparse names prove arbitrary locked partition writes? | **[F] No.** They prove ABL/provider-visible requests and status handling, not final device acceptance or persistent media contents. |
| Does the boot post-write helper select the active slot? | **[F] No.** It updates a slotted boot record's GPT attributes and attempts GPT synchronization. |
| Does exact `partition` permit a GPT-image write attempt? | **[F] Yes**, through `0x3ccc0`/`0x3d190`; committed replacement is **[U]**. |
| Are metadata critical names protected independently? | **[F] Yes**, by `0x18880()==0` gating and the 24-name table before `0xa14cc`. |
| Does post-meta `0x19350` write unlock state? | **[F] No direct unlock/authorization-byte write or setter call.** Exact `bootloader` stages `kalama-...` at `+0x10`; other names use `+0x50`; TA persistence is **[U]**. |
| Does `avb_custom_key` establish general AVB key selection or unlock? | **[F] No.** A recovery-type-2 fingerprint consumer was found; general key selection is not established by the bounded scan, and no unlock setter is called. |
| Does common-tail `system` disable verity or unlock? | **[F] No.** Conditionally it attempts to set verity to `1`. |
| Did host emulation establish an arbitrary sparse/GPT RAM write or PC control? | **[F] No.** Sparse testing found no unexpected RAM write. GPT testing confirms only the documented input-relative geometry-value stores; the input-to-PC hypothesis was withdrawn. |
| Did the GPT write candidate unlock the device or prove persistence? | **[F/U] No device unlock or physical persistence was tested or established.** Correctly addressed host canaries did not change, mock acceptance is not media commit, and real destination objects remain unknown. |
| Is any persistent outcome on locked ZF10 hardware proven here? | **[U] No runtime/persistent outcome is established.** Provider-reported success, backend acceptance, and independently verified media/state commits remain separate. |
