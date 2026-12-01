# ZenFone 10 (ASUS_AI2302) — Unlocking it, with the ZF8 findings as reference

**Date:** 2026-11-19 (updated same day: ABL deep-dive, DXE unpack, padding
audit, `.65`/`.109` cross-build confirmation; **2026-11-30**: weak-key audit +
RD/xts verifier audit, §5.12 — the last `[I]` gate is now `[F]`)
**Branch:** `zenfone10-portability`
**Goal:** unlock the ZenFone 10 bootloader. The ZenFone 8 findings
(`RESEARCH_HANDOFF.md` §12: `oem gen-random` → `flash asuskey2` →
`oem auth-hash` → `flashing unlock`, MD5 + MIX transforms, keys
`"12345678"`/`"28825252"`) are the *reference method* — the question is
whether it (or anything else derivable locally) unlocks the ZF10
(SM8550 / Snapdragon 8 Gen 2, `ASUS_AI2302`).

Status: **answered — final** (2026-11-19). The ZF8 recipe does **not**
port. The ZF10 gate is an RSA-signed token over the device's ISN,
verified against an embedded AsusUnlock RSA-2048 **e = 3** key — and the
one candidate weakness (low exponent + sloppy padding) is **disproven by
byte-level audit** of the live verifier (§5.7): strict encode-then-compare,
full deterministic 0xFF PKCS#1 v1.5 padding, full-buffer memcmp. **No
local-unlock avenue survives**; unlocking requires a token signed with
ASUS's private key (§5.6). Confirmed unchanged in every newer build
inspected — A14 `.65`, A15 `.65` and A15 `.109` (Jun 2025, newest on the
CDN) — all carry verifier modules byte-identical to `.52` (§5.7). Two later
additions (§5.12, 2026-11-30): the AsusUnlock key shows **no detectable
generation weakness** (ROCA / small factors / close primes / small d / shared
factors / public-corpus batch gcd), and the `oem xts-unlock` gate is now
**[F]** certificate-anchored — strict OpenSSL `RSA_public_decrypt` under a
*different* key (CN=Timo, e = 65537). The verdict is unchanged.

Notation: **[F]** = fact verified against binaries; **[I]** = inference.
Coordinates: from §5.5 onward, addresses are **PE VAs** of
`linuxloader10.efi` (MZ header at `payload.bin+0xb8`, ImageBase 0, file
offset == VA). Sections before §5.5 and Appendix A use the older
`payload.bin[0xC8:]`-module offsets, which equal **PE VA − 0x10**;
Appendix A flags the re-verified rows.

---

## 1. Prior probability (before touching a ZF10 binary)

Arguments the protocol family carries over:

- **It is old, shared, platform-wide ASUS factory code, not ZF8-specific.**
  The ROG Phone II (2019, SD855) shipped the identical command set, under
  the internal name "Dungle unlock": `fastboot oem gen-random`, `oem auth-hash`,
  `oem auth-hash_2` (shakalaca fastboot dump,
  <https://gist.github.com/shakalaca/bbc439916f389a7275083f90539059de>).
  Additional handlers present there (`oem rsa_test_`, `oem enter-dload`,
  `get-verify_vbmeta_ret`) match the ZF8 ABL dispatcher almost name-for-name
  (RESEARCH_HANDOFF §12.7/§12.8).
- **ZenFone 9 evidence.** Members' `fastboot getvar` dumps on the ZF9
  (ASUS_AI2205, SD 8+ Gen 1) show the GPT partitions `asuskey`, `asuskey2`,
  `asuskey3` — the on-flash counterparts of the ZF8 protocol's flash targets.
- **ROG Phone 6/6D channel posts** (2022–23 devices) discuss
  `fastboot oem auth-hash` as the working unlock step — the protocol survived
  into ASUS's 2022–2023 bootloaders, including a MediaTek device (6D).

Counter-arguments / risks:

- ASUS knew by late 2023 that enthusiasts read their bootloaders. The ZF10
  launched (Aug 2023) into exactly the period when ASUS was fighting the
  unlock community ("wall of shame", ARB additions).
- The ZF8 conclusion is n=1 (one device, one ABL, A12 `31.1010.0410.61`).

**Net assessment before measurement:** high prior the *commands and
strings* are present in ZF10 ABLs; unknown whether the *algorithm* is.

---

## 2. Firmware sources (verified live 2026-11-19)

All `dlcdnets.asus.com` direct links; sizes from HTTP headers.

| Package | Build (Android) | Bytes | Notes |
|---|---|---|---|
| `UL-ASUS_AI2302-ASUS-34.1004.0204.65-1.1.4-2312-user.zip` | A14 `.65` | 4,019,139,403 | incremental (payload v2, 37 partitions) — **abl ships real content** (see §5.1) |
| `UL-ASUS_AI2302-ASUS-33.0220.0220.52-1.1.4-2308-user.zip` | A13 `.52` | 3,944,738,911 | complete locally; launch-generation bootloader |
| `UL-ASUS_AI2302-ASUS-35.0604.0404.65-1.1.4-2502-user.zip` | A15 `.65` | 4,427,590,121 | local copy truncated at ~3.0 GiB (no EOCD); all needed partitions incl. `uefi` recovered by CDN range-fetch (§5.7) |
| `UL-ASUS_AI2302-ASUS-35.0604.0404.109-1.1.4-2506-user.zip` | A15 `.109` | 4,449,704,889 | Jun 2025, newest on CDN; `abl` + `uefi` range-fetched 2026-11-19 (§5.7) |
| `UL-ASUS_I006D-ASUS-33.0210.0210.296-1.1.26-2305-user.zip` | ZF8 control | 3,400,904,610 | ZF8 A13 full — "do 2023 ASUS bootloaders keep the protocol?" |

Gone from CDN (404): launch builds `33.0220.0220.10`/`.17`, A13 `.101`,
A15 `.140` (the latest full package ASUS publishes). *(**Date correction
2026-11-30:** an earlier revision said "Sep 2026", citing XDA thread
4620127. ASUS's own release note `[250918] ZenFone 10
_WW/EU_35.0604.0404.140` and the ASUS download page both date `.140`
**2025-09-18**, Android 15, security patch 2025-09-05 — so `.109` (Jun
2025) → `.140` is a three-month gap, not fifteen. `.140` was never fetched
or inspected, so the cross-build verdict in §5.7 covers `.52`/`.65`/`.109`
only. Its release notes also state "To enhance security, downgrading to a
previous version is not supported", consistent with the XBL anti-rollback
enforcement in §5.9. ASUS's published support list (updated 2026-04-29)
gives ZF10 hardware support ended 2025, 2 OS upgrades (Android 15 final),
security updates nominally through 2027.)*

---

## 3. Empirical test plan

1. **Control (ZF8, A12)** — done historically: protocol present, live-unlock
   verified (handoff §12.9).
2. **Control (ZF8, A13 `.296`)** — extract `abl`, scan markers and
   instruction shapes. ✅ done (§5.3).
3. **ZF10 A13 `.52` / A14 `.65` (range-fetch) / A15 `.65`** — extract `abl`,
   scan markers, compare algorithm. ✅ done (§5.4/§5.5).
4. **Full RE of the ZF10 ABL auth path** — ✅ done (§5.5): find what the
   unlock gate actually verifies, byte-prove it.
5. **Live-device validation** — the remaining gate for any on-device claim;
   no ZF10 attached so far, and no RSA/token-verifier candidate survives to
   validate (§5.6). Later surfaces and their separate runtime limits are in
   §5.13.
6. **DXE unpack + `SecRSAVerifySig` padding audit** — ✅ done (§5.7),
   decisive: padding is strict, so the e = 3 forgery avenue is closed.

---

## 4. Tooling added on this branch

- `work/extract_abl.py` — generic `abl.elf`/`abl.img` → LZMA payload → PE
  app carve + protocol-marker scan (ASCII **and** UTF-16LE). Historically
  reproduced `work/abl_payload.bin` byte-for-byte from `raw/abl.elf`; those ZF8
  paths are ignored, regenerable intermediates rather than retained evidence.
- `work/annotate10.py` — ARM64 disassembly annotation for the ZF10 modules:
  adrp/add resolution to strings, `bl` target naming, restart-capable
  linear scan (capstone silently stops at undecodable words otherwise —
  every scanner must advance +4 and continue).
- `work/payload_manifest.py` — A/B OTA manifest parser (empirically
  re-verified schema, see §5.2) with `extract_op_bytes` for XZ ops;
  works against partial OTA files/HTTP ranges.
- `work/extract_part.py` — extract one partition from a local OTA
  `payload.bin` (multi-stream XZ → hash-checked image).
- `work/fetch_part.py` — same, but over HTTP `Range`: reads the manifest
  from the remote zip head and downloads only the requested partition's
  op blobs (used in §5.7 to recover the A15 `.65` `uefi` partition from
  the truncated local zip; reproduces sha256 `7a0a75b1…`).
- `work/verify_token.py` — offline `asuskey2` token verifier: embeds the
  AsusUnlock RSA-2048 e = 3 public key (sha256(n) `49b95060…`) and
  mirrors SecRSADxe's strict raw-mode EM check exactly; recovers the
  plaintext a token commits to (`--explore` scans a whole dump).
  Self-tested against a synthetic e = 3 key; see
  `ZF10_GROUNDTRUTH_RUNBOOK.md`.

Bl/imm decoding note (applies to all scanners here): `BL` iff `(w>>26)&0x3F
== 0x25`, `B` iff `0x05`; `imm26 = w & 0x3FFFFFF` with bit-25 sign. An
earlier `>>5&0x7FFFF` mask produced false "no callers" results; all caller
walks were redone with the fixed decoder.

---

## 5. Findings

### 5.1 ASUS OTAs ship complete bootloaders — corrected

An earlier version of this section claimed (from a partial A14 `.65`
download) that A14 `.65` ships "no new ABL content (degenerate ZERO op)".
**That was a field-tag misparse — retracted.** With the corrected manifest
schema (§5.2), a 404 KB HTTP-range fetch of the A14 `.65` package settled
it:

| ABL | sha256 (manifest `new_partition_info` == extracted image) |
|---|---|
| ZF10 A13 `.52` | `51ee6aca46b91776539bfc7293e913ec4d6fee3f08ad46751310a2c20bdd77da` |
| ZF10 A14 `.65` | `8dee7383a681cf2f648bc53abe8f0d52cbe79dd87d1f58f00fa7178cefcd97b8` |
| ZF10 A15 `.65` | `4db03e1318d06486829258d3638fdf372460f517e9d0685281d603e06d7ac3ab` |
| ZF8 A13 `.296` (control) | `ba899f28d342a2862dfc8ac7a35d937c1e39d686f2799a278b7bf2ac65dd732a` |

Every `abl` update is one type-8 op carrying a multi-stream XZ blob that
decompresses to exactly `PartitionInfo.size` with exactly the
`PartitionInfo` sha256 (**[F]**, byte-verified). The same is true for
`xbl`, `xbl_config`, `xbl_ramdump`, `tz`, `hyp`, `aop`, `vbmeta`
(**[F]** — extracted & hash-verified for the A13 `.52` and range-fetched
A14 `.65` packages).

Method note for huge OTAs: `payload.bin` is STORED (method 0) in ASUS
zips; its local-file header sits in the first KBs, the manifest in the
first ~300 KB, so partial files or HTTP `Range` requests suffice for
any partition whose op data lands early (`abl` data_offset is 0 for
`.52`/A14 `.65`; xbl is ~100 KB from the payload end — still two ranges).

### 5.2 Manifest schema (empirically settled; parser: `work/payload_manifest.py`)

- **[F]** `payload.bin` header: `CrAU`, **big-endian** u64 version, u64 BE
  manifest size, u32 BE signature size; op data starts at
  `24 + msize + sigsize`.
- **[F]** `PartitionUpdate`: `f1`=name, `f6`=old info, `f7`=**new** info,
  `f8`=ops. `PartitionInfo`: `f1`=size (varint), `f2`=sha256.
- **[F]** `InstallOperation` (ASUS fork): `f1`=type, `f2`=data_offset,
  `f3`=data_length — **varints** (not AOSP's fixed64) — `f6`=dst extents,
  `f8`=data sha256. Constant-image partitions use a single `type=8` op
  with an XZ blob (`fd 37 7a 58 5a`); stock AOSP numbering would call 8
  "ZERO" — trust the blob magic, not the enum.

### 5.3 Control: the 2023 ZF8 ABL keeps the factory symmetrical protocol — and *also* has the RSA path

**[F]** The ZF8 A13 `.296` ABL (2023-05, extracted + hash-verified) retains
the complete ZF8 unlock stack: all commands (`gen-random`, `auth-hash`,
`auth-hash_2`, `get-imeiauth`), UTF-16 `asuskey2` ×3, `Random Num = `,
`Authorized Result`, both keys `"12345678"`/`"28825252"` (8-char, keylen
`0x40` slot, same `.data` layout as A12), MIX1/MIX2 instruction shapes
(exact dword hits at `0x466c0`/`0x466c8`-region), MD5 IV/constant tables.
I.e. the scanner suite detects everything it must.

**[F — plot twist]** The ZF8 A12 *and* A13 ABLs also contain the full
"asymmetric" machinery this study found in the ZF10: byte-identical
`AsusUnlock` certificates incl. the same RSA-2048 **e=3** modulus
(sha256 of the 257-byte DER INTEGER `00‖n` =
`cda39824c2ef5c22bb14b6fc940c9ca4dca1896cf315b713fb5948ea715a13a8`),
and "AsusUnlock" strings. Both mechanisms have coexisted in ASUS
bootloaders since at least the ZF8. **[I]** So "present in the binary"
proves nothing about which one *gates* the unlock — that must be decided
per-device from the call graph (which is what §5.5 does for the ZF10,
and what the ZF8 emulation already did: on the ZF8 the gate is the
symmetric path).

### 5.4 ZF10 markers vs machine code

**[F]** Both ZF10 ABL generations (A13 `.52`, A15 `.65`; A14 `.65` same
modulo ±0x600 data shifts) carry the *protocol family surface*:
`gen-random`, `get-imeiauth`, UTF-16 `asuskey2` ×3, `Random Num = `,
`Authorized Result : PASS/FAILED`, keys `"12345678"`/`"28825252"`,
keylen slot `0x40`, `receive asuskey2 data`, `asus.authorized`.

**[F]** The ZF8 *algorithm* is absent in ZF10:

- MIX transforms: 0 hits for every ZF8 instruction shape
  (`ubfx`-rol2 `530e3d2b`, rol9 `53073d49`, `rev` `5ac00908` pairs)
  in both generations — while the ZF8-A13 control hits at its expected
  offset. Rotates would need `extr`/`lsl-lsr-orr` codegen; a module-wide
  scan for the ZF8 magic adds (`#6/#7/#3/#9`) finds **zero**.
- MD5: the table-driven implementation (IV `0x103e40` = 67452301…,
  sin-constants T-table `0x103fa8`, round-fn ptr table
  `0x104128`–`0x104140` with verified F/G/H/I semantics) has **no direct
  callers and no pointer references** — dead code kept from the shared
  factory code-base.
- Keys: the `"12345678"`/`"28825252"` dwords are *fields of a runtime
  asuskey2-content struct* (`0x2b2348-0x2b2366`) that the asuskey2 flash
  handler overwrites (`str w0,[x8,#0x354]` at `0xa03b8`; CRC prints at
  `0xa0694-0xa0a0`); one runtime integrity check (`ldp/cmp/str -1`) at
  `0xa0410`. **[I]** They are initial/scratch values, not live secrets.

**[F]** ZF10 fastboot command table: 100 records × 16 B at PE `0x1062d8`,
each `{const char* name; fn}` (name@+0, fn@+8), consumed by the
registration loop at `0x9d994` (`adrp/add` base `0x1062c8`; `ldp x0,x1,[rec]`
→ `bl 0x9dcec`). Name pointers are *tail-shared* into a string pool, so
several point mid-string (e.g. `' asus-lock'`, `' asus-unlock'`). The mapped
handlers are in §5.8 (`flashing unlock` = `0xa1dc4`, `oem asus-wm-unlock` =
`0xa4a40`, `oem xts-unlock` = `0xab818`). *(Correction: an earlier revision
read these records 8 bytes out of phase as `{fn,name}` at base `0x1063a0` and
therefore concluded "true entry = stored `fn − 0x10`" — both are artifacts.
The stored `fn` **is** the entry; handlers begin at their `sub sp, …` prologue,
right after the previous function's trailing `bl __stack_chk_fail`, with no
prefix. §5.4's and §5.5's handler/name pairings are superseded by §5.8.)*

### 5.5 The ZF10 unlock gate: an RSA-signed token vs the device's ISN

Established by full disassembly of the A13 `.52` ABL and cross-checked
against a decompiler (Ghidra) model of the same PE. **[F]** throughout;
addresses are **PE VAs** of `linuxloader10.efi` (see Notation).

```
is_unlock(decrypt_type)                  fn 0x2d090   (frame 0x1d0)
  │   (arg stored [sp,0x84])
  ├─ isn_buf  ← read device identity      fn 0x1a010(&buf, 0x15) → 0x21ee0
  │    prints "[ABL] +++ is_unlock(ISN=%a),size=%d"          @0x2d198
  │    (string @0xec85d)
  ├─ sig_buf[0x100] ← read_asuskey        fn 0x2c670(buf, 0x100)   @0x2d1e4
  │    prints "[ABL] +++ read_asuskey(signature_len=%d)"     @0x102210
  │    backend fn 0x11010 reads the token from a filesystem volume:
  │      gBS(+0x138) = LocateHandleBuffer on
  │      gEfiSimpleFileSystemProtocol 964e5b22-6459-11d2-8e39-00a0c969723b
  │      (bytes @0x11fea8); "ExecImgFromVolume()" failure family;
  │      per-call namespace GUID 30f09946-3dea-4b24-bea4-ca6ab64ebfde @0x103e40
  └─ verify(sig, 0x100, plain, len, type) fn 0x471c0 "SecRSATestAppMain (decrypt_type = %d)"
       └─ RsaVerify                        fn 0x46d80
            │   "RsaVerify : signature_len = %d, plain_text_len = %d"
            │   keytype := 3 (constant)    @0x46dd8
            ├─ gBS->LocateProtocol(ASN1X509 408EC123-134E-4B80-9142-B89A0E08F8B3,
            │     record @0x11ff88)        → iface
            ├─ vb_read_oem_certificate(iface, out, decrypt_type)   fn 0x45dd0
            │     0 → 0x121438 len 0x3dd / 1 → 0x121b4c 0x361 / 2 → 0x121815 0x337
            │     (raw cert bytes via ASN1X509 iface +0x30)
            ├─ ASN1X509 iface +0x18 GetRSAFromCert, +0x10 → (N, e)
            └─ VerifySignature             fn 0x46010   @0x470a4
                 ├─ keytype switch: 2 → hashid 3 (len 0x20, SHA-256);
                 │     3 → hashid 1 (len = plain_len, RAW);
                 │     else → EFI_UNSUPPORTED
                 ├─ gBS->LocateProtocol(SecRSA EB7A442A-CEF4-40A7-A8AE-5A2E7F48E172,
                 │     record @0x11ff98)   @0x4635c   → iface
                 ├─ SecRSA iface +0x8 SecRSABigIntReadBin ×2 (import N, e)
                 └─ SecRSA iface +0x10 SecRSAVerifySig(ctx, mode=1, NULL, hash_id,
                        sig, 0x100, plain, plain_len)
```

**Provenance correction (retraction).** The previous revision attributed
the cert store to GUID `eb7a442a…` and SecRSA to `5172ffb5…`, and left the
protocol wiring flagged as possibly "swapped/dead" pending XBL inspection.
Both were one-record addressing slips on the `.data` GUID grid: the records
are `0x11ff78` 51AA59DE…, `0x11ff88` **408EC123** (ASN1X509 — used by
RsaVerify), `0x11ff98` **EB7A442A** (SecRSA — used by VerifySignature),
`0x11ffa8` 5172FFB5… (EnvDxe — *not* SecRSA). Byte-verified by resolving
each `gBS(+0x140)` Locate call (`0x11ff88` in fn 0x46d80; `0x11ff98` at
0x4636c in fn 0x46010). The same wiring exists in the field-proven ZF8
ABLs (§5.7), so the chain is live, not dead.

Callers of `is_unlock` (both **[F]**):

- the device-unlock flow (fn 0xcc0e0, "UNLOCK FAIL : %d") calls
  `is_unlock(0)` at 0xe1358 — **cert type 0 = the AsusUnlock key (e = 3)**;
- the guarded fastboot handler (`cmp w19,#3; b.lo` at 0xa7a3c; call at
  0xa7a68) calls `is_unlock(w19)` with a runtime cert index 0–2 (its
  source is a small getter, `bl 0x25ac`, masked to < 3);
- a second `SecRSATestAppMain` caller exists (mega-fn 0x9e810, call site
  0x9ff08): it builds a 19-byte plaintext from a request struct and passes
  **decrypt_type 1 — the "Internet Widgits" dev cert** — so it is not the
  unlock path.

**The embedded certificates** (**[F]** — all three are standard X.509
DER and parse with `openssl x509 -inform DER`, subjects as below; the
ABL-side parser is named "ASN1X509GetRSAFromCert"):

| type | cert | key | notes |
|---|---|---|---|
| 0 ( bootloader/"RD") | C=TW, ST=Taiwan, L=Taipei, **O=Asus, OU=AsusUnlock, CN=AsusUnlock**, email AsusUnlock; validity 2015→2046 | RSA-2048, **e = 3** | sha256(00‖n) `cda39824…`, sha256(n) `49b95060…`, n=0xc6c5841d4af71d… |
| 1 | C=AU "Some-State", O="Internet Widgits Pty Ltd" (OpenSSL template!), O-variant "ASUS" | RSA-2048, e=65537 | dev-template |
| 2 | C=AU "Some-State", O=ASUS | RSA-2048, e=3 | dev-template |

Identical type-0 cert + modulus found at the same VAs in A14 `.65` and
A15 `.65` and in the ZF8 A12/A13 ABLs (**[F]**). The `.data` region next
to the asuskey2 struct additionally embeds two real X.509s (A13 VAs
`0x2b2412`/`0x2b27ea`: issuer C=CN JiangSu SuZhou O=ASUS OU=Phone
**CN=Timo / Timo_Xu@asus.com**, 2023-02-27, e=65537) — **[I]** likely the
IMEI/watermark-token verification certs.

**The fastboot surface of the unlock** (**[F]**, strings + call graph;
addresses in this paragraph are `[0xC8]`-module offsets = PE VA − 0x10):

- `oem asus-unlock` (entry `0xa3fc4`) is the renamed `cmd_oem_auth_hash`:
  it SafeString-stores the user argument into the auth-global page
  (`[0x2cb000+0xed0]`) via wrapper `0x2544` → EDK2 SafeString `0x3ab8`,
  then prints `"[ABL] cmd_oem_auth_hash - Authorized hash : PASS"` —
  unconditionally. A *setter*, not a verifier.
- `oem get-hwid` (entry `0xa45bc`) is the real **token-verify driver**:
  prints device info + `Random Num = ` (`0xa7cd0`), calls `is_unlock(type)`
  for `type < 3` (`cmp w19,#3; b.lo …` at `0xa7a2c`), prints
  `"Verify unlock token fail."` (`0xa4734`→`0xe6bc5`) and on success
  `"Device unlocked successfully."` (`0xa3714`/`0xa48cc`→`0xf6216`).
- `flashing unlock` / `flashing unlock_critical` / `flashing get_unlock_ability`
  strings resolved into the CmdFlashing cluster (`0xab808`) and the
  0x9c4xx flash-subdispatch; `flashing unlock` xrefs at `0x9c49c/0x9c4b8`.
- Three token universes with dedicated verify helpers: **RD**
  (`verify_RD_unlock` `0xaf51c`, "Check RD unlock token Success", "[BL]
  RD unlocked : plain_text= %a", `sn_buf = %a"), **WM = WaterMask**
  (`verify_WM_unlock`, "WaterMaskID", `oem asus-wm-unlock`,
  "Verify watermask unlock token fail."), and **xts** (`oem xts-unlock`,
  "Device is already xts unlocked!").
- Other ZF8-eq names: `oem hash_` (row `0xa5b30`) is a plain
  **state dumper** (prints `===`, `W_L/W_H`), not an auth-hash successor.

> **Correction (§5.8).** The command-table row addresses quoted in this
> section were read with the table parsed as `{fn,name}`; the table is
> actually `{name,fn}`, so each handler above is really the command named on
> the *previous* row. Corrected: `oem asus-unlock` = `0xa484c`,
> `oem get-hwid` = `0xa5cf8`, `oem asusfwck-dvp-info` = `0xa3fd4`. The
> RSA/token analysis below is unaffected (it follows `is_unlock`/`RsaVerify`).

**[I]** Reconstruction: the ZF10 unlock flow is an ASUS-issued token for
this device's ISN (flashed via `fastboot flash asuskey2 …` and read back
by `read_asuskey`), then a trigger (`oem get-hwid` / `flashing unlock`) →
`is_unlock(0)` → RSA-verify the token against the *AsusUnlock* **e = 3**
public key, with the device's own ISN as the signed plaintext (raw-mode
PKCS#1 v1.5) → DevInfo is unlocked. Exactly the shape of ASUS's official
(app / repair-centre-issued) unlock — matches the observed 2026 status quo
of no free ZF10 unlock.

### 5.6 Verdict — fact vs inference

- **[F]** The ZF8 symmetric recipe (`gen-random` → local MD5+MIX with
  `"12345678"`/`"28825252"` → `auth-hash`) **cannot** unlock a ZF10: the
  challenge/response compute does not exist in the ZF10 ABL; the key
  strings are struct defaults; the MD5 library is dead code; `oem
  asus-unlock` verifies nothing by itself.
- **[F]** The ZF10 checks an RSA signature (token read via `read_asuskey`
  from a filesystem volume) over the device-identity buffer filled from
  the ISN read (fns 0x1a010/0x21ee0); the exact signed byte layout is
  **[I]** — the ground-truth runbook exists to pin it. Certificates are
  embedded in the ABL; cert type 0 (`AsusUnlock`) is the bootloader-unlock
  root.
- **[I]** A local unlock therefore needs either counterfeit signatures
  (the ASUS private key — not derivable) **or** an implementation weakness
  in the verification.
- **[F — lead closed]** The AsusUnlock key uses **e = 3**, but the padding
  audit of the live verifier (§5.7) disproves the low-exponent avenue:
  `SecRSAVerifySig` is invoked with mode 1 and keytype 3 → hashid 1 (raw),
  and it is a strict encode-then-compare — it builds the complete
  PKCS#1 v1.5 EM (full deterministic `0xFF` fill, minimum padding
  enforced) and memcmps the **entire buffer** against the recovered
  `s^e mod n`. Bleichenbacher-style e = 3 forgeries need a digest-only or
  padding-lenient comparison; there is none here.
- **Net verdict at this stage [F/I]:** no local RSA/token-verifier bypass
  survives in the A13 `.52` bootloader. The ordinary unlock flow therefore
  still requires a token signed by ASUS's AsusUnlock private key (official app
  / repair channel). This cryptographic result did not by itself exhaust
  unrelated parser, exceptional-flash, recovery, or post-boot surfaces; those
  are audited separately in §5.13. No general local unlock has been
  established.
- Live-device validation remains the final gate for any future on-device
  candidate (n=1 lessons); no ZF10 is attached for the follow-up audits.

### 5.7 DXE core (`uefi` partition): protocol providers and the `SecRSAVerifySig` padding audit

**[F]** The four GUIDs are serviced by DXE drivers in the platform's DXE
firmware volumes — for the ZF10 the **`uefi` partition** (outer FV
`8C8CE578-…`, driver FVs wrapped as GUID-defined **gzip** sections; *not*
LZMA), and for the ZF8 `.296` control the equivalent FVs sit inside its
xbl image. The ZF10 `.52`, A14/A15 `.65` and A15 `.109` uefi partitions and the
ZF8 image were all unpacked, and the protocol-installation graph was read from
`InstallMultipleProtocolInterfaces` sites (a `ldr xN,[gBS+0x148]; br xN`
tail-thunk pattern — an earlier census missed these). Provider map
(identical for ZF10 `.52`/`.65` and ZF8):

| GUID | provider | iface slots | role |
|---|---|---|---|
| `408EC123-134E-4B80-9142-B89A0E08F8B3` | ASN1X509Dxe | 7 | cert bytes, `GetRSAFromCert`, RSA params |
| `EB7A442A-CEF4-40A7-A8AE-5A2E7F48E172` | SecRSADxe | 2 crypto | +0x8 `BigIntReadBin`, +0x10 `SecRSAVerifySig` |
| `5172FFB5-4253-7D51-C641-A701F973103C` | EnvDxe | 6 | trivial getters (constants/defaults) |
| `8E5E…` | VerifiedBootDxe | 9 | facade brokering ASN1X509 |
| `55B1D734…` | UCDxe | — | irrelevant to this path |
| `51AA59DE…` | — | — | referenced by the ABL, not installed in scope |

**[F]** The ZF8 census is structurally identical (same providers, same
2-slot SecRSA, same trivial 5172 getters). ZF8 unlock works in the field
with this exact wiring, which rules out any "dead code / swapped provider"
reading of the ZF10 wiring.

**The audit (SecRSADxe, all **[F]**).** The ABL-side call resolves to:

- iface slot +0x8 = fn `0x14e4` → `bl 0x15b0` (`BigIntReadBin`; returns
  `0x50`, or 0 on failure) — imports N and e from the ASN1X509 key;
- iface slot +0x10 = fn `0x1518` → argument shuffle → **`bl 0x1670`** —
  the verify core, i.e. `SecRSAVerifySig` *is* 0x1670 (byte-linked, no
  ambiguity).

`0x1670` performs:

1. `s^e mod n` via fn 0x1e9c into a fresh buffer (0x1738), with an **exact
   length** requirement (0x1740–0x1748).
2. For **mode 1** (the mode the unlock chain passes): build the complete
   expected EM via fn 0x1840 (0x1784) and compare the whole buffer with
   fn 0x2094 (0x17a8); any difference yields error 0x1000.
3. For mode ≠ 1: fn 0x19f8 (hash index 0–7) — not used by the unlock path.

`0x1840` is a strict PKCS#1 v1.5 signature encoder, byte-verified at
0x1940–0x19c0: `EM[0]=00, EM[1]=01, memset(EM+2, 0xFF, k−3−t−m), 00,
[DigestInfo prefix (hash table stride 0xc0, prefix at entry+0x98)], msg`.
It enforces minimum padding (error 0x1004 when `k < t+11` or
`k−11−t < m`). There is no branch that skips or randomises the `0xFF`
fill and no "look only at the digest" comparison. Hash-table indices
(SecRSADxe rodata @file 0x6198): **1 = raw** (digest_len 0, no
DigestInfo), 2 = SHA-1 (OIW OID), 3 = SHA-256, 4 = SHA-224, 5 = SHA-384,
6 = SHA-512.

**Why e = 3 does not help [F].** The classic low-exponent forgery
(Bleichenbacher '06 / Finney) requires the verifier to accept an `s^e mod n`
whose high bits match a loosely-specified encoding while padding and
trailing bytes stay attacker-controlled — feasible because `s^3` can be
made congruent to such an encoding with a short cube-root search. Here the
encoding is fully specified and deterministic (`00 01 FF…FF 00 ||
plaintext`, ~234 forced `0xFF` bytes at the usual ISN lengths) and compared
in full. A forgery would need an integer `s` with `s^3 ≡ EM (mod n)`
*exactly* over a 2048-bit modulus — the cube-root gap is astronomically
larger than any fix-up an attacker can supply.

**[F] There is exactly one ABL verify path, and its mode is fixed.** The
ABL resolves the SecRSA GUID exactly once (Locate @`0x4636c`, inside
VerifySignature) and the ASN1X509 GUID exactly once (Locate @`0x46e4c`,
inside RsaVerify) — so there is no second, laxer verifier elsewhere in the
ABL. The mode argument to SecRSAVerifySig is the constant 1, set
unconditionally at `0x46528` and loaded into `w2` for the iface+0x10 call
at `0x4658c`; the digest-comparison branch (fn 0x19f8) is unreachable from
the ABL.

**`.65`/`.109` builds [F].** The A15 `.65` `uefi` partition was recovered by
HTTP-`Range`-fetching only the three `uefi` op blobs from the ASUS CDN
(zip bytes `0xd40f251a..0xd44c4dfe`, ~4 MB), XZ-decoding them and checking
the manifest sha256 (`7a0a75b1…fa41a`, 4,333,568 bytes) — so the truncated
local download is no longer a blocker. Carving it the same way yields
`SecRSADxe` and `ASN1X509Dxe` **byte-identical to `.52`** (module sha256
`5b5b6097…` / `bccd2250…`, both found verbatim in the `.65` FV), i.e. the
strict verifier (0x1670/0x1840) is unchanged. The A14 `.65` `uefi`
partition (sha256 `3add6489…`) carries the identical modules too. The A14
`.65` ABL likewise reproduces the `.52` chain (keytype constant @`0x46e88`; Locate ASN1X509
@`0x46efc` → record `0x120968`; Locate SecRSA @`0x4641c` → record
`0x120978`; gBS via global `+0xa8`, was `+0x98`). The A15 `.109` build
(Jun 2025, newest on the CDN) was range-fetched during document review
and matches: `uefi` sha256 `6ab33279…` (4,333,568 B, manifest-checked)
carries the identical modules verbatim, and its ABL (sha256 `984c992c…`)
has the type-0 cert verbatim at the same PE VA `0x121438`, the same
Locate sites as A14 `.65` (`0x46efc`/`0x4641c`; records `0x120738`/
`0x120748`), the keytype-3 constant @`0x46e88` and the mode-1 constant
@`0x465d8`. The verdict therefore holds for every inspected build
(`.52`, A14 `.65`, A15 `.65`, A15 `.109`), as fact, not inference.

**Verdict: the AsusUnlock e = 3 key is not exploitable via
`SecRSAVerifySig`. This RSA-verifier avenue is closed.**

### 5.8 The unlock-state store, the command map, and every state writer

Coordinates are **PE VAs** of the `.52` `linuxloader10.efi`. This closes the
"unlock-state store" avenue (the EDL question left open in §5.5) and
enumerates every code path that can set unlock state. **[F]** unless noted.

**The device-state mirror.** Device state is a 0xec8-byte blob at `0x2b3130`
(reached as `[0x2b3000+0x130]`). Byte fields, verified through the
getter/setter pairs:

| off | meaning | getter | setter |
|---|---|---|---|
| `+0xd` | unlock | `0x18830` | `0x19070` |
| `+0xe` | unlock-critical | `0x18880` | `0x191e0` |
| `+0xd72` | authorization flag A | `0x1ae10` | `0x1af00` |
| `+0xd73` | authorization flag B | `0x1ae60` | `0x1b070` |

Offsets in this table are relative to mirror base `0x2b3130`. The A/B getters
address the same bytes as `0x2b3000+0xea2/0xea3`; those page-relative
constants are **not** mirror offsets. Thus A/B are actual bytes
`0x2b3ea2`/`0x2b3ea3`, not `0x2b3fd2`/`0x2b3fd3` as an earlier revision said.

ABL whole-state I/O requests go through `0x12480(op, buf, 0xec8)` → the
VerifiedBoot protocol (`8E5EFF91`), which on a fused device selects the
keymaster TA (§5.7). Requesting that write is not independent evidence of a
persistent commit. The `0x19070`/`0x191e0` setters read the current value first
and write only on change.

**Why the EDL forgery does not work.** The plain-text INI `uefiplat.cfg` (FFS
file `DDE58710-41CD-4306-DBFB-3FA90BB1D2DD`, at `0x47000`, 0x1ff4 B, ASCII)
is embedded in the **`uefi` partition** and carries `SecurityFlag = 0xC4` in
every build inspected (`.52`, A14/A15 `.65`, A15 `.109`). VerifiedBootDxe
parses it via UefiConfigLib and sign-extends the byte (`sxtb`): `0xC4` is
negative → bit31 set → **state I/O is routed to the keymaster TA**. Clearing
the flag is what would let state I/O fall back to the plain `devinfo`
partition, whose unlock byte EDL *could* forge — so clearing it is the whole
attack. It is blocked because the **`uefi` partition is itself a signed
container**: its ELF declares a type-2 segment (`0x29d000`, 0xf38 B) holding
an ASUS X.509 chain (issuer `AI2302` / `ASUSTek COMPUTER INC.` / `FW R&D`,
validity 2023→2043) plus ASN.1 signature structures — the same
signed-container shape as `abl`. vbmeta has **no** `uefi` descriptor; the
partition is anchored by this embedded chain instead. An EDL rewrite of
`uefiplat.cfg` therefore breaks the `uefi` signature. **⇒ closed.**

**The fastboot command table (and a correction to §5.5).** The dispatch table
at PE `0x1062d8` is an array of `{const char* name; fn}` records
(name@+0, fn@+8). §5.5 read the same table as `{fn,name}`, so it labelled each
handler with the *next* command's name. Corrected map for the unlock surface
(behaviour-confirmed):

| command | PE VA | behaviour check |
|---|---|---|
| `flashing get_unlock_ability` | `0xa1d6c` | prints `get_unlock_ability: %d` |
| `flashing unlock` | `0xa1dc4` | sets `+0xd=1`; prints `Device already : unlocked!` |
| `flashing lock` | `0xa1e70` | clears `+0xd`; prints `Device already : locked!` |
| `flashing unlock_critical` | `0xa1f24` | sets `+0xe=1` |
| `flashing lock_critical` | `0xa1fd0` | clears `+0xe` |
| `oem asus-lock` | `0xa45cc` | clears `+0xd` |
| `oem asus-unlock` | `0xa484c` | token-auth flow |
| `oem asus-wm-unlock` | `0xa4a40` | prints `Device is already watermask unlocked!` |
| `oem xts-unlock` | `0xab818` | prints `Device is already xts unlocked!` |
| `oem get-hwid` | `0xa5cf8` | token-verify driver |
| `oem asusfwck` | `0xa3ba4` | — |
| `oem asusfwck-dvp-info` | `0xa3fd4` | — |

The substantive §5.5/§5.6 verdict does not depend on these labels — it came
from the `is_unlock`/`RsaVerify`/`SecRSAVerifySig` chain. The corrected map
does relocate §5.5's handlers: `oem asus-unlock` is `0xa484c`, `oem
get-hwid` is `0xa5cf8` (not `0xa45bc`/`0xa3fc4`).

**The complete set of unlock-state writers.** The direct callers of the
setters are a closed set — every path funnels through `0x18d30` →
`0x19070`/`0x191e0`, or one of two `w0`-typed stubs (`0xac958` = set,
`0xac5f8` = clear):

| site | handler (PE VA) | effect |
|---|---|---|
| `0x81fd0` | FFBM/qmmi applier `0x81de0` | unlock / critical from table `0x2b1840` |
| `0xe1368` | device-unlock worker (`is_unlock(0)`-gated) | `+0xd=1` |
| `0xa1e1c` | `flashing unlock` `0xa1dc4` | `+0xd=1` |
| `0xa1eac` | `flashing lock` `0xa1e70` | `+0xd=0` |
| `0xa1f7c` | `flashing unlock_critical` `0xa1f24` | `+0xe=1` |
| `0xa200c` | `flashing lock_critical` `0xa1fd0` | `+0xe=0` |
| `0xaba30` | `oem xts-unlock` `0xab818` | `+0xd=1` (after token verify) |
| `0xa4710` | `oem asus-lock` `0xa45cc` | `+0xd=0` |
| `0xa799c`/`0xa79a4` | `oem asus-csc_lk` `0xa797c` | `+0xd=0` / `+0xe=0` |

**The FFBM/qmmi factory path cannot run on a ZF10.** The applier `0x81de0`
(called from the 12-case `ffbm-*`/`qmmi` dispatcher `0x52180`, case 2)
applies records `{unlock=1, unlock_critical=1, unlock=0, unlock_critical=0}`
from table `0x2b1840` — with **no token check in the apply step itself**. It
is reached only when `0x154c0() == 2`, and `0x154c0` classifies the **boot
storage device** by string compare against `"UFS"`(→1) / `"EMMC"`(→0) /
`"NAND"`(→2) (strings `0xf1501`/`0xf992c`/`0xf3536`). The ZF10 boots from
UFS → `1` → the factory dispatcher never runs. That is why an unlock setter
sits in an inert factory path.

**Plain `flashing unlock` is not tokenless.** `0xa1dc4` sets `+0xd=1`
*unless* `vb_state != 0 && +0xd72 == 0 && +0xd73 == 0`, where `vb_state` comes
from a VerifiedBoot-protocol query `0x137d0` (Locate `8E5EFF91`, iface slot
`+0x38`; prints `Unable to locate VB protocol`) and the flags `+0xd72`/`+0xd73`
are produced by the ASUS token flows. On a fused unit (`vb_state != 0`, flags
clear) the command refuses.

**`oem xts-unlock` is certificate-anchored too [F — confirmed 2026-11-30].**
`CmdOemXtsUnlock` (`0xab764`, handler VA `0xab818`) calls `verify_RD_unlock`
(`0xaf530`) directly — there is **no separate xts-specific verifier** — and
only on its success sets the xts/authorization flag (`0x1af00`, `+0xd72`) and
then `+0xd=1` (`0xac958`). `0xaf530` reads a 0x100-byte token from the
**`asuskey`** item (UTF-16 `L"asuskey"` @`0x10338a`, reader `0x12030`) and
RSA-verifies it against the embedded DER X.509 at **`0x2b2419`** (len `0x3d5`;
CN=Timo, RSA-2048, **e = 65537**). So it is a second certificate-anchored
route, **not** a tokenless one. *(**[I] → [F]:** the earlier revision left it
open whether `0xaf530` really verifies a signature. It does — OpenSSL 1.1.1d
`RSA_public_decrypt(..., RSA_PKCS1_PADDING=1)`, full chain and the two
candidate bypasses audited in §5.12 and `work/RD_XTS_AUDIT.md`.)*

**Open threads for live (GhostLock) validation [I].** (a) the byte semantics
of `vb_state` (VB method `+0x38`) and of `+0xd72`/`+0xd73`; (b) the token
byte-layout that `is_unlock` verifies, and the identity of the 32-bit device
value (`0x178b0`) whose lowercase hex is the RD/xts expected plaintext
(§5.12); (c) the runtime value of `SecurityFlag`. None is expected to change
the verdict; each is a concrete dump target.

### 5.9 Downgrade surface (Avenue 4: launch builds + rollback)

**[F] No weaker build is obtainable.** Re-checked the ASUS CDN (2026-11-19):
the ZF10 launch builds `33.0220.0220.10`/`.17`, the mid A13 `.101`, and the
latest A15 `.140` all return **404**; the only A13 ZF10 build served is
`33.0220.0220.52` (Aug 2023). `.52` is already the RSA-token generation and
carries no live symmetric auth (the ZF8 MD5/MIX is dead code, §5.4). So there
is no *older/weaker* ZF10 bootloader to downgrade to — the "downgrade to a
pre-token build" premise has no target. *(A hypothetical pre-`.52` build such
as `.10`/`.17` cannot be obtained or inspected; this is an unresolvable gap,
not a lead.)*

**[F] AVB-level anti-rollback is not engaged.** The top-level `vbmeta` (A13
`.52`, A14 `.65`) is `libavb 1.0` / `avbtool 1.2.0`, `algorithm 2`, with
`rollback_index = 0` and only `com.android.build.boot.*` PROPERTY
descriptors (no `HASHTREE`/`CHAIN_PARTITION` rollback descriptors). Android
Verified Boot itself does not pin a rollback version here.

**[F] Qualcomm anti-rollback *is* implemented in XBL.** The ZF10 XBL carries
the literal path `/sources/services/antirollback/src/AntiRollbackMgr.cpp` —
the standard Qualcomm Anti-Rollback Manager (fuse-backed). Any enforced
downgrade floor lives there, not in vbmeta. **[I]** whether the
anti-rollback fuse is provisioned on a given retail unit is a live question.

**Net: the downgrade avenue is closed** — there is no older build with a
weaker gate to reach, AVB does not lower the bar, and XBL's AntiRollbackMgr
is the enforcement point.

### 5.10 EDL / firehose feasibility (Avenue 2 — recon only, no device action)

**[F] Platform.** SoC is **SM8550** (Snapdragon 8 Gen 2), Qualcomm internal
name **kalama**; the ZF10 platform variant is **kailua** (XBL:
`…/mproc/glink/config/kailua/xport_qmp_config_tme.c`; xbl_config:
`pre-ddr-soc-kailua-1.0.dtb`; ABL: `001-AB-SM8550_ES1`).

**[F] EDL/FEDL is present and user-reachable.** XBL carries the download
path (`boot_fedl_check`, `boot_dload_handle_force`, `edl: sbl1_dl`,
`skip_ddr_init_in_EDL`, `sbl1_hw_pre_ddr_init`); xbl_config carries
`forced_download`, `fedl_timeout` and the pre-DDR SoC DTB. The ABL exposes
`oem enter-dload` (handler `0xa74b4`) which sets the download cookie
(`DloadCookieAddr/Value` in `uefiplat.cfg`). So *entering* EDL is not the
obstacle.

**[F] Secure boot is on, and the fuse state is queried.** The whole boot
chain is ASUS-signed (ABL and `uefi` are signed containers, vbmeta is AVB),
and the ABL reads the Qualcomm fuses for `oem check-fuse` / `oem fuse-info`:
`Bit#0_SECBOOT_FUSE = %x (must be 0)` and
`Bit#6 DEBUG_RE_ENABLED_FUSE = %x (must be 1)`.

**[I] Consequence — authenticated firehose.** On a fused SM8550 in
secure-boot mode the PBL authenticates the Sahara/firehose programmer
(`prog_firehose_ddr.elf`) against the OEM key hash in the fuse; an arbitrary
or unsigned programmer is rejected. No ASUS programmer ships in the OTA
(none appears in any extracted image), and none is obtainable.

**[F] EDL would not be a bypass even with a programmer.** Every target of an
EDL write is already signature-protected at its point of use: `abl`/`xbl`
are signed containers verified upstream, the `uefi` partition carries its own
ASUS X.509 signature (§5.8), a forged `devinfo` unlock byte is ignored
because device-state I/O is routed to the keymaster TA (§5.8), and `vbmeta`
is AVB-signed. So EDL is blocked at three independent layers: authenticated
firehose → signed boot partitions → TA-backed state.

**Net: EDL is not a feasible unlock route.** No on-device action is
warranted; this section is a firmware-only feasibility result.

### 5.11 Next steps

Within the original scope (§5.6–§5.10), **all four pursued avenues**
(unlock-state store §5.8, sibling gates §5.8, downgrade surface §5.9, EDL
§5.10) plus the DXE verifier audit (§5.7) are closed; none supplied a local
weakness to weaponise. The later locked-device surface audit in §5.13 is a
separate expansion of scope, not a repeat of those closed avenues. The
original follow-up list is:

1. **Ground-truth token** from an officially unlocked ZF10 — scoped in
   `ZF10_GROUNDTRUTH_RUNBOOK.md` (dump list, ISN acquisition, outcome
   matrix; offline verifier `work/verify_token.py` is written and
   self-tested). Non-destructive via GhostLock remote dumps only; it
   would confirm the reconstruction (raw-mode PKCS#1 v1.5 signature over
   the ISN-derived plaintext) but cannot produce a forgery.
2. **`.52 → .65` wiring diff** — ✅ done (§5.7): the A15 `.65` `uefi`
   partition was recovered by CDN range-fetch and its verifier modules are
   byte-identical to `.52`. No re-download needed.
3. **Remaining ZF10 ABL corners** — ✅ done (§5.8): the `flashing unlock`
   → DevInfo write path, the command-table map, every unlock-state writer,
   the RD/WM/xts token helpers and the FFBM factory path were all resolved;
   none is a tokenless route. The `.data` X.509s (CN=Timo) are the anchors
   of the `0xaf530` token verifier.
4. **Live validation** of the open `[I]` items in §5.8 (`vb_state` /
   `+0xd72`/`+0xd73` semantics, runtime `SecurityFlag`) via GhostLock dumps,
   only if scheduled; no on-device candidate unlock path exists.
5. **Weak-key + RD/xts audits** — ✅ done 2026-11-30 (§5.12). No detectable
   key-generation weakness, and the last `[I]` gate (`0xaf530`) is now `[F]`.
   The follow-up multi-log corpus is also done (12 logs, 260,156 keys, 0 hits).
   Optional leftovers: a credentialed internet-scan corpus, a still larger CT
   crawl, and live validation. None is expected to open an avenue.

### 5.12 Weak-key audit and RD/xts verifier audit (2026-11-30)

Two independent checks of the only ideas left after §5.6–§5.10: perhaps the
AsusUnlock key was *generated* weakly (so brute force becomes meaningful), and
perhaps the unaudited `0xaf530` gate does not really verify. Both are negative.
Full write-ups: `work/KEY_AUDIT.md`, `work/RD_XTS_AUDIT.md`.

**Material correction for future readers.** `work/abl_linuxloader.efi` is the
**ZF8** ABL (lahaina/SM8350, `CN=ZS590KS` signing certs), *not* the ZF10
`linuxloader10.efi`. The ZF10 PE used for §5.12 was rebuilt from the CDN:
`work/fetch_part.py` on the A13 `.52` package → `abl` (729,088 B, manifest
sha256 `51ee6aca…` == §5.1), `work/extract_abl.py` → `payload.bin`, PE at
`payload.bin+0xb8` → `work/raw/zf10_52_linuxloader.efi` (2,949,136 B, sha256
`c6367be5…`; `raw/` is gitignored, so re-derive it). All five cert offsets in
Appendix A reproduced exactly, which cross-validates both the doc and the
carve.

**Key generation [F].** `work/key_audit.py` (+ `key_audit_selftest.py`) over
the 8 distinct RSA moduli in the ZF8+ZF10 ABLs, AsusUnlock type-0 modulus
confirmed by both documented hashes (`49b95060…` / `cda39824…`):

| check | result |
|---|---|
| ROCA (Infineon 2015–17 keygen) | not ROCA — 6–11 of 19 subgroup residues, the random-key profile |
| trial division | no factor < 2,000,000 |
| Fermat, 1e6 iterations | no suspiciously close p/q |
| Wiener (e = 65537 keys) | no small private exponent (n/a for e = 3) |
| pairwise gcd, 28 pairs | no shared prime |
| FactorDB | `C` = composite, no known factors, for all three unlock-circuit moduli |

The negatives are meaningful because the controls are positive: a synthetic
Infineon-style modulus is flagged **19/19**, and the Wiener control initially
**failed, exposing a real convergent-swap bug** that was fixed before any
"no small d" claim. `work/batch_gcd.py` extends the shared-factor test to
public keys harvested from Certificate Transparency (product-tree batch gcd,
per-key drill-down, planted-prime and variable-response selftests pass):
**260,156 unique public moduli from 12 CT logs spanning five operators,
0 hits**. The final harvest covered 242,432 of 242,688 targeted entries; one
256-entry TrustAsia span remained unresolved after HTTP 429 retries. Fetch
1,337s, GCD 6s. No internet-scan keys were included because the located
Rapid7/Censys datasets are account-gated. **Coverage correction:** the
"≈1.28M entries parsed" figure for the earlier 157,221-key single-log baseline
was a requested-span upper bound, not a measurement; variable short responses
make the true number unknown and lower. Its cached-key count and GCD result
are unaffected. Full per-log accounting is in `work/KEY_AUDIT.md`. This is
still only a CT, RSA-2048 sample: "no shared factor in 260,156 keys", not
proof that none exists.

**RD/xts verifier [F].** `0xaf530` = `verify_RD_unlock`; its whole chain was
decompiled (Ghidra 12.1.4 via REA) and the decisive call sites re-read with
Capstone because Ghidra's function boundaries are unreliable in the OpenSSL
region:

```
read token (0x12030, L"asuskey" @0x10338a, 0x100 bytes)
  → 0xaf380: d2i_X509 → X509_get_pubkey → EVP_PKEY_get1_RSA
             RSA_public_decrypt(0x100, token, plain, rsa, RSA_PKCS1_PADDING=1)
             (args instruction-exact at 0xaf3dc–0xaf3f4; w4 = 1)
  → sn_buf = AsciiSPrint("%x", dev32)        fmt @0xf9931, dev32 from 0x178b0
  → CompareMem(plain, sn_buf, AsciiStrnLen(sn_buf, 0x1000))   0x394c4
```

The image embeds **OpenSSL 1.1.1d** (`asus_openssl_1.1.1d` build paths), and
the anchor is the **CN=Timo RSA-2048 e = 65537** cert — so the e = 3 question
does not apply to this route at all, and padding is OpenSSL's strict type-01
check. Two candidate holes were specifically hunted and closed:

- **The decrypt return value is ignored** (`0xaf5e8` is followed by
  `mov x0, sp`, never a test). Harmless: OpenSSL only `memcpy`s into the
  output *after* every padding check, and the plaintext buffer was zeroed on
  entry, so failure leaves zeros and `CompareMem` against an ASCII hex string
  differs on byte one. **Fail-closed.**
- **Vacuous `CompareMem`** (EDK2 returns "equal" for length 0, and the length
  is `strlen(sn_buf)`) would have accepted any token if the expected string
  could be empty. Unreachable: `"%x"` always emits ≥ 1 char.

One latent robustness bug, **not** an avenue: `RSA_public_decrypt` can return
up to 245 bytes into a 64-byte stack slot (`sp+0x50`; canary `sp+0x98`, saved
`x30` `sp+0xa0`). Reaching that `memcpy` needs a validly padded token (ASUS's
private key, or a ~2⁻⁷⁰ random hit), and the canary check catches it.

**Net (2026-11-30):** no weak key, no weak verifier, and no remaining
unaudited RSA/token-verifier gate in that flow. The ordinary-token conclusion
of §5.6 stands with every such gate now at **[F]**; unrelated attack surfaces
remain separately bounded by §5.13.

### 5.13 Locked-device ABL, recovery, and post-boot surface audits

The follow-up work deliberately stopped treating parser reachability or an
Android command-line effect as an unlock. Each surface was traced separately
to its authorization and persistent-write boundary. Unless stated otherwise,
the primary target remains the `.52` PE with SHA-256 `c6367be5…`; no ZF10 was
attached and no device command was run.

**Locked ABL parsing [F].** `work/FASTBOOT_PREAUTH_SURFACE.md` establishes
that `download:` parses its numeric length before lock logic, while `boot`
checks the cached unlock byte before reading an attacker-supplied boot header.
Sixteen recognized firmware names reach helper `0x9b904` with the original
download pointer and length before the ordinary secure/no-authorization flash
rejection. `work/FIRMWARE_PRECHECK_HARNESS.md` decodes all 133 instructions of
that helper and models its exact boundaries: it has a length-blind 16-byte
prologue copy and five selector families with unchecked 32-bit derived read
offsets. The host ASan/UBSan model passed 169/169 predicted cases (108 expected
invalid-read detections), and an independent arithmetic oracle matched
102,405/102,405 boundary combinations. There are no attacker-indexed stores in
the helper, and its boolean result does not override the later authorization
checks. **Result: pre-authorization invalid reads and potential DoS, not a
write, flash-write, or unlock primitive.** Host sanitizer faults are not
claimed as observed target crashes.

**Complete fastboot command inventory [F; bounded CFG plus curated callees].**
`work/ABL_COMMAND_MATRIX.md` recovers all 100 `{name, handler}` records at
`0x1062d8` and classifies every handler. The deterministic Capstone/validator
pair in `work/abl_command_matrix.py` and
`work/abl_command_matrix_validate.py` reproduces 12,571 directly reachable
instructions, 17 indirect sites, and the shared-handler mapping exactly; its
semantic spot checks byte-verify security-relevant mirror stores, fixed
rollback/UART arguments, the outlined secure-state gate thunk, and three stub
handlers. Direct-CFG coverage is triage, not a transitive proof about callees.
The curated matrix finds no tokenless setter for unlock `+0xd` or
unlock-critical `+0xe`: ordinary unlock/critical operations retain the
secure/A/B gate, while `reset-dev_info`, `reset-rollback`, and UART operations
reach distinct non-unlock fields. `factory-reset`/`factory-reset2` are ungated
potentially destructive requests, not safe probes. `fuse-info`, `backup-fac`,
and `restore-fac` are stubs in this build, and `slot_b_enable` changes only RAM
global `0x2cbed8` without a persistence request. These distinctions close the
old provisional handler-name guesses without converting unrelated state writes
into an unlock.

**Shared command conversion [F; host/raw-instruction evidence, no device execution].**
`work/cmdline_analysis/REPORT.md` resolves the previously open
upstream bound for helper `0x25d8`. The ordinary dispatcher clamps the complete
command—not merely its suffix—to 64 bytes. The helper itself has no destination
capacity and emits `2*n+2` bytes for an `n`-byte suffix. Consequently entries
70/71, 76, 79, 80, and 87 remain below their saved-canary thresholds; the earlier
`update-cmdline_` character-96/100 scenario is synthetic rather than reachable
through this dispatcher. Entry 27, `oem asus-lock`, is different: its 51-byte
maximum suffix exceeds thresholds 36 for first canary touch, 40 for first saved-LR
touch, and 44 for full eight-byte LR replacement. At maximum length conversion
also writes eight bytes beyond the handler's `0xa0`-byte frame allocation.

This establishes dispatcher-reachable stack corruption in the static and
original-instruction model, not controlled execution. The shipped epilogue checks
the canary before its saved-LR `LDP`; mismatch enters `0x119c` and an intentional
loop before that restore. Unicorn passes 66 conversion cases and three focused
epilogue runs. Both sanitizer matrices contain 66 observations, 12 exact-frame
cases stay within their host allocations, and the maximum `asus-lock` case raises
the expected host ASan overflow. A stack write, host sanitizer fault, saved-LR
value, or emulated loop is not a target crash, PC control, persistence, or unlock.
No unlock-state mutation or consumer of the corrupted caller-frame bytes was
found. The separate non-table conversion at `0x53880` still lacks a local length
guard, but long-source fastboot reachability and an unlock consumer are not
established, so it remains a coverage limit.

**Exceptional `flash:` paths [F; physical-media/TA outcomes open].**
`work/ABL_SPECIAL_FLASH_PATHS.md` corrects any assumption that `0x9f0d4` is a
universal locked-name rejection. Names for which `0xaa914(name)==0` branch
around it. In the fresh/default locked configuration, `boot`, `asuskey`, direct
`devinfo`, and exact `partition` reach later raw/GPT routes, while `userdata`
is rejected before its special erase branch. Direct `frp` has an independent
locked-state rejection; `sig` requires a distinct RSA-2048 signature over the
formatted SSN before its 4 KiB FRP-overwrite attempt; and `signature` is not an
alias for that path. `asuskey2` has only a proven 64-byte RAM copy, while
`asuskey`/`asuskey3` fall into generic handling.

The generic raw backend is now resolved: ABL `0x13290`/`0x129b0` reaches
BlockIo `WriteBlocks`, and the same-target UFSDxe provider checks alignment,
LBA bounds, and media ID before constructing synchronous SCSI WRITE(10)
commands and propagating submission/device errors. No additional ABL
secure/unlock, authorization-A/B, or software write-protect gate was found in
that reviewed chain. This establishes provider-visible write requests, not
independently verified physical-media persistence. Fused device-state I/O via
`0x12480` resolves through same-package VerifiedBootDxe SHA-256 `916ef314…` to
present keymaster-TA handlers `0x202`/`0x203`. The fully decoded 196-instruction
handlers transport 16 sectors of `0x200` bytes through a shared buffer at sector
offset zero; they do not decode the ABL custom-key, unlock, authorization, or
version fields. The provider reads `0x2000` bytes, overlays the caller's
`0xec8`-byte mirror, and writes the full buffer. Its `0x1138`-byte tail is only
conditionally retained from the initial read, not verified old stored state.
The focused static report and 474-assertion reproduction are in
`work/keymaster_analysis/DEVICE_STATE_AUDIT.md` and
`work/keymaster_analysis/analyze_device_state.py`.

Lower TA storage failures initially write response status `0xfffffff8`, but the
handler subsequently returns the shared-buffer cleanup result and outer
`0x202`/`0x203` dispatch overwrites response `+8` with that return. Successful
cleanup can therefore make a lower error provider-visible as zero. A separate
allocation-failure path can also return zero without issuing the TA operation.
These are decoded status edges, not observed runtime failures. Same-`tz` tracing
reaches a type-3 `qsee_rpmbw_init` stub and then an `svc #0x1400` boundary;
later routing depends on the service-returned handle. Persistent stored bytes,
MAC/write-counter verification, replay rejection, atomicity, and rollback
protection therefore remain unresolved rather than inferred from RPMB names.
Direct `flash:devinfo` is raw partition I/O, not a write to the VerifiedBoot state
mirror or a demonstrated `+0xd`/`+0xe` transition. Custom-key and post-metadata
whole-state requests likewise do not directly set the unlock/authorization
fields. None of the reviewed `avb_custom_key`, metadata, or generic raw paths
calls the two normal unlock setters, so these stronger write-attempt results
still do not establish a general local unlock.

**Sparse/GPT original-instruction host emulation [F; bounded RAM candidate
only].** `work/ZF10_SPARSE_GPT_HOST.md` and its deterministic Unicorn harnesses
cover the sparse worker, GPT front end, parser, and write engine. All 24
focused sparse and 26 focused GPT cases pass their explicit assertions; a
1,200-execution seeded GPT sweep and 133/133 reproducibility checks also pass.
Sparse testing found no unexpected emulated RAM write, provider overread, fetch
fault, or watched security-state change.

The positive GPT result is narrower than an arbitrary write. With accepted GPT
geometry, a first empty primary entry at index zero reaches a 32-bit offset of
`0xffffffa8` in patch helper `0x447f0`. For input base `B`, media block size
`S`, and array span `T=0x4000`, original instructions attempt two eight-byte
geometry-value stores at `B + 2*S + 0xffffffa8` and
`B + 2*S + T + 0xffffffa8`. Each of eight focused runs with synthetic witness
mappings completes sixteen byte stores; six unmapped runs stop at the first
store at `0x44d40`, so those runs do **not** demonstrate completed RAM
mutations. The value is derived from media geometry, not arbitrary input. The
1,200-case sweep records zero witness reads, unexpected writes outside the
model, instruction-fetch faults, or correctly addressed unlock/critical/A/B
canary changes. No input-controlled PC path was demonstrated, and the earlier
PC hypothesis is withdrawn.

This establishes a bounded input-relative RAM-write candidate only. The real
allocator layout, destination object, unrelated consumers after return, and
hardware mappings remain **[U]**. Mock `WriteBlocks` acceptance is not media
persistence; no physical GPT write, authoritative device-state transition, or
unlock was tested or established. Without a demonstrated consumer of either
word, this result does not supply the missing unlock-state link.

The independently reviewed follow-up in `work/sparse_gpt_analysis/REPORT.md`
adds 99/99 UBSan-checked host model cases, 12/12 direct repair-instruction runs,
and 11/11 sparse-worker runs with explicit external mocks. It confirms the
same constrained repair stores and the DONT_CARE/CRC32 cursor semantics,
including CRC32's low-32-bit source advance. The repair harness starts directly
at `0x447f0` with parsed-equivalent arguments; it does not execute the parser,
media backend, or an unlock consumer. Static and Unicorn products regenerated
byte-for-byte; model records matched semantically across ASLR-dependent pointer
changes. No successful ASan result is claimed. These follow-up observations do
not add arbitrary-write control, persistent modification, or an unlock chain.

**Android-stage command-line paths [F, with runtime limits].**
`work/PERMISSIVE_RESET_AUDIT.md` instruction-verifies `oem set-permissive` →
cold-reset reason `0x0c` → ` androidboot.selinux=permissive selinux=0` in both
`.52` and `.109`, with no per-handler or reset-case unlock check. The fragment
is included in the later Android command line, but the path writes neither
unlock state nor a flash partition. `work/PERMISSIVE_POSTBOOT_AUDIT.md` then
shows that the shipped `.52` second-stage `init` calls
`security_setenforce(1)` unless enforcement is already enabled; matching AOSP
makes failure fatal. Thus the inspected successful normal-boot path does not
retain the requested permissive state. Production ADB still drops to UID/GID
2000, and hypothetical permissive mode would not bypass Unix ownership or
Binder package/signature checks. The HW-fence `init=/sh` proposal also fails:
the accessible initial `/init` runs first and `/sh` is absent.

`work/HW_FENCE_AUDIT.md` independently finds unrestricted argument
concatenation into nonvolatile `HwFenceConfiguration`. Its consumer has a
32-byte buffer. Values through 31 stored bytes permit clean short-token
injection; HT + `selinux=0` is preserved by the ABL dispatcher/writer and is a
separate Linux token. The exactly-32-byte `0 selinux=0` case stops at a
verified adjacent NUL on the audited fresh-boot path after a one-byte
over-read. Neither spelling establishes the intended SELinux effect on `.52`:
its embedded kernel configuration has
`# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set`, so the standard `selinux=`
handler is compiled out, and the longer `enforcing=0` spelling does not fit.
This is a bounded persistent-command-line weakness (upstream fix mapped to
CVE-2026-24089), not an ABL unlock or AVB bypass. The post-boot audit identifies
real but limited alternatives such as `rodata=0` and `nokaslr`; neither supplies
a write or privilege primitive by itself.

The post-boot audit also traces a shipped signed-caller DMClient → `/ADF` →
root `writekey` design that can replace exactly 256 bytes at `asuskey`. Stock
shell cannot satisfy the Binder allowlist/signature check or `/ADF` Unix
ownership gate. More importantly, arbitrary replacement bytes do not pass the
independent strict RD/xts or ordinary AsusUnlock RSA verifiers and do not write
the TA-backed device state. Final `/proc/cmdline`, measured runtime enforcement,
and retail command delivery remain unobserved because no ZF10 is attached.

**Recovery/fastbootd [F; conditional state writes].** The hash-verified `.52`
recovery analyses are in `work/RECOVERY_FASTBOOTD_SURFACE.md` and
`work/RECOVERY_SIDELOAD_AUDIT.md`. Ordinary fastbootd download, flash, erase,
slot, logical-partition, and update-super mutations fail closed unless
`ro.boot.verifiedbootstate` is exactly `orange`. The USB dispatcher has no
host-authentication layer, so handler and downstream-state checks are the
security boundary. That ordinary-command result is not a universal locked-write
denial: with metadata and an existing GSI status file, `gsi wipe`/`gsi disable`
conditionally write only `wipe`/`disabled` to that file; snapshot cancel from
boot-HAL states 2/3 conditionally rewrites the 64-byte Virtual A/B record at
`misc` offset `0x8000`; and merge from an existing state 3 reaches partition
mapping, snapuserd merge initiation, snapshot/update metadata writes,
acknowledgement, and state-dependent cleanup. Exact `oem postwipedata userdata` is
explicitly rejected, while the real post-wipe callback follows a successful
unlocked `erase userdata`. None of these reviewed GSI, snapshot, or OEM paths
writes `asuskey*`, `devinfo`, an active slot, or ABL-consumed unlock state.

Normal recovery ADB requires authentication; sideload transport deliberately
does not, but whole-file OTA signature verification precedes metadata processing
and updater execution. Active rescue mode separately exposes a fixed-target
`rescue-wipe:userdata` operation without ADB host-key authorization: it can
conditionally rewrite merge state and request erasure of `/data` plus present
`/cache` and `/metadata`, but does not accept an arbitrary partition or write
ASUS unlock state. For signed A/B updates, mandatory payload-metadata
verification precedes manifest parsing, partition enumeration, and the resolved
target's read/write open; that is signed-OTA capability, not an unsigned
pre-verification writer. Recovery-domain block-device permissions likewise do
not create a host entry point or prove an `asuskey*`/`devinfo` mutation.

**Recovery parser/FUSE host follow-up [F; original instructions with explicit mocks].**
`work/sideload_host_analysis/REPORT.md` records 306 verifier and 37 FUSE/provider
cases, with all 343 modeled oracles passing and independent byte-identical
regeneration. Every verifier case returned failure under the always-rejecting
crypto mocks; 39 reached RSA rejection and none established signature
acceptance. Two injected hash-update failures were ignored by shipped
`verify_file` and continued to that rejecting RSA boundary, which is a robustness
observation rather than a demonstrated bypass. The FUSE library confines block
size to `0x1000..0x400000`, learns and enforces repeated-block hashes, pads final
blocks, and rejects tested EOF/disconnect cases without partial success replies.

A separate arithmetic finding remains bounded: the 64-bit block quotient is
narrowed to 32 bits before its limit check and digest allocation. Quotients
`2^32` and `2^32+1` therefore reached the modeled post-count sentinel with digest
vectors narrowed to zero and one entries respectively. This sentinel precedes FUSE opening and is not successful
startup. Direct fixtures of the narrowed fields return zeroes beyond the stored
count, but were not carried continuously through startup, verification, or
installation. No accepted unsigned package, physical write, memory-corruption
primitive, or unlock-state effect follows from these host observations.

The trust-store filename `testkey.x509.pem` is not the public AOSP test key: its
bytes identify an ASUS `CN=AI2302` RSA-2048 certificate (DER SHA-256
`ed4a0871…`), distinct from the compared AOSP Android-13 certificate. That
rules out the generic public-testkey signing shortcut for this entry, not every
possible private-key compromise. No direct fastbootd `asuskey*`/`devinfo`
unlock writer or ASUS OEM-unlock implementation was found.

**Current chain verdict.** These audits add confirmed secondary weaknesses,
including the canary-blocked `oem asus-lock` stack overwrite, and provider-visible
locked-state write requests, but no exceptional path was shown to commit a mutable
location consumed as ZF10 unlock state. Even the resolved
raw-media routes and any future post-boot raw-write primitive need a separate
consumer proof: on fused ZF10 units the authoritative device state is TA-backed
(§5.8), and both ASUS token stores still require their strict RSA verifiers
(§5.5/§5.12). Raw bytes, permissive Android, or a parser crash alone do not
bridge that gap. No general local unlock has been established; unresolved
physical-media or TA behavior is not treated as either success or failure.

---

## Appendix A — ZF10 A13 `.52` anchor table

Coordinates: `[0xC8]`-module VAs (`payload.bin[0xC8:]`); **PE VA = +0x10**.
Rows marked ↦ were re-derived this revision and are given in **PE VA**.

| What | Where |
|---|---|
| dispatch table {name@+0, fn@+8} ↦ | PE `0x1062d8`, 100×16 B records; registered by the loop at `0x9d994` (`bl 0x9dcec`); name pointers are tail-shared |
| handler cluster / CmdFlashing | `0xa3000`-`0xa9000`; `0xab808` |
| `oem asus-unlock` handler ↦ | PE `0xa484c` (token-auth flow); `oem asus-lock` `0xa45cc`; `oem asusfwck-dvp-info` `0xa3fd4` |
| `oem get-hwid` (token-verify driver) ↦ | PE `0xa5cf8`; token prints `0xa3714`, `0xa4734`, `0xa48cc` |
| `verify_RD_unlock` / RD token strings ↦ | PE `0xaf530` (entry `sub sp,sp,#0xc0`); success print call `0xaf7e0`, fail print call `0xaf700`; strings `0xf63c2` / `0xf851a` |
| is_unlock ↦ | PE VA `0x2d090` (frame 0x1d0, arg @`[sp,0x84]`); ISN identity `0x1a010`+`0x21ee0`; token `0x2c670`; verify `0x471c0`→`0x46d80`→`0x46010` |
| read_asuskey (token) ↦ | PE VA `0x2c670`; backend volume reader PE VA `0x11010` (LocateHandleBuffer on gEfiSimpleFileSystemProtocol); namespace GUID `30f09946…` @PE `0x103e40` |
| ImageFromPartition wrapper ↦ | PE VA `0x21ee0` (label string in-module; old `[0xC8]` `0x21ed0`); identity/partition handle via `0x1a010(&p, 0x15)` (old `0x1a000`) |
| verify AppMain / decrypt / verify ↦ | PE VA `0x471c0` → RsaVerify PE `0x46d80` (keytype = 3 @`0x46dd8`) → VerifySignature PE `0x46010` |
| cert selection ↦ | PE VA `0x45dd0` (type→blob map: 0/1/2 → `0x121438`/`0x121b4c`/`0x121815`) |
| SecRSAVerifySig ↦ | ABL slot +0x10 of **EB7A442A** (record @PE `0x11ff98`, Locate @`0x4636c`); provider body: SecRSADxe-module fns `0x1518`→`0x1670` (audited, §5.7) |
| hash modes ↦ | PE VA `0x46010` switch: keytype 3 → hashid 1 = **raw** (len = plain_len); 2 → hashid 3 = SHA-256 (len 0x20); else EFI_UNSUPPORTED. Table: idx 1 raw / 2 SHA-1 / 3 SHA-256 / 4 SHA-224 / 5 SHA-384 / 6 SHA-512 |
| embedded unlock cert (type 0) ↦ | PE VA `0x121438` len `0x3dd`, standard X.509, RSA-2048 e=3; sha256(00‖n) `cda39824…` / sha256(n) `49b95060…` (byte-verified via `openssl x509 -inform DER`; verbatim at the same VA through A15 `.109`) |
| asuskey2 struct / key defaults | `0x2b2348`-`0x2b2366` (keylen 0x40 slot at `0x2b234c`, keys `0x2b2354`/`0x2b235d`) |
| asuskey2 flash handler writes | `0x9f238`-`0xa13c4` region; `receive asuskey2 data` `0xefc32`-family |
| .data X.509s (ASUS CN=Timo etc.) ↦ | PE `0x2b2419` (len `0x3d5`, e=65537 — the RD/xts anchor) and PE `0x2b27ee`, both CN=Timo 2023-02-27; re-derived 2026-11-30 by parsing each cert in place (supersedes `0x2b2412`/`0x2b27ea`) |
| RD/xts verify chain ↦ | `verify_RD_unlock` PE `0xaf530`; RSA wrapper PE `0xaf380` (OpenSSL 1.1.1d `RSA_public_decrypt`, `w4=1` at `0xaf3ec`); thunks `0xafc28` (→`0xaf380`), `0xafc3c` (→reader `0x12030`), `0xafc34` (→`AsciiStrnLen`), `0xafc1c` (→free); expected plaintext = `AsciiSPrint("%x", dev32)`, fmt @`0xf9931`, dev32 from `0x178b0`; compare = EDK2 `CompareMem` `0x394c4`; token name UTF-16 `L"asuskey"` @`0x10338a`; xts caller `CmdOemXtsUnlock` PE `0xab764` |
| auth globals page | `0x2cb000+0xed0..0xedf` (asus-unlock stores its arg ptr at +0xed0) |
| fastboot flash-subdispatch strings | `flashing unlock` `0xff567`(ctx) — xrefs `0x9c49c/0x9c4b8`; `unlock_critical` `0xe8b4d` |
| fastboot command table ↦ | PE `0x1062d8`; records `{name@+0, fn@+8}`; e.g. `flashing unlock`→`0xa1dc4`, `oem asus-unlock`→`0xa484c`, `oem xts-unlock`→`0xab818` |
| device-state mirror ↦ | PE `0x2b3130` (0xec8 B): `+0xd` unlock, `+0xe` unlock-critical, `+0xd72`/`+0xd73` auth flags; I/O via `0x12480` |
| `uefiplat.cfg` (FFS `DDE58710-…`) | `uefi` partition @`0x47000` (0x1ff4 B ASCII); `SecurityFlag = 0xC4` in `.52`/`.65`/`.109`; provider = VerifiedBootDxe via UefiConfigLib |
| `uefi`-partition signature block | ELF type-2 segment @`0x29d000` (0xf38 B): ASUS X.509 chain (`AI2302`/`FW R&D`, 2023→2043) + ASN.1 sigs |
| VB-state gate ↦ | PE `0x137d0` (Locate `8E5EFF91`, iface `+0x38`) — gates `flashing unlock` |
| FFBM factory applier ↦ | PE `0x81de0` / dispatcher `0x52180`; gate `0x154c0()==2` ⇒ NAND boot device |

## Appendix B — ZF8 reference anchors (for diffing)

MIX1 `0x46514`, MIX2 `0x46588`, response calc `0x465f8`, CmdOemGenRNG
`0x4de64`, CmdOemAuthHash `0x4df80`, key table `0x1e669c/0x1e66a5`,
DevInfo `0x1fe328` (+0xc guard, +0x10 authorized, +0x82 random,
+0x3b4/+0x3c4 buffers), `Authorized Result : PASS` `0x4e13c`. All
verified by live emulation (`work/emu.py`, `work/asusauth.py`).

## Appendix C — ZF8 cross-check (control) and XBL carve recipe

**[F]** ZF8 A13 `.296` ABL: `is_unlock` @`0x2f910`; one giant
`SecRSATestAppMain` region `0x3a458`–`0x3d4b8` (it contains per-app
sub-prologues, so a naive "stp x29,x30,[sp,#-N]" walk sees one symbol);
GUID records `0x1dd424` 51AA / `0x1dd434` 408EC / `0x1dd444` EB7A /
`0x1dd454` 5172, each preceded by a 4-byte prefix (real GUID at +4);
5172-Locate failure prints "…rifySignature: LocateProtocol failed".

**[F]** ZF8 XBL carve: ELF64LE, outer FV at PH8 (file `0x8c000`,
`8C8CE578…`); inside are GUID-defined-section files whose 24-byte headers
end in a raw **gzip** stream (not LZMA) → inner FVs. The ZF8 DXE census
matches the ZF10 `.52` provider map exactly (§5.7).

**[F]** ZF10 `.52` xbl: sha256
`3fecd40289f004ceef2e63a593c532dcf1bf953d2d3039eaab10c94df986d614`
(1,212,416 bytes; ELF32/MBN-style container). It contains **no** DXE
firmware volumes — zero `_FVH`, gzip or FV-GUID bytes — so the ZF10 DXE
core is carved from the **`uefi` partition** instead (outer FV
`8C8CE578…` @`0x1000`; driver FVs inside the GUID-defined gzip sections
of files `9E21FD93…`/`D14C51ED…`). The gzip-FV recipe above applies to
that image and to the ZF8 xbl. *(Correction: an earlier revision claimed
the ZF10 xbl carves the same way — it does not.)*

## Provenance

Primary research: models GLM 5.3 / DeepSeek V4.1 Flash (analysis) — all
**[F]** items were established by direct disassembly/hash verification
and, from §5.5/§5.7, by decompiler output (Ghidra-backed REA:
`analyze_function` pseudocode + native value-flow) recorded in the session
logs on this branch. No claims above rest on forum sources; those appear
only in §1 priors and in the §2 `.140` release-date/EOL correction (ASUS
release notes + ASUS product support list, retrieved 2026-11-30).

2026-11-30 additions (§5.12, the §5.8 xts `[I]`→`[F]` upgrade, and the two
re-derived Appendix A rows): model **Kimi K3.1 Pro** (Braiins Pilot). Method:
ZF10 `.52` `abl` re-fetched from the ASUS CDN and manifest-hash-verified,
Ghidra 12.1.4 decompilation via REA, Capstone re-disassembly of every
security-decisive call site, and new tooling with positive controls
(`work/key_audit.py`, `work/key_audit_selftest.py`, `work/batch_gcd.py`).
No new claim rests on inference or on forum sources.
