# RD / xts unlock verifier audit — `0xaf530` (`verify_RD_unlock`)

**Date:** 2026-11-30
**Target:** `work/raw/zf10_52_linuxloader.efi` (ZF10 A13 `.52` ABL, PE carved at
`payload.bin+0xb8`; OTA `abl` sha256 `51ee6aca…`, manifest-verified)
**Method:** Ghidra 12.1.4 decompilation via REA, cross-checked against raw
Capstone disassembly wherever Ghidra's function boundaries were wrong
(they are unreliable in the OpenSSL region).
**Question:** `ZF10_PORTABILITY.md` §5.8 left the `oem xts-unlock` verifier as
**[I]** — "it does not call the ABL `SecRSAVerifySig` chain but parses its own
embedded cert". Is there a weak or missing cryptographic check here?

**Verdict: [F] the xts/RD path really does verify an RSA signature, with a
*different* key from the bootloader-unlock path, and it fails closed. No
tokenless, weak-comparison, or low-exponent avenue exists here either.**

## 1. Call chain (all byte-verified)

```
oem xts-unlock  CmdOemXtsUnlock  fn 0xab764 (handler VA 0xab818)
  │  gate: if (getflagA() == 0 || get_unlock() == 0)     0x1ae10 / 0x18830
  │        else print "Device is already xts unlocked!"
  ├─ verify_RD_unlock()        fn 0xaf530   → returns 0 = success
  │    ├─ AllocatePool(0x100)                0x52e4
  │    ├─ read token                         thunk 0xafc3c → 0x12030
  │    │     arg2 = 0x10338a = L"asuskey"    (UTF-16LE string pool)
  │    │     → the RD/xts token is the "asuskey" item, NOT asuskey2
  │    ├─ size == 0 → "asuskey size is zero" → return 1
  │    ├─ RSA verify                         thunk 0xafc28
  │    │     mov x2,x19 ; mov w3,#0x100 ; b 0xaf380
  │    │     ⇒ 0xaf380(cert=0x2b2419, certlen=0x3d5, sig, 0x100, &plain)
  │    ├─ sn_buf = AsciiSPrint("%x", dev32)  0x5774, fmt @0xf9931 = "%x"
  │    │     dev32 from fn 0x178b0 (32-bit value read via storage device path)
  │    └─ CompareMem(plain, sn_buf, AsciiStrnLen(sn_buf,0x1000))
    │          0x394c4 = EDK2 CompareMemWrapper
  │          != 0 → "Check RD unlock token Fail" → return 1
  │          == 0 → "Check RD unlock token Success" → return 0
  └─ on success: set authorization flag A    0x1af00(1)   (+0xd72)
       then set unlock                       0xac958      (+0xd = 1)
       print "Authorized Result : PASS"
```

## 2. The crypto is stock OpenSSL, not the SecRSADxe stack

`0xaf380`, instruction-exact at `0xaf3b8`–`0xaf3f4`:

```
x0 = 0 ; bl 0xafc48          → d2i_X509(NULL, &der, 0x3d5)   cert @0x2b2419
       bl 0xd34d8            → X509_get_pubkey(x509)          (x0 threaded through)
       bl 0xc568c            → EVP_PKEY_get1_RSA(pkey)  ; else "ERROR: RSA_KEY is NULL!"
w0 = w23 (0x100)             ; flen  = signature length
x1 = x22 (token)             ; from  = signature
x2 = [x24] (plaintext buf)   ; to    = output
x3 = x21 (RSA*)              ; rsa
w4 = #1                      ; padding = RSA_PKCS1_PADDING
bl 0xcdbf0                   → RSA_public_decrypt(flen, from, to, rsa, 1)
```

The image embeds **OpenSSL 1.1.1d** (build paths
`…/edk2/CryptoPkg/Library/OpensslLib/asus_openssl_1.1.1d/crypto/…`,
plus `OpenSSL RSA method`, `Padding check failed.`). The key is the
embedded **CN=Timo / Timo_Xu@asus.com, OU=Phone, O=ASUS** cert at `0x2b2419`,
**RSA-2048, e = 65537** (modulus sha256 `f6bde963…`, see `KEY_AUDIT.md`) —
**not** the AsusUnlock e = 3 key. So the low-exponent question is irrelevant
on this path, and `RSA_PKCS1_PADDING` invokes OpenSSL's strict
`RSA_padding_check_PKCS1_type_1` (`00 01 FF…FF 00`, ≥ 8 `0xFF`).

## 3. Two candidate holes checked and closed

**(a) The decrypt return value is ignored by `verify_RD_unlock`.** True —
`0xaf5e8 bl 0xafc28` is followed immediately by `mov x0, sp`, never a test of
`w0`. It does not matter: OpenSSL's padding check only `memcpy`s into `to`
*after* all padding checks pass, and `verify_RD_unlock` zeroed the plaintext
buffer on entry (`stp q0,q0` over `sp+0x10..0x8f`). A failed decrypt therefore
leaves all-zero plaintext, and `CompareMem` against an ASCII hex string
(`'0'..'9','a'..'f'`, never `0x00`) must differ on the first byte → return 1.
**Fail-closed.**

**(b) Vacuous `CompareMem`.** EDK2 `CompareMem` returns 0 ("equal") when
`Length == 0`, and the length here is `AsciiStrnLen(sn_buf, 0x1000)` — so an
empty expected string would make *any* token (or a failed decrypt) succeed.
Closed because `sn_buf` is `AsciiSPrint("%x", dev32)`, which always emits at
least one character (`0` → `"0"`), so `Length >= 1` unconditionally. The
expected plaintext is the lowercase hex of a device-specific 32-bit value,
and recovering it still requires a genuine signature.

## 4. Latent robustness bug (not an unlock avenue)

`RSA_public_decrypt` can legitimately return up to `256 − 11 = 245` plaintext
bytes, but the destination is a 64-byte stack slot (`sp+0x50`, canary at
`sp+0x98`, saved `x30` at `sp+0xa0`). A *validly padded* token with a long
plaintext would therefore smash the stack. It is caught by the stack-canary
check at `0xaf7f4`–`0xaf814`, and reaching the `memcpy` at all requires a
valid PKCS#1 type-1 block — i.e. ASUS's private key, or a ~2⁻⁷⁰ random hit.
Worth a note only; not exploitable.

## 5. Consequences for the parent documents

- §5.8's **[I]** about `0xaf530` is now **[F]**: the xts/RD route is
  certificate-anchored and cryptographically verified.
- Correction of detail, not of verdict: the xts handler calls
  `verify_RD_unlock` itself (there is no separate xts-specific verifier), the
  anchor cert is **CN=Timo e = 65537**, and the token source is the
  **`asuskey`** item read by `0x12030` — whereas the main bootloader-unlock
  path uses the AsusUnlock e = 3 cert and `read_asuskey`/`asuskey2`.
- `ZF10_GROUNDTRUTH_RUNBOOK.md` §3 already lists `asuskey`/`asuskey3` as
  priority-2 dumps; this audit explains *why* they matter and which path
  consumes them.
- The last unaudited gate is now audited. Nothing in the RD/xts path weakens
  the "no local unlock" conclusion.

## Reproduce

```sh
python3 work/extract_abl.py work/raw/zf10_52_abl.img work/raw/zf10_52_abl.x
# PE = payload.bin[0xb8:]
rea: open_binary(work/raw/zf10_52_linuxloader.efi, provider_id="ghidra")
rea: analyze_function(0xaf530)      # verify_RD_unlock
rea: procedure_pseudo_code(0xaf380) # RSA_public_decrypt wrapper
rea: procedure_pseudo_code(0xab764) # CmdOemXtsUnlock
# call-site args verified with Capstone at 0xaf3dc..0xaf3f4
```
