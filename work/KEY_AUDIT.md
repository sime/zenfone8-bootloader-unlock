# Weak-key audit — AsusUnlock RSA-2048 e=3 and the other ABL certificates

**Date:** 2026-11-30
**Question:** `ZF10_PORTABILITY.md` proves the ZF10 token *verification* is
strict (§5.7), so the only way the AsusUnlock key could fall is bad key
*generation*. Can any weakness be detected from the public moduli alone?
**Answer:** no weakness found. Every check below is negative. The
"no local unlock" verdict stands, and brute force stays infeasible.

## Material (byte-verified, reproducible)

ZF10 A13 `.52` `abl` re-fetched from the ASUS CDN with `work/fetch_part.py`
(2.6 s, HTTP Range only) and checked against the OTA manifest:
sha256 `51ee6aca46b91776539bfc7293e913ec4d6fee3f08ad46751310a2c20bdd77da`
— matches `ZF10_PORTABILITY.md` §5.1. PE carved at `payload.bin+0xb8`
(MZ), giving `work/raw/zf10_52_linuxloader.efi`.

Every certificate offset below matches the doc's anchor table, which
independently confirms the extraction:

| image offset | subject | key | sha256(n) |
|---|---|---|---|
| `0x121438` | **AsusUnlock** (cert type 0, the unlock root), 2015-06-10 | RSA-2048, **e=3** | `49b95060…` = documented value, and sha256(00‖n) `cda39824…` also matches |
| `0x121b4c` | O="Internet Widgits Pty Ltd" (type 1), 2017-06-22 | RSA-2048, e=65537 | `e3a64cfd…` |
| `0x121815` | O=ASUS, C=AU (type 2), 2016-07-01 | RSA-2048, e=3 | `9708522a…` |
| `0x2b2419` | CN=Timo / Timo_Xu@asus.com, 2023-02-27 | RSA-2048, e=65537 | `f6bde963…` |
| `0x2b27ee` | CN=Timo / Timo_Xu@asus.com, 2023-02-27 | RSA-2048, e=65537 | `2d807677…` |

Plus the ZF8 ABL (`work/abl_linuxloader.efi` — note this file is the
**ZF8** image: lahaina/SM8350, `CN=ZS590KS`; it is *not* the ZF10 ABL),
which contributes the same three unlock certs plus three ZF8 signing
certs. Union corpus: **8 distinct moduli**.

## Checks and results

| check | what it would catch | result |
|---|---|---|
| ROCA fingerprint | Infineon 2015–2017 keygen flaw, detectable from n alone | **not ROCA** on all 8 moduli (6–11 of 19 subgroup residues match, i.e. the random-modulus profile; a ROCA key matches 19/19) |
| trial division | tiny/broken primes | no factor < 2,000,000 in any modulus |
| Fermat, 1e6 iterations | p and q generated too close together | no close factors |
| Wiener (e=65537 keys) | small private exponent d | none (n/a for e=3, where d is necessarily large) |
| pairwise gcd, 28 pairs | a prime reused across two ASUS keys | **no shared factor** |
| FactorDB | a factorization already known publicly | all three unlock-circuit moduli report `status: "C"` — composite, **no known factors** |

## Controls (why the negatives mean something)

`work/key_audit_selftest.py` — **all controls pass**:

1. ROCA positive control: a modulus built the Infineon way
   (`p = k*M + 65537**a mod M`, `q` likewise) is flagged **19/19**.
2. ROCA negative control: ordinary random primes score **6–7/19**, the
   same profile as the ASUS keys — partial residue matches are normal.
3. Wiener positive control: a deliberately tiny `d` is recovered exactly.
   This control initially **failed and exposed a real bug** (convergent
   numerator/denominator swapped in `wiener()`); fixed before any "no
   small private exponent" claim above was made.

## Batch gcd against a public corpus (2026-11-30, `work/batch_gcd.py`)

### Final multi-log run

- **Corpus: 260,156 unique 2048-bit RSA moduli.** The final 12-log harvest
  added **99,045** keys to the accumulated cache. Cache verification found
  exactly 260,156 complete 256-byte records, all unique.
- **Sources:** the 12 largest readable CT logs by tree size, spanning five
  operators: Cloudflare (2), Google (2), TrustAsia (2), Sectigo (4), and
  DigiCert (2). Sectigo Mammoth2026h2 was skipped when its STH request failed.
  The parser accepts both RFC 6962 leaf certificates and precertificates.
- **Exact coverage:** 242,688 entry indices were targeted (79 spans of 256
  per log; the nominal `--entries 240000` is rounded up into whole spans).
  **242,432 entries in 947 spans were covered.** One TrustAsia log2026a span
  (256 entries) remained unresolved after six failed span attempts ending in
  HTTP 429 (initial pass plus the serial retry pass). The other 11 logs had no
  failed span attempts. Transient request failures that later succeeded are
  not counted. Thus 99.895% of targeted spans completed, with the missing
  span stated rather than silently omitted.
- **Collection:** randomized slices, gzip, 24 workers, at most two concurrent
  requests per log, 1,337s. The subsequent GCD took **6s**.
- **Method:** product-tree batch gcd per 4096-modulus chunk against all 8
  ASUS target moduli, with per-key drill-down on any hit (`gmpy2`/GMP 6.3).
- **Controls:** `--selftest` passes both (a) recovery of a planted 1024-bit
  shared prime and (b) a fake-server test proving that variable-length CT
  responses are paginated without holes. A live four-log test then covered
  exactly 1,024/1,024 entries with no unresolved spans.
- **Result: 0 shared-prime hits across all 260,156 keys.**
  `work/batch_gcd_results.json` records 8 targets and an empty hit list.

Per-log accounting for the final harvest ("new" means first added to the
cache during this run; cross-log duplicates are counted once):

| CT log | entries covered | new moduli | unresolved spans |
|---|---:|---:|---:|
| Cloudflare Nimbus2026 | 20,224 | 6,087 | 0 |
| Google Argon2026h2 | 20,224 | 15,007 | 0 |
| TrustAsia log2026b | 20,224 | 8,137 | 0 |
| TrustAsia log2026a | 19,968 | 5,932 | 1 |
| Google Xenon2026h2 | 20,224 | 7,893 | 0 |
| Sectigo Tiger2026h2 | 20,224 | 5,348 | 0 |
| DigiCert Wyvern2026h2 | 20,224 | 8,682 | 0 |
| DigiCert Sphinx2026h2 | 20,224 | 6,475 | 0 |
| Sectigo Elephant2026h2 | 20,224 | 7,859 | 0 |
| Cloudflare Nimbus2027 | 20,224 | 13,720 | 0 |
| Sectigo Tiger2027h1 | 20,224 | 6,961 | 0 |
| Sectigo Elephant2027h1 | 20,224 | 6,944 | 0 |
| **Total** | **242,432** | **99,045** | **1** |

### Internet-scan corpora

No internet-scan keys are included. Rapid7 Sonar and Censys require accounts;
Stanford's public repository links to those external gated datasets rather
than offering an anonymous TLS-modulus download. No credentials were used
and no active internet-wide scan was performed. CT is therefore the complete
source of this corpus, not a hybrid CT/scan corpus.

### Earlier single-log baseline and coverage correction

The preceding Cloudflare-only run collected 157,221 unique moduli and also
found 0 hits. It lost 2,814 of 7,820 requested spans (36%), took 2,851s, and
its GCD took 4s. An earlier revision claimed "≈1.28M entries actually
parsed"; that was only `5,006 successful spans × 256`, a requested-span upper
bound. Variable short responses meant the actual number was unrecorded and
lower, and the old fetcher skipped unconsumed tails. This reduces the old
run's stated coverage but **does not invalidate its collected moduli or GCD
result**. The final run uses the corrected paginating fetcher and exact
successful-span counts above.

**Coverage honesty:** 260k keys from 12 logs is still a small, CT-only,
RSA-2048-only sample, biased toward public TLS certificates rather than
embedded-device keys. It assumes conventional balanced RSA-2048 generation;
exotic unbalanced cross-size matches are not evaluated. The correct reading
is **"no shared factor in this 260,156-key multi-log CT sample"**, not "no
shared factor exists". Rerun with `python3 work/batch_gcd.py --entries N
--logs 12 --workers 24 --per-log 2` to accumulate more keys, or `--gcd-only`
to re-test the cache without network access. The cache lives outside the repo
in the opencode temp dir.

## Limits — read before citing

- A clean result is **not** proof the keys are strong. It rules out the
  specific, cheaply detectable generation flaws above, nothing more.
- The shared-factor check is only as strong as its corpus. The batch run
  above is a start, not the large-corpus version; see its coverage note.
- FactorDB `C` means "no known factor", not "unfactorable".
- The remaining *code* lead flagged here has since been audited and is also
  closed: `0xaf530` behind `oem xts-unlock` is a strict OpenSSL 1.1.1d
  `RSA_public_decrypt` under a different (CN=Timo, e=65537) key — see
  `RD_XTS_AUDIT.md`. It was a disassembly question, not a key-strength
  question, and it fails closed.

## Reproduce

```sh
python3 work/key_audit_selftest.py
python3 work/fetch_part.py \
  "https://dlcdnets.asus.com/pub/ASUS/ZenFone/AI2302/UL-ASUS_AI2302-ASUS-33.0220.0220.52-1.1.4-2308-user.zip" \
  abl work/raw/zf10_52_abl.img
python3 work/extract_abl.py work/raw/zf10_52_abl.img work/raw/zf10_52_abl.x
# PE = payload.bin[0xb8:]; MZ asserted
python3 work/key_audit.py --abl work/raw/zf10_52_linuxloader.efi \
    --abl work/abl_linuxloader.efi --json work/key_audit_combined.json
```
