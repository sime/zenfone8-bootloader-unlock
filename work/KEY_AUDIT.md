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

The one extension with real discriminating power, implemented and run twice
(the second run accumulates onto the first — the cache is never truncated):

- **Corpus: 157,221 unique 2048-bit RSA moduli** harvested live from
  Certificate Transparency (Cloudflare `nimbus2026`, tree size 6.85B;
  `get-entries`, leaf certs parsed out of RFC 6962 `leaf_input`; precerts,
  non-RSA, non-2048-bit and duplicates discarded). Final run requested
  2,000,000 entries in 20 randomized 100,000-entry slices, gzip-enabled,
  16 workers, and **accumulated** onto the earlier 15,012.
- **Retrieval loss, stated plainly:** 2,814 of 7,820 ranges (**36%**) were
  lost after 4 retries each, so ≈1.28M entries were actually parsed rather
  than 2M. Fetch time 2,851s; **the batch gcd itself takes 4s** — collection
  is the entire cost, and re-running tops the corpus up.
- **Method:** product-tree batch gcd per 4096-modulus chunk against all 8
  ASUS target moduli, with per-key drill-down on any hit (`gmpy2`/GMP 6.3).
- **Control:** `--selftest` plants a corpus key sharing a known 1024-bit
  prime with a synthetic target and recovers exactly that prime. **PASS**,
  re-verified after every fetcher change — so a real shared prime would
  have been caught.
- **Result: 0 shared-prime hits across all 157,221 keys.**
  `work/batch_gcd_results.json`.

**Coverage honesty:** 157k keys is a large multiple of the first pass but
still a small, single-log, RSA-2048-only sample of the public key universe.
The correct reading is "no shared factor in a 157k-key CT sample", **not**
"no shared factor exists". A stronger negative needs multiple CT logs,
internet-scan corpora, and the 36% retrieval loss clawed back. Rerun with
`python3 work/batch_gcd.py --entries N --workers 16` (corpus cache lives
outside the repo in the opencode temp dir; `--gcd-only` re-tests the cached
corpus without fetching).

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
