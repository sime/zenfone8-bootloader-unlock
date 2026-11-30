#!/usr/bin/env python3
"""Weak-key audit of the RSA public keys embedded in the ZF10 ABL.

Motivation: ZF10_PORTABILITY.md proves the *verification* is strict
(SecRSADxe 0x1670/0x1840), so the only remaining way the AsusUnlock
e=3 key could fall is if ASUS generated it badly. Every check here works
from the PUBLIC modulus alone:

  1. provenance      - modulus sha256 vs the documented hashes
  2. ROCA            - Infineon 2015-2017 keygen fingerprint (subgroup test)
  3. small factors   - trial division by all primes < 2,000,000
  4. Fermat          - p and q suspiciously close (bounded iteration count)
  5. shared factors  - pairwise gcd across every modulus collected
  6. Wiener          - small private exponent d (e=65537 certs only)

A clean result is *not* proof the key is strong: checks 1-4 and 6 rule out
specific known generation flaws, and check 5 is only as strong as the
corpus, which here is a handful of ASUS certs, not the internet.

Usage: python3 work/key_audit.py [--fermat-iters N] [--json out.json]
"""
import argparse
import hashlib
import json
import math
import os
import sys

from cryptography import x509

HERE = os.path.dirname(os.path.abspath(__file__))
ABL = os.path.join(HERE, "abl_linuxloader.efi")
EXTRA_CERTS = [os.path.join(HERE, "asus_bl_cert.der")]

# Documented provenance for the AsusUnlock (cert type 0) key, ZF10_PORTABILITY
# sections 5.5 / 5.7 and verify_token.py.
ASUSUNLOCK_SHA256_N = "49b95060b9bfb998c9123427d8e496fc55b8602f9bb9fd61debf0d4b647cae38"
ASUSUNLOCK_SHA256_00N = "cda39824c2ef5c22bb14b6fc940c9ca4dca1896cf315b713fb5948ea715a13a8"
TYPE0_VA = 0x121438
TYPE0_LEN = 0x3DD

ROCA_PRIMES = [11, 13, 17, 19, 37, 53, 61, 71, 73, 79, 97,
               103, 107, 109, 127, 151, 157, 163, 167]
TRIAL_LIMIT = 2_000_000


def carve_certs(blob):
    """Yield (offset, der) for every parsable X.509 cert in blob."""
    seen = set()
    for i in range(len(blob) - 4):
        if blob[i] != 0x30 or blob[i + 1] != 0x82:
            continue
        ln = int.from_bytes(blob[i + 2:i + 4], "big")
        if ln < 0x100 or ln > 0x1000 or i + 4 + ln > len(blob):
            continue
        der = blob[i:i + 4 + ln]
        if der in seen:
            continue
        try:
            x509.load_der_x509_certificate(der)
        except Exception:
            continue
        seen.add(der)
        yield i, der


def order_mod(g, p):
    g %= p
    v, o = g, 1
    while v != 1:
        v = (v * g) % p
        o += 1
        if o > p:  # g not a unit; cannot happen for our prime list
            return None
    return o


def roca_fingerprint(n):
    """Exact ROCA test: n mod p must lie in <65537> mod p for every p."""
    hits = []
    for p in ROCA_PRIMES:
        o = order_mod(65537, p)
        if pow(n % p, o, p) == 1:
            hits.append(p)
    return hits


def sieve(limit):
    bs = bytearray(b"\x01") * (limit + 1)
    bs[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if bs[i]:
            bs[i * i::i] = b"\x00" * (((limit - i * i) // i) + 1)
    return [i for i in range(limit + 1) if bs[i]]


def fermat(n, iters):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    b2 = a * a - n
    for i in range(iters):
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b, i
        b2 += 2 * a + 1
        a += 1
    return None


def wiener(e, n):
    """Continued-fraction small-d attack. Returns d on success."""
    cf = []
    a, b = e, n
    while b:
        cf.append(a // b)
        a, b = b, a % b
    for k in range(1, len(cf) + 1):
        # convergent of e/n is k/d: numerator = k, denominator = d
        num, den = 1, 0
        for q in reversed(cf[:k]):
            num, den = den + q * num, num
        if den == 0:
            continue
        kq, dq = num, den
        if kq == 0 or (e * dq - 1) % kq:
            continue
        phi = (e * dq - 1) // kq
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        r = math.isqrt(disc)
        if r * r == disc and (s + r) % 2 == 0:
            p = (s + r) // 2
            if p and n % p == 0:
                return dq
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--abl", action="append", default=None,
                    help="PE/ELF image to carve X.509 certs from (repeatable)")
    ap.add_argument("--fermat-iters", type=int, default=1_000_000)
    ap.add_argument("--json")
    args = ap.parse_args()

    certs = []
    for path in (args.abl or [ABL]):
        blob = open(path, "rb").read()
        print(f"image: {path} ({len(blob)} bytes)")
        for off, der in carve_certs(blob):
            certs.append((f"{os.path.basename(path)}@0x{off:x}", der))
    for path in EXTRA_CERTS:
        if os.path.exists(path):
            certs.append((os.path.basename(path), open(path, "rb").read()))

    keys = []
    for label, der in certs:
        c = x509.load_der_x509_certificate(der)
        pk = c.public_key()
        nums = pk.public_numbers()
        n, e = nums.n, nums.e
        nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        keys.append({
            "label": label, "n": n, "e": e, "bits": n.bit_length(),
            "subject": c.subject.rfc4514_string(),
            "not_before": str(c.not_valid_before_utc),
            "sha256_n": hashlib.sha256(nb).hexdigest(),
            "sha256_00n": hashlib.sha256(b"\x00" + nb).hexdigest(),
        })

    # de-duplicate by modulus, keeping every label
    uniq = {}
    for k in keys:
        uniq.setdefault(k["n"], {**k, "labels": []})["labels"].append(k["label"])
    keys = list(uniq.values())

    print(f"\n{len(keys)} distinct RSA public keys\n" + "=" * 70)
    for k in keys:
        print(f"\n{k['labels']}  {k['bits']}-bit  e={k['e']}")
        print(f"  subject : {k['subject']}")
        print(f"  issued  : {k['not_before']}")
        print(f"  sha256(n): {k['sha256_n'][:32]}...")
        if k["sha256_n"] == ASUSUNLOCK_SHA256_N:
            ok = k["sha256_00n"] == ASUSUNLOCK_SHA256_00N
            print(f"  *** ASUSUNLOCK TYPE-0 KEY, provenance hashes match: {ok}")
            assert k["e"] == 3

    print("\n" + "=" * 70 + "\nCHECKS\n")
    primes = sieve(TRIAL_LIMIT)
    report = []
    for k in keys:
        n, e = k["n"], k["e"]
        r = {"label": k["labels"], "sha256_n": k["sha256_n"]}
        print(f"{k['labels'][0]} ({k['bits']}-bit, e={e})")

        hits = roca_fingerprint(n)
        r["roca_residue_hits"] = len(hits)
        verdict = "VULNERABLE (full ROCA fingerprint)" if len(hits) == len(ROCA_PRIMES) else "not ROCA"
        print(f"  ROCA      : {verdict}  ({len(hits)}/{len(ROCA_PRIMES)} subgroup residues match)")

        small = [p for p in primes if n % p == 0]
        r["small_factors"] = small
        print(f"  small p   : {small if small else f'none < {TRIAL_LIMIT}'}")

        f = fermat(n, args.fermat_iters)
        r["fermat"] = "factored" if f else None
        print(f"  Fermat    : {'FACTORED ' + str(f) if f else f'no close factors in {args.fermat_iters} iters'}")

        if e != 3:
            d = wiener(e, n)
            r["wiener_d"] = d
            print(f"  Wiener    : {'SMALL d FOUND: ' + str(d) if d else 'no small private exponent'}")
        else:
            print("  Wiener    : n/a (e=3 => d is necessarily large)")
        report.append(r)
        print()

    print("shared-factor gcd (pairwise):")
    shared = []
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            g = math.gcd(keys[i]["n"], keys[j]["n"])
            if g != 1:
                shared.append((keys[i]["labels"], keys[j]["labels"], g))
                print(f"  SHARED FACTOR {keys[i]['labels']} / {keys[j]['labels']}: {g}")
    if not shared:
        print(f"  none across {len(keys)} moduli ({len(keys)*(len(keys)-1)//2} pairs)")

    if args.json:
        json.dump({"keys": [{kk: vv for kk, vv in k.items() if kk != "n"} for k in keys],
                   "checks": report}, open(args.json, "w"), indent=2, default=str)
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
