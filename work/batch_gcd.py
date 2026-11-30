#!/usr/bin/env python3
"""Batch gcd of the ASUS unlock-circuit RSA moduli against a large public
corpus harvested from Certificate Transparency logs.

Why: a broken RNG sometimes makes two unrelated keys share one prime. For
any two such keys gcd(n1, n2) = that prime, so a single gcd per target per
chunk recovers the private key instantly. This is the only large-scale
"weak key" test that work/key_audit.py could not do with 8 local moduli.

Corpus source: CT log get-entries (RFC 6962). leaf_input is a
MerkleTreeLeaf: version(1) leaf_type(1) timestamp(8) entry_type(2)
ASN.1Cert(3-byte len + DER) extensions(2-byte len). Only x509_entry
(entry_type 0) leaves carry the DER in leaf_input; precerts are skipped.

  python3 work/batch_gcd.py --selftest
  python3 work/batch_gcd.py --entries 50000
  python3 work/batch_gcd.py --entries 500000 --start 4000000000

Corpus is cached outside the repo (see --corpus). Results: work/batch_gcd_results.json
"""
import argparse
import base64
import concurrent.futures as cf
import json
import os
import random
import sys
import time
import urllib.request

import gmpy2
from gmpy2 import mpz
from cryptography import x509

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import key_audit

LOG = "https://ct.cloudflare.com/logs/nimbus2026"
TMP = "/private/var/folders/c6/gyqrgq092qgc8jh_nfjh2k8h0000gr/T/opencode"
CORPUS = os.path.join(TMP, "ct_moduli.bin")      # fixed 256-byte records
META = os.path.join(TMP, "ct_moduli_meta.jsonl")  # one json per record
RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "batch_gcd_results.json")


def targets():
    """The ASUS moduli worth breaking, keyed by mpz(n)."""
    out = {}
    images = [os.path.join(key_audit.HERE, "raw/zf10_52_linuxloader.efi"),
              os.path.join(key_audit.HERE, "abl_linuxloader.efi")]
    for img in images:
        if not os.path.exists(img):
            continue
        blob = open(img, "rb").read()
        for off, der in key_audit.carve_certs(blob):
            c = x509.load_der_x509_certificate(der)
            pk = c.public_key()
            if not hasattr(pk, "public_numbers") or not hasattr(pk.public_numbers(), "n"):
                continue
            nums = pk.public_numbers()
            n = mpz(nums.n)
            out.setdefault(n, {"labels": set(), "e": nums.e})
            out[n]["labels"].add(f"{os.path.basename(img)}@0x{off:x}")
    return out


def get(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "key-audit/1.0",
                                               "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
        if r.headers.get("Content-Encoding") == "gzip":
            import gzip
            data = gzip.decompress(data)
        return data


def tree_size(log):
    return json.loads(get(f"{log}/ct/v1/get-sth"))["tree_size"]


def parse_entry(entry):
    """Return (modulus_bytes, meta) for an RSA x509_entry leaf, else None."""
    li = base64.b64decode(entry["leaf_input"])
    if len(li) < 16 or int.from_bytes(li[10:12], "big") != 0:
        return None
    ln = int.from_bytes(li[12:15], "big")
    der = li[15:15 + ln]
    if len(der) != ln:
        return None
    try:
        c = x509.load_der_x509_certificate(der)
        nums = c.public_key().public_numbers()
        n = nums.n
    except Exception:
        return None
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(nb) != 256:  # 2048-bit only: primes can only be shared at equal size
        return None
    return nb, {"subject": c.subject.rfc4514_string()[:160],
                "issuer": c.issuer.rfc4514_string()[:120],
                "not_before": str(c.not_valid_before_utc)}


def fetch_range(log, start, end, retries=4):
    """Returns (items, ok). ok=False means the range was lost after retries."""
    url = f"{log}/ct/v1/get-entries?start={start}&end={end}"
    for attempt in range(retries):
        try:
            d = json.loads(get(url))
            out = []
            for i, e in enumerate(d.get("entries", [])):
                r = parse_entry(e)
                if r:
                    r[1]["ct_index"] = start + i
                    out.append(r)
            return out, True
        except Exception:
            if attempt < retries - 1:
                time.sleep(min(20, 2 * (attempt + 1)) + random.random())
    return [], False


def existing_moduli():
    if not os.path.exists(CORPUS):
        return set()
    data = open(CORPUS, "rb").read()
    return {data[i:i + 256] for i in range(0, len(data), 256)}


def fetch_corpus(log, start, entries, workers, slice_entries=100000):
    """Accumulates into the corpus cache (never truncates earlier runs)."""
    seen = existing_moduli()
    preexisting = len(seen)
    size = tree_size(log)
    spans = []
    left = entries
    while left > 0:
        n = min(slice_entries, left)
        if start is None:
            s = random.randrange(1_000_000, max(2_000_000, size - n - 1))
        else:
            s = start
            start += n
        spans.append((s, n))
        left -= n
    print(f"tree_size={size}, {len(spans)} slice(s): "
          + ", ".join(f"{s}+{n}" for s, n in spans[:8])
          + (" ..." if len(spans) > 8 else ""), flush=True)

    step = 256
    jobs = [(s, min(s + step - 1, s0 + n - 1))
            for s0, n in spans for s in range(s0, s0 + n, step)]
    random.shuffle(jobs)  # spread load over the slices instead of hammering one
    t0 = time.time()
    done = failed = 0
    with open(CORPUS, "ab") as fb, open(META, "a") as fm:
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            for res, ok in ex.map(lambda j: fetch_range(log, *j), jobs):
                done += 1
                failed += 0 if ok else 1
                for nb, meta in res:
                    if nb in seen:
                        continue
                    seen.add(nb)
                    fb.write(nb)
                    fm.write(json.dumps(meta) + "\n")
                if done % 100 == 0 or done == len(jobs):
                    print(f"  {done}/{len(jobs)} ranges ({failed} lost), "
                          f"+{len(seen)-preexisting} new, {len(seen)} total unique, "
                          f"{time.time()-t0:.0f}s", flush=True)
    print(f"corpus: {len(seen)} unique moduli (+{len(seen)-preexisting}), "
          f"{failed}/{len(jobs)} ranges lost, {time.time()-t0:.0f}s", flush=True)
    return len(seen)


def product_tree(vals):
    if len(vals) == 1:
        return vals[0]
    mid = len(vals) // 2
    return product_tree(vals[:mid]) * product_tree(vals[mid:])


def load_corpus():
    data = open(CORPUS, "rb").read()
    return [mpz(int.from_bytes(data[i:i + 256], "big"))
            for i in range(0, len(data), 256)]


def batch_gcd(tgts, corpus, chunk=4096, selftest=False):
    hits = []
    t0 = time.time()
    for off in range(0, len(corpus), chunk):
        part = corpus[off:off + chunk]
        P = product_tree(part)
        for n, info in tgts.items():
            g = gmpy2.gcd(P % n, n)
            if g != 1:
                # drill into this chunk to find the individual key(s)
                for j, m in enumerate(part):
                    gj = gmpy2.gcd(n, m)
                    if gj != 1 and gj != n:
                        hits.append({"target": sorted(info["labels"]),
                                     "target_bits": n.bit_length(),
                                     "shared_prime": str(gj),
                                     "corpus_record": off + j})
                        print(f"\n*** SHARED PRIME {sorted(info['labels'])} "
                              f"with corpus record {off+j}: {gj}\n", flush=True)
                    elif gj == n:
                        print(f"  corpus record {off+j} is the same key as {sorted(info['labels'])}")
        print(f"  chunk @{off}: {len(hits)} hits so far ({time.time()-t0:.0f}s)", flush=True)
    return hits


def selftest():
    print("[selftest] synthetic shared-prime control")
    p = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    q = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    r = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    target = p * q
    corpus = [mpz(gmpy2.next_prime(random.getrandbits(1024))) *
              mpz(gmpy2.next_prime(random.getrandbits(1024))) for _ in range(64)]
    corpus.insert(37, p * r)          # the planted shared-prime key
    tgts = {target: {"labels": {"synthetic-target"}, "e": 3}}
    hits = batch_gcd(tgts, corpus, chunk=32)
    ok = hits and hits[0]["shared_prime"] == str(p)
    print("selftest:", "PASS - planted shared prime recovered" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--log", default=LOG)
    ap.add_argument("--start", type=int, default=None)
    ap.add_argument("--entries", type=int, default=50000)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--corpus-only", action="store_true")
    ap.add_argument("--gcd-only", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not args.gcd_only:
        print(f"fetching {args.entries} CT entries from {args.log} "
              f"(start={'random slices' if args.start is None else args.start})", flush=True)
        fetch_corpus(args.log, args.start, args.entries, args.workers)
    if args.corpus_only:
        return 0

    tgts = targets()
    print(f"\ntargets: {len(tgts)} ASUS moduli")
    corpus = load_corpus()
    print(f"corpus : {len(corpus)} moduli")
    hits = batch_gcd(tgts, corpus)
    json.dump({"corpus_size": len(corpus), "targets": [sorted(v["labels"]) for v in tgts.values()],
               "hits": hits}, open(RESULTS, "w"), indent=2)
    print(f"\n{len(hits)} shared-prime hits. wrote {RESULTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
