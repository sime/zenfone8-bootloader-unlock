#!/usr/bin/env python3
"""Batch gcd of the ASUS unlock-circuit RSA moduli against a large public
corpus harvested from Certificate Transparency logs.

Why: a broken RNG sometimes makes two unrelated keys share one prime. For
any two such keys gcd(n1, n2) = that prime, so a single gcd per target per
chunk recovers the private key instantly. This is the large-corpus version
of the shared-factor check in work/key_audit.py.

Corpus source: CT log get-entries (RFC 6962), across multiple operators.
  - x509_entry (type 0): leaf DER sits in leaf_input at offset 15
    (MerkleTreeLeaf: version(1) leaf_type(1) timestamp(8) entry_type(2)
    ASN.1Cert(3-byte len + DER)).
  - precert_entry (type 1): the full precertificate DER is the first
    3-byte-length-prefixed item of extra_data (PrecertChainEntry).
  Parsing both increases the yield versus leaves only.
Only 2048-bit RSA moduli are kept, matching the targets and assuming
conventional balanced RSA-2048 generation. Other sizes are omitted; an
exotic unbalanced cross-size shared-prime match is outside this audit.

CT servers return variable-length get-entries responses. fetch_range keeps
requesting from the first unconsumed index, so short responses do not leave
holes. Unresolved spans after the serial retry pass are reported explicitly.

Internet-scan corpora (Rapid7 Sonar, Censys) are account-gated as of
2026-11-30; CT needs no credentials.

  python3 work/batch_gcd.py --selftest
  python3 work/batch_gcd.py --entries 2000000                 # auto: 6 biggest logs
  python3 work/batch_gcd.py --entries 500000 --logs 3 --per-log 2
  python3 work/batch_gcd.py --gcd-only                        # re-test the cache

Corpus cache lives outside the repo (opencode temp dir) and ACCUMULATES
across runs. Results: work/batch_gcd_results.json
"""
import argparse
import base64
import collections
import concurrent.futures as cf
import json
import os
import random
import sys
import threading
import time
import urllib.error
import urllib.request

import gmpy2
from gmpy2 import mpz
from cryptography import x509

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import key_audit

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
TMP = "/private/var/folders/c6/gyqrgq092qgc8jh_nfjh2k8h0000gr/T/opencode"
CORPUS = os.path.join(TMP, "ct_moduli.bin")       # fixed 256-byte records
META = os.path.join(TMP, "ct_moduli_meta.jsonl")  # one json per record
RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "batch_gcd_results.json")


# ------------------------------------------------------------------ targets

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
            nums = c.public_key().public_numbers()
            n = mpz(nums.n)
            out.setdefault(n, {"labels": set(), "e": nums.e})
            out[n]["labels"].add(f"{os.path.basename(img)}@0x{off:x}")
    return out


# ------------------------------------------------------------------ CT I/O

def get(url, timeout=45):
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


def usable_logs():
    """(description, url, tree_size) for every readable log, biggest first."""
    d = json.loads(get(LOG_LIST_URL))
    urls = []
    for op in d["operators"]:
        for log in op["logs"]:
            state = next(iter(log.get("state", {})), None)
            if state in ("usable", "qualified", "readonly"):
                urls.append((log.get("description") or log["url"],
                             log["url"].rstrip("/")))
    out = []
    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(tree_size, u): (name, u) for name, u in urls}
        for f in cf.as_completed(futs):
            name, u = futs[f]
            try:
                out.append((name, u, f.result()))
            except Exception as e:
                print(f"  skip {u}: {type(e).__name__}", flush=True)
    out.sort(key=lambda t: -t[2])
    return out


def parse_entry(entry):
    """(modulus_bytes, meta) for a 2048-bit RSA leaf/precert, else None."""
    try:
        li = base64.b64decode(entry["leaf_input"])
        et = int.from_bytes(li[10:12], "big")
        if et == 0:
            ln = int.from_bytes(li[12:15], "big")
            der = li[15:15 + ln]
        elif et == 1:
            xd = base64.b64decode(entry["extra_data"])
            ln = int.from_bytes(xd[0:3], "big")
            der = xd[3:3 + ln]
        else:
            return None
        if len(der) != ln:
            return None
        c = x509.load_der_x509_certificate(der)
        n = c.public_key().public_numbers().n
    except Exception:
        return None
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(nb) != 256:
        return None
    return nb, {"subject": c.subject.rfc4514_string()[:160],
                "issuer": c.issuer.rfc4514_string()[:120],
                "not_before": str(c.not_valid_before_utc),
                "entry_type": et}


def fetch_range(log, start, end, retries=4):
    """Fetch EVERY entry in [start, end], despite variable server caps.

    A get-entries response may contain fewer entries than requested, and the
    limit can vary between responses (it is not a fixed per-log cap). Advance
    by the number actually returned and repeat until the span is covered.
    Returns (items, ok, n_entries, error); failed spans are all-or-nothing so
    successful entry counts never silently include holes or retry duplicates.
    """
    out = []
    cursor = start
    err = None
    while cursor <= end:
        url = f"{log}/ct/v1/get-entries?start={cursor}&end={end}"
        for attempt in range(retries):
            try:
                d = json.loads(get(url))
                entries = d.get("entries", [])
                if not entries or len(entries) > end - cursor + 1:
                    raise ValueError("invalid get-entries response length")
                for i, e in enumerate(entries):
                    r = parse_entry(e)
                    if r:
                        r[1]["ct_index"] = cursor + i
                        r[1]["log"] = log
                        out.append(r)
                cursor += len(entries)
                break
            except urllib.error.HTTPError as e:
                err = f"HTTP {e.code}"
                if e.code == 404:  # beyond this log's tree: no point retrying
                    return [], False, 0, err
                retry_after = e.headers.get("Retry-After") if e.headers else None
                time.sleep(float(retry_after) if retry_after else
                           min(30, 3 * (attempt + 1)) + random.random() * 2)
            except Exception as e:
                err = type(e).__name__
                time.sleep(min(30, 3 * (attempt + 1)) + random.random() * 2)
        else:
            return [], False, 0, err
    return out, True, end - start + 1, None


def existing_moduli():
    if not os.path.exists(CORPUS):
        return set()
    data = open(CORPUS, "rb").read()
    return {data[i:i + 256] for i in range(0, len(data), 256)}


def fetch_corpus(logs, entries, workers, per_log, slice_entries):
    """logs: [(name, url, tree_size)]. Accumulates into the cache.

    Jobs request spans of at most 256 entries. fetch_range paginates within
    each span, because CT response limits vary even within one log. --entries
    is the approximate number of distinct log indices to cover; successful
    entry counts are exact, and unresolved spans are reported explicitly.
    """
    seen = existing_moduli()
    preexisting = len(seen)
    per = max(256, entries // len(logs))
    jobs = []
    for name, url, size in logs:
        n_jobs = max(1, (per + 255) // 256)
        n_slices = max(1, (per + slice_entries - 1) // slice_entries)
        jobs_per_slice = max(1, (n_jobs + n_slices - 1) // n_slices)
        for _ in range(n_slices):
            span = jobs_per_slice * 256
            hi = max(span + 2, size - span - 1)
            s = random.randrange(1000, hi)
            for j in range(jobs_per_slice):
                st = s + j * 256
                jobs.append((url, st, min(st + 255, size - 1)))
        print(f"  {name:28s} {n_jobs} span(s), ~{per} entries, "
              f"{n_slices} slice(s)", flush=True)
    random.shuffle(jobs)

    sems = {url: threading.Semaphore(per_log) for _, url, _ in logs}
    stats = collections.defaultdict(lambda: {"new": 0, "lost": 0, "done": 0,
                                             "entries": 0, "unresolved": 0,
                                             "errors": collections.Counter()})
    t0 = time.time()

    def run(job):
        url, s, e = job
        with sems[url]:
            return job, fetch_range(url, s, e)

    def drain(job_list, fb, fm, label):
        lost = []
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            for job, (res, ok, nent, err) in ex.map(run, job_list):
                url = job[0]
                st = stats[url]
                st["done"] += 1
                st["entries"] += nent
                if not ok:
                    st["lost"] += 1
                    st["errors"][err] += 1
                    lost.append(job)
                for nb, meta in res:
                    if nb in seen:
                        continue
                    seen.add(nb)
                    st["new"] += 1
                    fb.write(nb)
                    fm.write(json.dumps(meta) + "\n")
                total = sum(s["done"] for s in stats.values())
                if total % 200 == 0:
                    print(f"  [{label}] {total} ranges, +{len(seen)-preexisting} new, "
                          f"{sum(s['lost'] for s in stats.values())} lost, "
                          f"{time.time()-t0:.0f}s", flush=True)
        return lost

    with open(CORPUS, "ab") as fb, open(META, "a") as fm:
        lost = drain(jobs, fb, fm, "pass1")
        if lost:
            print(f"  retry pass for {len(lost)} lost ranges (serialised per log)",
                  flush=True)
            for url in sems:
                sems[url] = threading.Semaphore(1)
            lost2 = drain(lost, fb, fm, "pass2")
            for url, _, _ in lost2:
                stats[url]["unresolved"] += 1
            print(f"  still lost after retry: {len(lost2)}", flush=True)

    print(f"\ncorpus: {len(seen)} unique moduli (+{len(seen)-preexisting}), "
          f"{time.time()-t0:.0f}s", flush=True)
    for name, url, _ in logs:
        st = stats[url]
        print(f"  {name:28s} +{st['new']:7d} new, {st['entries']:9d} entries, "
              f"{st['unresolved']:3d} unresolved spans, "
              f"{st['lost']:5d}/{st['done']:5d} failed attempts "
              f"{dict(st['errors'])}", flush=True)
    return len(seen)


# ------------------------------------------------------------------ batch gcd

def product_tree(vals):
    if len(vals) == 1:
        return vals[0]
    mid = len(vals) // 2
    return product_tree(vals[:mid]) * product_tree(vals[mid:])


def load_corpus():
    data = open(CORPUS, "rb").read()
    return [mpz(int.from_bytes(data[i:i + 256], "big"))
            for i in range(0, len(data), 256)]


def batch_gcd(tgts, corpus, chunk=4096):
    hits = []
    t0 = time.time()
    for off in range(0, len(corpus), chunk):
        part = corpus[off:off + chunk]
        P = product_tree(part)
        for n, info in tgts.items():
            g = gmpy2.gcd(P % n, n)
            if g != 1:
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
                        print(f"  corpus record {off+j} is the same key as "
                              f"{sorted(info['labels'])}")
        print(f"  chunk @{off}: {len(hits)} hits ({time.time()-t0:.0f}s)", flush=True)
    return hits


def selftest_fetch():
    """A variable-size fake server must not make fetch_range skip entries."""
    import urllib.parse
    original_get, original_parse = get, parse_entry
    calls = []
    widths = [1, 7, 2, 31, 4, 128]
    try:
        def fake_get(url, timeout=45):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            start, end = int(q["start"][0]), int(q["end"][0])
            n = min(widths[len(calls) % len(widths)], end - start + 1)
            calls.append((start, end, n))
            return json.dumps({"entries": [{}] * n})

        globals()["get"] = fake_get
        globals()["parse_entry"] = lambda entry: None
        _, ok, n_entries, err = fetch_range("https://fake", 100, 199, retries=1)
        cursor = 100
        contiguous = True
        for start, _, n in calls:
            contiguous &= start == cursor
            cursor += n
        passed = ok and n_entries == 100 and contiguous and cursor == 200
        print("fetch selftest:", "PASS - variable caps leave no holes" if passed
              else f"FAIL - ok={ok} entries={n_entries} calls={calls} err={err}")
        return passed
    finally:
        globals()["get"] = original_get
        globals()["parse_entry"] = original_parse


def selftest():
    print("[selftest] synthetic shared-prime control")
    p = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    q = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    r = mpz(gmpy2.next_prime(random.getrandbits(1024) | (1 << 1023)))
    target = p * q
    corpus = [mpz(gmpy2.next_prime(random.getrandbits(1024))) *
              mpz(gmpy2.next_prime(random.getrandbits(1024))) for _ in range(64)]
    corpus.insert(37, p * r)
    tgts = {target: {"labels": {"synthetic-target"}, "e": 3}}
    hits = batch_gcd(tgts, corpus, chunk=32)
    ok = hits and hits[0]["shared_prime"] == str(p)
    print("gcd selftest:", "PASS - planted shared prime recovered" if ok else "FAIL")
    fetch_ok = selftest_fetch()
    return 0 if ok and fetch_ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--log", help="single explicit CT log base URL")
    ap.add_argument("--logs", type=int, default=6, help="auto-select N biggest logs")
    ap.add_argument("--entries", type=int, default=2000000)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--per-log", type=int, default=3)
    ap.add_argument("--slice-entries", type=int, default=100000)
    ap.add_argument("--corpus-only", action="store_true")
    ap.add_argument("--gcd-only", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if not args.gcd_only:
        if args.log:
            logs = [(args.log, args.log.rstrip("/"), tree_size(args.log.rstrip("/")))]
        else:
            print("probing usable CT logs...", flush=True)
            logs = usable_logs()[:args.logs]
        for name, url, size in logs:
            print(f"  {name:28s} {url:52s} tree={size}", flush=True)
        fetch_corpus(logs, args.entries, args.workers, args.per_log,
                     args.slice_entries)
    if args.corpus_only:
        return 0

    tgts = targets()
    print(f"\ntargets: {len(tgts)} ASUS moduli")
    corpus = load_corpus()
    print(f"corpus : {len(corpus)} moduli")
    hits = batch_gcd(tgts, corpus)
    json.dump({"corpus_size": len(corpus),
               "targets": [sorted(v["labels"]) for v in tgts.values()],
               "hits": hits}, open(RESULTS, "w"), indent=2)
    print(f"\n{len(hits)} shared-prime hits. wrote {RESULTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
