#!/usr/bin/env python3
"""Positive/negative controls for work/key_audit.py.

A "not ROCA" verdict is only meaningful if the detector can actually flag a
ROCA-structured modulus, so build one the way the Infineon keygen did:

    M = primorial subset,  p = k*M + (65537**a mod M),  q likewise
    => n = p*q satisfies  n mod r in <65537> mod r  for every r | M

Also a Wiener control: a key with a deliberately tiny private exponent
must be recovered.
"""
import math
import random
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from key_audit import ROCA_PRIMES, roca_fingerprint, wiener

rng = random.SystemRandom()
M = math.prod(ROCA_PRIMES)
print(f"M = {M.bit_length()} bits ({len(ROCA_PRIMES)} primes)")


def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def roca_prime(bits):
    """p = k*M + 65537**a mod M, prime, ~bits long."""
    while True:
        a = rng.randrange(1, 1 << 32)
        r = pow(65537, a, M)
        if math.gcd(r, M) != 1:
            continue
        k = rng.getrandbits(max(8, bits - M.bit_length())) | 1
        p = k * M + r
        if p.bit_length() < bits - 2:
            continue
        if is_probable_prime(p):
            return p


def random_prime(bits):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(p):
            return p


fails = 0

print("\n[1] ROCA positive control (Infineon-style p, q)")
p, q = roca_prime(384), roca_prime(384)
n = p * q
hits = roca_fingerprint(n)
print(f"    {n.bit_length()}-bit ROCA-style modulus: {len(hits)}/{len(ROCA_PRIMES)} residues")
if len(hits) != len(ROCA_PRIMES):
    print("    FAIL - detector missed a ROCA-structured modulus")
    fails += 1
else:
    print("    PASS - flagged as ROCA")

print("\n[2] ROCA negative control (ordinary random primes)")
p, q = random_prime(1024), random_prime(1024)
n = p * q
hits = roca_fingerprint(n)
print(f"    {n.bit_length()}-bit random modulus: {len(hits)}/{len(ROCA_PRIMES)} residues")
if len(hits) == len(ROCA_PRIMES):
    print("    FAIL - false positive")
    fails += 1
else:
    print("    PASS - not flagged (partial residue matches are expected and normal)")

print("\n[3] Wiener positive control (tiny private exponent)")
while True:
    p, q = random_prime(512), random_prime(512)
    n = p * q
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    d = rng.getrandbits(100) | 1
    if math.gcd(d, lam) != 1:
        continue
    e = pow(d, -1, lam)
    if e < n:
        break
got = wiener(e, n)
print(f"    d = {d}")
print(f"    recovered = {got}")
if got != d:
    print("    FAIL - Wiener did not recover a tiny d")
    fails += 1
else:
    print("    PASS - small private exponent recovered")

print("\n" + ("ALL CONTROLS PASSED" if not fails else f"{fails} CONTROL(S) FAILED"))
sys.exit(1 if fails else 0)
