#!/usr/bin/env python3
"""Deterministic malformed-package suite against shipped AArch64 instructions."""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
from pathlib import Path

from unicorn_verify import ENTRY, VERIFY_END, Harness, minimal_pkcs7, package


def raw_with_footer(length: int, sigstart: int, comment: int, marker: bytes = b"\xff\xff") -> bytes:
    if length < 6:
        return bytes(length)
    out = bytearray(b"A" * length)
    out[-6:] = struct.pack("<H", sigstart) + marker + struct.pack("<H", comment)
    return bytes(out)


def wrapped(sig: bytes, prefix: int = 0, marker: bytes = b"\xff\xff") -> bytes:
    start = len(sig) + 6
    comment = start + prefix
    return package(28 + len(sig) + prefix, start, comment, sig, marker)


def ops(result: dict) -> list[str]:
    return [x["op"] for x in result["calls"]]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("recovery", type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--random-cases", type=int, default=192)
    args = ap.parse_args()
    valid = minimal_pkcs7()
    cases: list[dict] = []

    def add(name: str, content: bytes, stage: str, **kw) -> None:
        cases.append({"name": name, "content": content, "stage": stage, **kw})

    for n in range(6):
        add(f"size_{n}", bytes(n), "length")
    for marker in (b"\x00\x00", b"\xff\x00", b"\x00\xff"):
        add(f"bad_footer_{marker.hex()}", wrapped(valid, marker=marker), "footer")
    add("six_valid_marker_no_eocd", raw_with_footer(6, 7, 7), "layout")
    for start in range(7):
        add(f"signature_start_{start}", raw_with_footer(64, start, max(7, start)), "layout")
    add("signature_start_exceeds_comment", raw_with_footer(64, 9, 8), "layout")
    add("comment_larger_than_file", raw_with_footer(28, 7, 8), "layout")
    add("max_comment_bad_der", wrapped(b"X", prefix=65535 - 7), "der")
    add("max_comment_with_empty_signed_region", raw_with_footer(65557, 7, 65535), "layout")
    add("valid_der_mock_reject", wrapped(valid), "crypto")
    add("valid_der_plus_outer_trailing_mock_reject", wrapped(valid + b"TRAILING"), "crypto")
    add("empty_octet_signature", wrapped(minimal_pkcs7(b"")), "der")

    # Every truncation of the accepted ASN.1 shape must fail closed before the crypto mock.
    # The empty signature is instead rejected by the earlier six-byte-footer boundary.
    add("der_prefix_0", wrapped(b""), "layout")
    for n in range(1, len(valid)):
        add(f"der_prefix_{n}", wrapped(valid[:n]), "der")
    # Every single-byte zeroing mutation in the valid shape; coupled mutations can remain
    # structurally valid, but none may make the independent RSA failure stub accept.
    for i in range(len(valid)):
        mutant = bytearray(valid)
        mutant[i] = 0
        expect = "crypto_or_der"
        add(f"der_zero_byte_{i}", wrapped(bytes(mutant)), expect)
    # Indefinite, oversized, non-minimal and multi-octet length boundaries.
    add("der_outer_indefinite", wrapped(b"\x30\x80" + valid[2:]), "der")
    add("der_outer_8_octet_length", wrapped(b"\x30\x88" + b"\x7f" * 8 + valid[2:]), "der")
    add("der_outer_7_octet_length", wrapped(b"\x30\x87" + b"\x00" * 6 + bytes([len(valid) - 2]) + valid[2:]), "crypto_or_der")
    long_len = bytes([0x81, len(valid) - 2])
    add("der_outer_nonminimal_long_length", wrapped(bytes([0x30]) + long_len + valid[2:]), "crypto_or_der")
    for blob in (b"\x30", b"\x30\x81", b"\x30\x82\x00", b"\xa0\x84\xff\xff\xff\xff",
                 b"\x31\x84\x7f\xff\xff\xff", b"\x04\x00"):
        add(f"der_directed_{blob.hex()}", wrapped(blob), "der")

    # EOCD duplicates at first legal scanner position, comment prefix, signature, and near end.
    for where in ("first", "comment", "signature", "tail"):
        sig = bytearray(valid)
        prefix_len = 64
        data = bytearray(wrapped(bytes(sig), prefix=prefix_len))
        eocd = len(data) - (22 + len(sig) + 6 + prefix_len)
        positions = {
            "first": eocd + 4,
            "comment": eocd + 22,
            "signature": len(data) - 6 - len(sig),
            "tail": len(data) - 10,
        }
        data[positions[where]:positions[where] + 4] = b"PK\x05\x06"
        add(f"duplicate_eocd_{where}", bytes(data), "layout")

    # Footer/EOCD short reads and failures have separate oracles.
    add("footer_read_failure", wrapped(valid), "footer", fail_reads={len(wrapped(valid)) - 6})
    add("footer_short_read", wrapped(valid), "footer", short_reads={len(wrapped(valid)) - 6: 5})
    add("eocd_read_failure", wrapped(valid), "layout", fail_reads={0})
    add("eocd_short_read", wrapped(valid), "layout", short_reads={0: 21})
    add("declared_one_larger", wrapped(valid), "footer", declared_size=len(wrapped(valid)) + 1)
    add("declared_one_smaller", wrapped(valid), "footer", declared_size=len(wrapped(valid)) - 1)
    # The shipped verify_file does not consume UpdateHashAtOffset's bool result.
    # These cases check explicit continuation plus final RSA rejection, not acceptance.
    add("hash_update_failure_still_mock_reject", wrapped(valid), "crypto", fail_updates={0})
    add("no_trusted_keys", wrapped(valid), "no_keys", key=False)

    # 16 MiB update chunk edges. Actual bytes are generated, never retained as deliverables.
    mib = 1 << 24
    for delta in (-1, 0, 1):
        signed = mib + delta
        # signed_len includes the 20 EOCD bytes preceding its comment-length field.
        add(f"sha_chunk_signed_{signed}", package(signed - 20 + 28 + len(valid), len(valid) + 6,
                                                len(valid) + 6, valid), "crypto")
    add("sha_chunk_second_update_failure_still_mock_reject",
        package(mib + 1 - 20 + 28 + len(valid), len(valid) + 6, len(valid) + 6, valid),
        "crypto", fail_updates={mib})

    # DER-confined deterministic random mutations ensure deep parser coverage rather than a
    # random-byte stream that nearly always stops at the footer.
    rng = random.Random(0x5A463130)
    for i in range(args.random_cases):
        blob = bytearray(valid)
        for _ in range(1 + rng.randrange(5)):
            action = rng.randrange(4)
            if action == 0 and blob:
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            elif action == 1 and blob:
                del blob[rng.randrange(len(blob)):rng.randrange(len(blob)) + 1]
            elif action == 2:
                blob.insert(rng.randrange(len(blob) + 1), rng.randrange(256))
            elif blob:
                at = rng.randrange(len(blob))
                blob[at:at] = bytes(rng.randrange(256) for _ in range(rng.randrange(8)))
        add(f"deterministic_der_fuzz_{i:03d}", wrapped(bytes(blob)), "crypto_or_der")

    results = []
    coverage: set[int] = set()
    failures = []
    for case in cases:
        kwargs = {k: case[k] for k in ("declared_size", "fail_reads", "short_reads", "fail_updates", "key")
                  if k in case}
        h = Harness(args.recovery, case["content"], **kwargs)
        result = h.run()
        coverage.update(h.pcs)
        content = case["content"]
        operations = ops(result)
        saw_rsa = "RSA_verify" in operations
        saw_update = "update" in operations
        stage = case["stage"]
        updates = [c for c in result["calls"] if c["op"] == "update"]
        expected_hash = hashlib.sha256()
        for call in updates:
            if call["result"] == "ok_return_ignored_by_verify_file":
                start, count = call["offset"], call["count"]
                expected_hash.update(content[start:start + count])
        expected_callbacks = [] if case.get("key") is False else ["sha256"]
        hash_oracle = all(c["callbacks"] == expected_callbacks for c in updates)
        for call in result["calls"]:
            if call["op"] in ("RSA_verify", "ECDSA_verify"):
                hash_oracle &= call["hash_hex"] == expected_hash.hexdigest()
        ok = result["return"] == 1 and result["error"] is None and hash_oracle
        if stage == "length":
            ok &= operations == ["progress", "size"]
        elif stage == "footer":
            ok &= not saw_update and not saw_rsa
        elif stage == "layout":
            ok &= not saw_update and not saw_rsa
        elif stage == "der":
            ok &= saw_update and not saw_rsa
        elif stage == "crypto":
            ok &= saw_update and saw_rsa
        elif stage == "crypto_or_der":
            ok &= saw_update
        elif stage == "no_keys":
            ok &= saw_update and not saw_rsa
            ok &= any(c["op"] == "update" and c["callback_count"] == 0 for c in result["calls"])
        else:
            raise AssertionError(stage)
        record = {
            "name": case["name"],
            "expected_stage": stage,
            "actual_size": len(content),
            "declared_size": case.get("declared_size", len(content)),
            "content_sha256": hashlib.sha256(content).hexdigest(),
            "return": result["return"],
            "error": result["error"],
            "instructions": result["instructions"],
            "allocation_bytes": result["allocation_bytes"],
            "calls": result["calls"],
            "hash_oracle_pass": bool(hash_oracle),
            "oracle_pass": bool(ok),
        }
        results.append(record)
        if not ok:
            failures.append(record["name"])
        # Do not retain large generated package objects between runs.

    verify_pcs = sorted(x for x in coverage if ENTRY <= x < VERIFY_END)
    update_counts = [sum(1 for c in r["calls"] if c["op"] == "update") for r in results]
    def update_failure_case(result_prefix: str, require_crypto: bool = False) -> int:
        return sum(
            any(c["op"] == "update" and c["result"].startswith(result_prefix)
                for c in r["calls"])
            and (not require_crypto or
                 any(c["op"] in ("RSA_verify", "ECDSA_verify") for c in r["calls"]))
            for r in results)

    injected_update_failures = update_failure_case("injected_failure")
    natural_update_failures = update_failure_case("out_of_bounds_failure")
    continued_after_injected_update = update_failure_case("injected_failure", True)
    continued_after_natural_update = update_failure_case("out_of_bounds_failure", True)
    hash_chunks = {r["name"]: [c["count"] for c in r["calls"] if c["op"] == "update"]
                   for r in results if r["name"].startswith("sha_chunk_signed_")}
    assert hash_chunks == {
        f"sha_chunk_signed_{(1 << 24) - 1}": [(1 << 24) - 1],
        f"sha_chunk_signed_{1 << 24}": [1 << 24],
        f"sha_chunk_signed_{(1 << 24) + 1}": [1 << 24, 1],
    }, hash_chunks
    output = {
        "schema": 1,
        "evidence_type": "shipped AArch64 verify_file/ASN.1 instructions under Unicorn; imported crypto always rejects",
        "mock_boundary": {
            "package_interface": "host memory with explicit short/failure injection; UpdateHashAtOffset bool checked in observations",
            "crypto": "SHA implementations modeled with Python hashlib over delivered mock-read bytes; RSA/ECDSA always return 0",
            "limitations": "no installer, kernel FUSE, USB transport, real private key, cryptographic acceptance, or device execution",
        },
        "directed_der_seed": "0x5A463130",
        "artifact_sha256": hashlib.sha256(args.recovery.read_bytes()).hexdigest(),
        "entry_elf_va": hex(ENTRY),
        "ghidra_va": hex(ENTRY + 0x100000),
        "totals": {
            "cases": len(results),
            "oracle_pass": sum(bool(r["oracle_pass"]) for r in results),
            "oracle_fail": len(failures),
            "unexpected_emulation_errors": sum(r["error"] is not None for r in results),
            "digest_oracle_pass": sum(r["hash_oracle_pass"] for r in results),
            "verify_return_failure": sum(r["return"] == 1 for r in results),
            "verify_return_success": sum(r["return"] == 0 for r in results),
            "reached_mock_rsa": sum(any(c["op"] == "RSA_verify" for c in r["calls"]) for r in results),
            "read_short_or_failure_injections": sum(any(c["op"] == "read" and c.get("result", "").startswith("injected_") for c in r["calls"]) for r in results),
            "update_failure_injections": injected_update_failures,
            "natural_out_of_bounds_update_failures": natural_update_failures,
            "continued_to_crypto_after_injected_update_failure": continued_after_injected_update,
            "continued_to_crypto_after_natural_out_of_bounds_update_failure": continued_after_natural_update,
            "max_update_calls_in_single_case": max(update_counts, default=0),
        },
        "coverage": {
            "unique_pcs_all_loaded_code": len(coverage),
            "verify_file_instruction_addresses_hit": len(verify_pcs),
            "verify_file_instruction_addresses_static_total": (0x2CFC6C - 0x2CED5C) // 4,
            "note": "address coverage, not full CFG/path coverage; logging and crypto implementations are mocked",
            "verify_file_pcs": [hex(x) for x in verify_pcs],
        },
        "oracle_failures": failures,
        "results": results,
    }
    args.output.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    print(json.dumps(output["totals"], sort_keys=True))
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
