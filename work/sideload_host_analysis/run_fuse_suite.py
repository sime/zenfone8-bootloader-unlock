#!/usr/bin/env python3
"""Deterministic sideload/FUSE suite over selected shipped AArch64 slices."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import capstone
import unicorn

from unicorn_fuse import (
    AdbProviderHarness, EXPECTED, FETCH_BLOCK, FetchHarness, InitHarness,
    ADB_PROVIDER, ADB_READ_EXACT, HANDLE_READ, RUN_GATE,
)

BS = 4096


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("libfusesideload", type=Path)
    ap.add_argument("minadbd", type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()

    groups = {"initialization": [], "fetch_block": [], "handle_read": [], "adb_provider": []}
    coverage = {name: set() for name in
                ("initialization", "fetch_block", "handle_read", "adb_provider", "adb_read_exact")}
    failures = []

    def record(group: str, name: str, result: dict, checks: dict[str, bool],
               pcs: set[int], also_cover: tuple[str, ...] = ()) -> None:
        passed = all(checks.values())
        record = {"name": name, "oracle_pass": passed, "checks": checks, "result": result}
        groups[group].append(record)
        if not passed:
            failures.append(f"{group}/{name}")
        coverage[group].update(pcs)
        for other in also_cover:
            coverage[other].update(pcs)
        if group == "adb_provider":
            coverage["adb_read_exact"].update(pcs)

    def basic(result: dict) -> dict[str, bool]:
        return {"no_emulation_error": result["error"] is None}

    # run_fuse_sideload stops at a named post-gate/basic-block address. w0 is not
    # presented as a function return. The hash-vector append and umount are mocks.
    init_specs = [
        ("block_4095_rejected", BS, BS - 1, "block_size_too_small"),
        ("block_4096_accepted", 0, BS, "post_count_gate"),
        ("block_4194304_accepted", 0, 1 << 22, "post_count_gate"),
        ("block_4194305_rejected", BS, (1 << 22) + 1, "block_size_too_large"),
        ("empty_file_direct_library_input", 0, BS, "post_count_gate"),
        ("one_byte_file", 1, BS, "post_count_gate"),
        ("one_exact_block", BS, BS, "post_count_gate"),
        ("one_byte_over_block", BS + 1, BS, "post_count_gate"),
        ("max_262144_blocks", 0x40000 * BS, BS, "post_count_gate"),
        ("too_many_262145_blocks", 0x40001 * BS, BS, "too_many_blocks"),
        ("quotient_2pow32_wraps_to_zero", (1 << 32) * BS, BS, "post_count_gate"),
        ("quotient_2pow32_plus_1_wraps_to_one", ((1 << 32) + 1) * BS, BS, "post_count_gate"),
        ("wrapped_262145_still_rejected", ((1 << 32) + 0x40001) * BS, BS, "too_many_blocks"),
    ]
    for name, file_size, block_size, expected_outcome in init_specs:
        h = InitHarness(args.libfusesideload, file_size, block_size)
        r = h.run()
        narrowed = r["quotient_narrowed_32"]
        checks = basic(r)
        checks.update({
            "expected_gate": r["outcome"] == expected_outcome,
            "only_mocked_init_operations": all(c["op"] in ("umount2_mock", "hash_vector_append_mock")
                                                  for c in r["calls"]),
        })
        if expected_outcome not in ("block_size_too_small", "block_size_too_large"):
            checks["stored_count_is_low_32_bits"] = r["observed_file_blocks"] == narrowed
        if name == "max_262144_blocks":
            checks["complete_hash_allocation"] = r["hash_allocations"] == [
                {"count": 0x40000, "bytes": 0x40000 * 32}]
        if name == "quotient_2pow32_wraps_to_zero":
            checks.update({
                "large_positive_minadbd_sized_input": 0 < file_size < (1 << 63),
                "zero_blocks_no_hash_allocation": r["observed_file_blocks"] == 0 and
                                                   r["hash_allocations"] == [],
                "reached_past_count_gate_without_vectors": r["outcome"] == "post_count_gate",
            })
        if name == "quotient_2pow32_plus_1_wraps_to_one":
            checks["one_hash_entry_only"] = r["hash_allocations"] == [{"count": 1, "bytes": 32}]
        record("initialization", name, r, checks, h.pcs)

    zero32 = bytes(32)
    a5_digest = hashlib.sha256(b"\xa5" * BS).hexdigest()
    a_digest = hashlib.sha256(b"A" * BS).digest()
    b_digest = hashlib.sha256(b"B" * BS).digest()

    def fetch_case(group: str, name: str, file_size: int, file_blocks: int, block: int,
                   events: list[dict], checks_fn, saved_hashes=None, curr=0xFFFFFFFF) -> None:
        h = FetchHarness(args.libfusesideload, file_size, BS, file_blocks, events,
                         saved_hashes=saved_hashes, initial_curr_block=curr)
        r = h.fetch(block)
        checks = basic(r)
        checks["buffer_guards_intact"] = r["guards_intact"]
        checks.update(checks_fn(r))
        record(group, name, r, checks, h.pcs)

    fetch_case("fetch_block", "first_full_block", BS, 1, 0, [{"data": b"A" * BS}],
               lambda r: {
                   "success": r["signed_w0"] == 0,
                   "provider_before_single_hash": [c["op"] for c in r["calls"]] ==
                                                   ["provider_read", "SHA256_mock"],
                   "full_block_hashed": r["sha_calls"] == [{"length": BS, "sha256": a_digest.hex()}],
                   "hash_saved": r["hashes"] == [a_digest.hex()],
                   "current_block_updated": r["curr_block"] == 0,
               })
    fetch_case("fetch_block", "cached_block_no_provider_or_hash", BS, 1, 0, [],
               lambda r: {
                   "success": r["signed_w0"] == 0,
                   "no_calls": r["calls"] == [] and r["sha_calls"] == [],
                   "data_unchanged": r["block_data_sha256"] == a5_digest,
                   "current_block_unchanged": r["curr_block"] == 0,
               }, saved_hashes=[a_digest], curr=0)

    fetch_case("fetch_block", "out_of_range_zero_fill", BS, 1, 1, [],
               lambda r: {
                   "success": r["signed_w0"] == 0,
                   "no_provider_or_hash": r["calls"] == [] and r["sha_calls"] == [],
                   "all_zero_data": r["block_data_hex"] == bytes(BS).hex(),
                   "out_of_range_current_block": r["curr_block"] == 1,
                   "stored_hash_untouched": r["hashes"] == [zero32.hex()],
               })
    partial = b"B" * 904
    partial_padded = partial + bytes(BS - 904)
    partial_digest = hashlib.sha256(partial_padded).hexdigest()
    fetch_case("fetch_block", "last_partial_block_zero_padded", 5000, 2, 1,
               [{"data": partial}],
               lambda r: {
                   "success": r["signed_w0"] == 0,
                   "short_host_request": r["calls"][0]["block"] == 1 and
                                          r["calls"][0]["count"] == 904,
                   "padding_precedes_hash": r["sha_calls"] == [
                       {"length": BS, "sha256": partial_digest}],
                   "exact_padded_buffer": r["block_data_hex"] == partial_padded.hex(),
                   "padded_hash_saved": r["hashes"][1] == partial_digest,
               })
    fetch_case("fetch_block", "provider_failure_no_hash_or_commit", BS, 1, 0,
               [{"data": b"PARTIAL", "ok": False, "reason": "short_read_then_eof"}],
               lambda r: {
                   "io_error": r["signed_w0"] == -5,
                   "one_provider_no_hash": [c["op"] for c in r["calls"]] == ["provider_read"],
                   "no_sha_calls": r["sha_calls"] == [],
                   "current_block_not_committed": r["curr_block"] == 0xFFFFFFFF,
                   "saved_hash_untouched": r["hashes"] == [zero32.hex()],
               })
    fetch_case("fetch_block", "repeat_same_bytes_hash_consistent", BS, 2, 0,
               [{"data": b"A" * BS}],
               lambda r: {
                   "success": r["signed_w0"] == 0,
                   "one_hash": len(r["sha_calls"]) == 1,
                   "saved_hash_unchanged": r["hashes"][0] == a_digest.hex(),
                   "current_block_updated": r["curr_block"] == 0,
               }, saved_hashes=[a_digest, zero32], curr=1)
    fetch_case("fetch_block", "repeat_changed_bytes_rejected", BS, 2, 0,
               [{"data": b"B" * BS}],
               lambda r: {
                   "io_error": r["signed_w0"] == -5,
                   "changed_data_hashed": r["sha_calls"] == [
                       {"length": BS, "sha256": b_digest.hex()}],
                   "original_hash_preserved": r["hashes"][0] == a_digest.hex(),
                   "cache_invalidated": r["curr_block"] == 0xFFFFFFFF,
               }, saved_hashes=[a_digest, zero32], curr=1)

    def read_case(name: str, file_size: int, file_blocks: int, offset: int, size: int,
                  events: list[dict], checks_fn, saved_hashes=None) -> None:
        h = FetchHarness(args.libfusesideload, file_size, BS, file_blocks, events,
                         saved_hashes=saved_hashes)
        r = h.read(offset, size)
        checks = basic(r)
        checks["buffer_guards_intact"] = r["guards_intact"]
        checks.update(checks_fn(r))
        record("handle_read", name, r, checks, h.pcs, also_cover=("fetch_block",))

    def payload(r: dict) -> bytes:
        if not r["response"] or r["response"]["kind"] != "writev_success_reply":
            return b""
        return bytes.fromhex("".join(v["data_hex"] for v in r["response"]["vectors"][1:]))

    def success_reply(r: dict, size: int) -> bool:
        response = r["response"]
        return (response is not None and response["kind"] == "writev_success_reply" and
                response["length"] == 16 + size and response["error"] == 0 and
                response["unique"] == 0x5A46)

    read_case("within_one_block_exact_range", 2 * BS, 2, 100, 200,
              [{"data": b"A" * BS}],
              lambda r: {
                  "success_header_and_size": success_reply(r, 200),
                  "two_vectors": len(r["response"]["vectors"]) == 2,
                  "requested_payload": payload(r) == b"A" * 200,
                  "one_fetch": len(r["sha_calls"]) == 1,
              })
    read_case("cross_block_two_payload_vectors", 2 * BS, 2, BS - 16, 64,
              [{"data": b"A" * BS}, {"data": b"B" * BS}],
              lambda r: {
                  "success_header_and_size": success_reply(r, 64),
                  "three_vectors_16_16_48": [v["length"] for v in r["response"]["vectors"]] ==
                                             [16, 16, 48],
                  "joined_payload": payload(r) == b"A" * 16 + b"B" * 48,
                  "both_blocks_hashed": len(r["sha_calls"]) == 2,
              })
    read_case("within_last_block_past_eof_zeroes", 5000, 2, 4990, 20,
              [{"data": partial}],
              lambda r: {
                  "success_header_and_size": success_reply(r, 20),
                  "payload_has_file_then_zeroes": payload(r) == b"B" * 10 + bytes(10),
                  "one_padded_block_hash": r["sha_calls"] == [
                      {"length": BS, "sha256": partial_digest}],
              })
    read_case("cross_block_past_eof_zero_filled", BS, 1, BS - 4, 32,
              [{"data": b"A" * BS}],
              lambda r: {
                  "success_header_and_size": success_reply(r, 32),
                  "three_vectors_16_4_28": [v["length"] for v in r["response"]["vectors"]] ==
                                            [16, 4, 28],
                  "payload_has_file_then_zeroes": payload(r) == b"A" * 4 + bytes(28),
                  "second_block_not_fetched_or_hashed": len(r["sha_calls"]) == 1 and
                                                         len([c for c in r["calls"]
                                                              if c["op"] == "provider_read"]) == 1,
              })
    read_case("wrapped_zero_direct_state_reads_zeroes", (1 << 32) * BS, 0, 0, 64, [],
              lambda r: {
                  "success_header_and_size": success_reply(r, 64),
                  "zero_payload_without_host": payload(r) == bytes(64) and r["calls"] == [] and
                                                r["sha_calls"] == [],
                  "zero_block_state": r["curr_block"] == 0 and r["hashes"] == [],
              })
    read_case("wrapped_one_direct_state_second_block_zeroes", ((1 << 32) + 1) * BS, 1,
              BS - 4, 32, [{"data": b"A" * BS}],
              lambda r: {
                  "success_header_and_size": success_reply(r, 32),
                  "only_first_narrowed_block_from_host": payload(r) == b"A" * 4 + bytes(28),
                  "one_saved_hash_and_one_sha": r["hashes"] == [a_digest.hex()] and
                                                 len(r["sha_calls"]) == 1,
                  "one_provider_call": len([c for c in r["calls"]
                                            if c["op"] == "provider_read"]) == 1,
              })
    for narrowed_name in ("wrapped_zero_direct_state_reads_zeroes",
                          "wrapped_one_direct_state_second_block_zeroes"):
        narrowed_record = next(x for x in groups["handle_read"] if x["name"] == narrowed_name)
        narrowed_record["note"] = ("Direct fixture for the file_size/file_blocks fields produced by the "
                                   "initializer narrowing test; full startup and installation are not executed.")

    read_case("second_block_disconnect_returns_only_error", 2 * BS, 2, BS - 16, 64,
              [{"data": b"A" * BS},
               {"data": b"EOF", "ok": False, "reason": "disconnect_after_partial_read"}],
              lambda r: {
                  "single_error_header": r["response"]["kind"] == "write_error_reply" and
                                          r["response"]["length"] == 16 and
                                          r["response"]["error"] == -5 and
                                          r["response"]["unique"] == 0x5A46,
                  "no_success_payload": payload(r) == b"",
                  "second_block_not_hashed": len(r["sha_calls"]) == 1,
                  "second_hash_not_saved": r["hashes"][1] == zero32.hex(),
              })
    read_case("second_block_hash_mismatch_returns_only_error", 2 * BS, 2, BS - 16, 64,
              [{"data": b"A" * BS}, {"data": b"B" * BS,
                                      "reason": "different_repeat_block"}],
              lambda r: {
                  "single_error_header": r["response"]["kind"] == "write_error_reply" and
                                          r["response"]["error"] == -5,
                  "no_success_payload": payload(r) == b"",
                  "both_blocks_hashed": len(r["sha_calls"]) == 2,
                  "second_original_hash_preserved": r["hashes"][1] == a_digest.hex(),
                  "cache_invalidated": r["curr_block"] == 0xFFFFFFFF,
              }, saved_hashes=[zero32, a_digest])

    def provider_case(name: str, events: list[dict], write_ok: bool, fetch_size: int,
                      expected_return: bool, checks_fn) -> None:
        h = AdbProviderHarness(args.minadbd, events, write_ok=write_ok, fetch_size=fetch_size,
                               start_block=1234)
        r = h.run()
        checks = basic(r)
        checks.update({
            "expected_return": r["returned"] is expected_return,
            "numeric_block_and_format_forwarded": r["calls"][0]["format"] == "%08u" and
                                                   r["calls"][0]["block"] == 1234 and
                                                   r["calls"][0]["host_modeled_request_text"] == "00001234",
        })
        checks.update(checks_fn(r))
        record("adb_provider", name, r, checks, h.pcs)

    reads = lambda r: [c for c in r["calls"] if c["op"] == "socket_read_mock"]
    provider_case("exact_one_read", [{"kind": "data", "data": b"0123456789abcdef"}],
                  True, 16, True,
                  lambda r: {
                      "one_socket_read": len(reads(r)) == 1,
                      "all_bytes_delivered": r["buffer_hex"] == b"0123456789abcdef".hex(),
                  })
    provider_case("fragmented_reads_complete_exact_count",
                  [{"kind": "data", "data": b"abc"}, {"kind": "data", "data": b"defgh"},
                   {"kind": "data", "data": b"ijkl"}],
                  True, 12, True,
                  lambda r: {
                      "decreasing_requested_counts": [c["requested"] for c in reads(r)] == [12, 9, 4],
                      "joined_bytes": r["buffer_hex"] == b"abcdefghijkl".hex(),
                      "no_extra_read_after_completion": len(reads(r)) == 3,
                  })
    provider_case("zero_length_read", [], True, 0, True,
                  lambda r: {"request_written_without_socket_read": len(r["calls"]) == 1})
    provider_case("partial_then_eof_fails", [{"kind": "data", "data": b"abc"},
                                               {"kind": "eof"}], True, 8, False,
                  lambda r: {
                      "two_reads_second_requested_remainder": [c["requested"] for c in reads(r)] == [8, 5],
                      "partial_bytes_visible_but_rejected": r["buffer_hex"].startswith(b"abc".hex()),
                      "failure_logged_through_mock": any(c["op"] == "fprintf_mock" for c in r["calls"]),
                  })
    provider_case("immediate_eof_fails", [{"kind": "eof"}], True, 8, False,
                  lambda r: {"one_eof": len(reads(r)) == 1 and reads(r)[0]["result"] == "eof"})
    provider_case("non_eintr_error_fails", [{"kind": "error", "errno": 5}],
                  True, 8, False,
                  lambda r: {"one_io_error": len(reads(r)) == 1 and reads(r)[0]["errno"] == 5})
    provider_case("request_write_disconnect_fails_before_read", [], False, 8, False,
                  lambda r: {
                      "no_socket_read": reads(r) == [],
                      "failed_request_reported": r["calls"][0]["result"] is False,
                  })
    provider_case("eintr_retried_then_complete",
                  [{"kind": "error", "errno": 4}, {"kind": "data", "data": b"abcdefgh"}],
                  True, 8, True,
                  lambda r: {
                      "two_reads_eintr_then_data": [c["result"] for c in reads(r)] == ["error", "data"],
                      "complete_buffer": r["buffer_hex"] == b"abcdefgh".hex(),
                  })
    provider_case("eintr_then_eof_still_fails",
                  [{"kind": "error", "errno": 4}, {"kind": "eof"}],
                  True, 8, False,
                  lambda r: {"retry_does_not_accept_eof": [c["result"] for c in reads(r)] ==
                                                           ["error", "eof"]})

    # The cached test uses direct initial fixtures rather than a preceding fetch.
    cached_record = next(x for x in groups["fetch_block"] if x["name"] ==
                         "cached_block_no_provider_or_hash")
    cached_record["note"] = ("Initial curr_block=0 and buffer=0xa5 are direct fixtures; "
                             "this tests only the shipped block==curr_block early return.")

    ranges = {
        "run_initializer_core": [hex(RUN_GATE), hex(0x6300)],
        "handle_read_primary_slice": [hex(HANDLE_READ), hex(0x65E8)],
        "fetch_block": [hex(FETCH_BLOCK), hex(0x6FA8)],
        "adb_provider": [hex(ADB_PROVIDER), hex(0x12508)],
        "adb_read_exact_including_unhit_logging": [hex(ADB_READ_EXACT), hex(0x128C8)],
    }
    static_totals = {
        "fetch_block": (0x6FA8 - FETCH_BLOCK) // 4,
        "adb_provider": (0x12508 - ADB_PROVIDER) // 4,
        "adb_read_exact_including_unhit_logging": (0x128C8 - ADB_READ_EXACT) // 4,
    }
    coverage_out = {}
    for name, values in coverage.items():
        if name == "initialization":
            selected = sorted(x for x in values if RUN_GATE <= x < 0x6FA8)
        elif name == "fetch_block":
            selected = sorted(x for x in values if FETCH_BLOCK <= x < 0x6FA8)
        elif name == "handle_read":
            selected = sorted(x for x in values if 0x6534 <= x < 0x65E8 or 0x6A80 <= x < 0x6B18)
        elif name == "adb_provider":
            selected = sorted(x for x in values if ADB_PROVIDER <= x < 0x12508)
        else:
            selected = sorted(x for x in values if ADB_READ_EXACT <= x < 0x128C8)
        coverage_out[name] = {"unique_instruction_addresses_hit": len(selected),
                              "pcs": [hex(x) for x in selected]}

    all_records = [record for group in groups.values() for record in group]
    output = {
        "schema": 1,
        "evidence_type": "selected shipped AArch64 FUSE/provider instructions under Unicorn with deterministic host mocks",
        "artifact_sha256": {
            "libfusesideload": hashlib.sha256(args.libfusesideload.read_bytes()).hexdigest(),
            "minadbd": hashlib.sha256(args.minadbd.read_bytes()).hexdigest(),
        },
        "expected_sha256": EXPECTED,
        "tool_versions": {"capstone": capstone.__version__, "unicorn": unicorn.__version__},
        "mock_boundary": {
            "initializer": "stop at named gate/basic-block addresses; umount and hash-vector allocation are host mocks",
            "fetch_and_read": "provider, SHA-256, memcpy/memset, write/writev are host mocks; responses are captured byte vectors",
            "adb_transport": "WriteFdFmt/%08u numeric arguments and checked socket read are mocked; shipped exact-read loop executes",
            "excluded": "no real /dev/fuse, mount, socket, block device, package installation, physical write, private key or device execution",
        },
        "limitations": [
            "gate stops prove control flow and mock allocations, not successful FUSE startup or installation",
            "SHA is modeled with Python hashlib over emulated buffers; no signature acceptance is tested",
            "wrapped-count reads use direct fixtures of narrowed fields, not continuous startup-to-read execution",
            "address coverage is not full CFG/path coverage; list of executed addresses is retained",
        ],
        "totals": {
            "cases": len(all_records),
            "oracle_pass": sum(r["oracle_pass"] for r in all_records),
            "oracle_fail": len(failures),
            "unexpected_emulation_errors": sum(r["result"]["error"] is not None for r in all_records),
            "guard_cases": sum("guards_intact" in r["result"] for r in all_records),
            "guard_pass": sum(r["result"].get("guards_intact", False) for r in all_records),
            "provider_reads": sum(sum(c["op"] == "provider_read" for c in r["result"]["calls"])
                                   for r in all_records),
            "socket_reads": sum(sum(c["op"] == "socket_read_mock" for c in r["result"]["calls"])
                                 for r in all_records),
            "sha256_calls": sum(len(r["result"].get("sha_calls", [])) for r in all_records),
            "fail_closed_error_replies": sum(r["result"].get("response", {}) is not None and
                                               r["result"].get("response", {}).get("kind") ==
                                               "write_error_reply" for r in all_records),
        },
        "static_ranges": ranges,
        "static_address_totals_where_contiguous": static_totals,
        "coverage": coverage_out,
        "oracle_failures": failures,
        "groups": groups,
    }
    args.output.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    print(json.dumps(output["totals"], sort_keys=True))
    if failures:
        print(json.dumps(failures))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
