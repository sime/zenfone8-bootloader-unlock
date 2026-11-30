#!/usr/bin/env python3
"""Execute the shipped AArch64 verify_file under Unicorn with deterministic mocks.

This is a parser/control-flow harness, not a cryptographic verifier. RSA/ECDSA are
always failed by default; no private key or signature-validity claim is involved.
The recovered binary is supplied separately and is never copied by this script.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from collections import deque
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_W0, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4,
)

ENTRY = 0x1CED5C                 # Ghidra VA 0x2ced5c minus its 0x100000 image base
VERIFY_END = 0x1CFC6C
IMAGE_END = 0x2000000
STACK_BASE = 0x10000000
STACK_SIZE = 0x400000
SCRATCH = 0x20000000
SCRATCH_SIZE = 0x1000000
STUBS = 0x30000000
STUB_SIZE = 0x1000
RETURN = STUBS + 0xFF0
V_SET_PROGRESS = STUBS + 0x100
V_GET_SIZE = STUBS + 0x110
V_READ = STUBS + 0x120
V_UPDATE = STUBS + 0x130
SHA1_UPDATE = STUBS + 0x140
SHA256_UPDATE = STUBS + 0x150

EXPECT = {
    "recovery": "487ee127f4d939eb43cb4e6fc249c0fc6943f70fc0ae9c4738eb6a6b553de7da",
}

# Direct PLT entries reached by verify_file/read_pkcs7. Values are ELF VAs.
ERRNO = 0x1DE060
SHOULD_LOG = 0x1D4AA0
MEMSET = 0x1DE108
MEMMOVE = 0x1DF008
DELETE = 0x1DE0F0
NEW = 0x1DE150
SHA1_INIT = 0x1E01A8
SHA256_INIT = 0x1E01C0
SHA1_FINAL = 0x1E01D8
SHA256_FINAL = 0x1E01F0
ECDSA_VERIFY = 0x1E0208
RSA_VERIFY = 0x1E0220


def u64(b: bytes) -> int:
    return struct.unpack("<Q", b)[0]


class Harness:
    def __init__(self, binary: Path, content: bytes, declared_size: int | None = None,
                 fail_reads: set[int] | None = None, short_reads: dict[int, int] | None = None,
                 fail_updates: set[int] | None = None, key: bool = True,
                 max_instructions: int = 3_000_000):
        self.content = content
        self.declared_size = len(content) if declared_size is None else declared_size
        self.fail_reads = fail_reads or set()
        self.short_reads = short_reads or {}
        self.fail_updates = fail_updates or set()
        self.calls: list[dict] = []
        self.hashers = {"sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
        self.instructions = 0
        self.max_instructions = max_instructions
        self.error = None
        self.history = deque(maxlen=32)
        self.pcs: set[int] = set()
        self.package_ptr = SCRATCH + 0x2000
        self.heap = SCRATCH + 0x10000
        self.allocations: dict[int, int] = {}

        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
        self.uc.mem_map(0, IMAGE_END)
        data = binary.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != EXPECT["recovery"]:
            raise ValueError(f"unexpected recovery SHA256 {digest}")
        self.uc.mem_write(0, data)
        # Relocations used as std::function targets for the two hash callbacks.
        self.uc.mem_write(0x1E42A8, struct.pack("<Q", SHA1_UPDATE))
        self.uc.mem_write(0x1E42B0, struct.pack("<Q", SHA256_UPDATE))
        self.uc.mem_map(STACK_BASE, STACK_SIZE)
        self.uc.mem_map(SCRATCH, SCRATCH_SIZE)
        self.uc.mem_map(STUBS, STUB_SIZE)
        self.uc.mem_write(STACK_BASE, b"\xa5" * STACK_SIZE)
        self.uc.mem_write(SCRATCH, b"\xa5" * SCRATCH_SIZE)
        self.uc.mem_write(STUBS, b"\x00" * STUB_SIZE)
        self.uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
        self.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, SCRATCH + 0x8000)
        self.uc.reg_write(UC_ARM64_REG_LR, RETURN)

        # VerifyInterface vtable address point: destructors, size, read, update, progress.
        vt = SCRATCH + 0x1000
        for i, addr in enumerate((0, 0, V_GET_SIZE, V_READ, V_UPDATE, V_SET_PROGRESS)):
            self.uc.mem_write(vt + 8 * i, struct.pack("<Q", addr))
        self.uc.mem_write(self.package_ptr, struct.pack("<Q", vt))

        self.uc.reg_write(UC_ARM64_REG_X0, self.package_ptr)
        if key:
            # vector<Certificate>: one RSA/SHA-256 certificate; RSA pointer is opaque to the mock.
            cert = SCRATCH + 0x3000
            self.uc.mem_write(cert, struct.pack("<IIQQ", 32, 0, SCRATCH + 0x4000, 0))
            vec = SCRATCH + 0x3100
            self.uc.mem_write(vec, struct.pack("<QQQ", cert, cert + 24, cert + 24))
        else:
            vec = SCRATCH + 0x3100
            self.uc.mem_write(vec, b"\x00" * 24)
        self.uc.reg_write(UC_ARM64_REG_X1, vec)
        self.uc.hook_add(UC_HOOK_CODE, self.on_code)
        self.uc.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)

    def set_x(self, reg: int, value: int) -> None:
        self.uc.reg_write(reg, value & 0xffffffffffffffff)

    def ret(self, value: int = 0) -> None:
        self.set_x(UC_ARM64_REG_X0, value)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_LR))

    def alloc(self, size: int) -> int:
        size = max(int(size), 1)
        size = (size + 15) & ~15
        ptr = self.heap
        if ptr + size >= SCRATCH + SCRATCH_SIZE:
            raise RuntimeError("scratch heap exhausted")
        self.heap += size
        self.allocations[ptr] = size
        return ptr

    def on_invalid(self, uc, access, address, size, value, user_data):
        self.error = {"kind": "invalid_memory", "access": access, "address": hex(address),
                      "size": size, "pc": hex(uc.reg_read(UC_ARM64_REG_PC))}
        return False

    def on_code(self, uc, address, size, user_data):
        self.history.append(hex(address))
        self.pcs.add(address)
        self.instructions += 1
        if self.instructions > self.max_instructions:
            self.error = {"kind": "instruction_limit", "pc": hex(address)}
            uc.emu_stop()
            return
        if address == RETURN:
            uc.emu_stop()
            return
        if address == V_SET_PROGRESS:
            self.calls.append({"op": "progress"})
            self.ret()
            return
        if address == V_GET_SIZE:
            self.calls.append({"op": "size", "value": self.declared_size})
            self.ret(self.declared_size)
            return
        if address == V_READ:
            buf, count, off = (uc.reg_read(r) for r in (UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
            event = {"op": "read", "offset": off, "count": count}
            if off in self.fail_reads:
                event.update(result="injected_failure", bytes_copied=0)
                self.calls.append(event)
                self.ret(0)
                return
            requested = min(self.short_reads.get(off, count), count)
            copied = min(requested, max(0, len(self.content) - off))
            if copied:
                uc.mem_write(buf, self.content[off:off + copied])
            if copied == count:
                outcome = "ok"
            elif off in self.short_reads:
                outcome = "injected_short"
            else:
                outcome = "out_of_bounds_short"
            event.update(result=outcome, bytes_copied=copied)
            self.calls.append(event)
            self.ret(int(copied == count))
            return
        if address == V_UPDATE:
            callbacks, start, length = (uc.reg_read(r) for r in (UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3))
            # The shipped binder specialization is 48 bytes. Instructions 0x1cfc90-0x1cfca4
            # store {vtable, hash_function, context} and the vector advances by 0x30.
            # No-key vectors remain empty; a keyed SHA-256 case has its import stub at +8.
            begin, end, _cap = struct.unpack("<QQQ", bytes(uc.mem_read(callbacks, 24)))
            callback_names = []
            valid_layout = end >= begin and (end - begin) % 48 == 0 and end - begin <= 96
            if valid_layout:
                for at in range(begin, end, 48):
                    target = struct.unpack("<Q", bytes(uc.mem_read(at + 8, 8)))[0]
                    if target == SHA1_UPDATE:
                        callback_names.append("sha1")
                    elif target == SHA256_UPDATE:
                        callback_names.append("sha256")
                    else:
                        callback_names.append(f"unknown:{target:#x}")
            failed = start in self.fail_updates
            in_bounds = start <= len(self.content) and length <= len(self.content) - start
            event = {"op": "update", "offset": start, "count": length,
                     "callback_count": (end - begin) // 48 if valid_layout else -1,
                     "callbacks": callback_names}
            if failed:
                event["result"] = "injected_failure_ignored_by_verify_file"
            elif not in_bounds:
                event["result"] = "out_of_bounds_failure_ignored_by_verify_file"
            else:
                piece = self.content[start:start + length]
                for name in callback_names:
                    if name in self.hashers:
                        self.hashers[name].update(piece)
                event["result"] = "ok_return_ignored_by_verify_file"
            self.calls.append(event)
            self.ret(int(not failed and in_bounds))
            return
        if address in (SHOULD_LOG,):
            self.ret(0)
            return
        if address == ERRNO:
            self.ret(SCRATCH + 0x9000)
            return
        if address == MEMSET:
            dst, val, count = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
            uc.mem_write(dst, bytes([val & 0xff]) * count)
            self.ret(dst)
            return
        if address == MEMMOVE:
            dst, src, count = (uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src, count))
            uc.mem_write(dst, data)
            self.ret(dst)
            return
        if address == NEW:
            self.ret(self.alloc(uc.reg_read(UC_ARM64_REG_X0)))
            return
        if address == DELETE:
            self.ret()
            return
        if address in (SHA1_INIT, SHA256_INIT):
            self.ret(1)
            return
        if address in (SHA1_FINAL, SHA256_FINAL):
            name = "sha1" if address == SHA1_FINAL else "sha256"
            out = uc.reg_read(UC_ARM64_REG_X0)
            uc.mem_write(out, self.hashers[name].digest())
            self.ret(1)
            return
        if address in (SHA1_UPDATE, SHA256_UPDATE):
            # Host-side hashing above replaces only this imported implementation.
            self.ret(1)
            return
        if address in (RSA_VERIFY, ECDSA_VERIFY):
            name = "RSA_verify" if address == RSA_VERIFY else "ECDSA_verify"
            hash_ptr = uc.reg_read(UC_ARM64_REG_X1)
            hash_len = uc.reg_read(UC_ARM64_REG_X2)
            observed_hash = bytes(uc.mem_read(hash_ptr, hash_len)).hex() if hash_len <= 32 else None
            self.calls.append({"op": name, "result": 0, "hash_bytes": hash_len,
                               "hash_hex": observed_hash})
            self.ret(0)
            return

    def run(self) -> dict:
        try:
            self.uc.emu_start(ENTRY, RETURN, count=self.max_instructions)
            result = self.uc.reg_read(UC_ARM64_REG_W0)
        except Exception as exc:  # preserve Unicorn's exact unsupported/unmapped boundary
            self.error = {"kind": type(exc).__name__, "detail": str(exc),
                          "pc": hex(self.uc.reg_read(UC_ARM64_REG_PC))}
            result = None
        return {
            "declared_size": self.declared_size,
            "actual_size": len(self.content),
            "return": result,
            "error": self.error,
            "last_pcs": list(self.history) if self.error else [],
            "instructions": self.instructions,
            "calls": self.calls,
            "allocation_bytes": sum(self.allocations.values()),
        }


def der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, value: bytes, length_override: bytes | None = None) -> bytes:
    return bytes([tag]) + (der_len(len(value)) if length_override is None else length_override) + value


def minimal_pkcs7(signature: bytes = b"S") -> bytes:
    """Minimum shape accepted by AOSP read_pkcs7; signatures remain cryptographically invalid."""
    signer_info = (tlv(0x02, b"\x01") + tlv(0x30, b"") + tlv(0x30, b"") +
                   tlv(0x30, b"") + tlv(0x04, signature))
    signed_data = (tlv(0x02, b"\x01") + tlv(0x31, b"") + tlv(0x30, b"") +
                   tlv(0x31, tlv(0x30, signer_info)))
    return tlv(0x30, tlv(0x06, b"\x2a") + tlv(0xa0, tlv(0x30, signed_data)))


def package(length: int, signature_start: int = 7, comment_size: int = 7,
            signature: bytes = b"X", marker: bytes = b"\xff\xff") -> bytes:
    """Construct [signed prefix][EOCD][comment prefix][signature][6-byte footer]."""
    eocd_size = comment_size + 22
    if length < max(6, eocd_size) or signature_start > comment_size:
        raise ValueError("inconsistent directed-layout request")
    signed_len = length - eocd_size
    sig_len = signature_start - 6
    prefix_len = comment_size - signature_start
    out = bytearray(b"A" * signed_len)
    out += b"PK\x05\x06" + bytes(16) + struct.pack("<H", comment_size)
    out += b"C" * prefix_len
    out += signature[:sig_len].ljust(sig_len, b"S")
    out += struct.pack("<H", signature_start) + marker + struct.pack("<H", comment_size)
    assert len(out) == length
    return bytes(out)


def demo(binary: Path) -> list[dict]:
    valid_der = minimal_pkcs7()
    cases = [
        {"name": "empty", "content": b""},
        {"name": "six_wrong_marker", "content": b"\x00" * 6},
        {"name": "minimal_valid_layout_bad_der", "content": package(35)},
        {"name": "minimal_pkcs7_mocked_rsa_reject",
         "content": package(28 + len(valid_der), signature_start=len(valid_der) + 6,
                            comment_size=len(valid_der) + 6, signature=valid_der)},
    ]
    results = []
    for case in cases:
        h = Harness(binary, case["content"], key=True)
        result = h.run()
        result["name"] = case["name"]
        results.append(result)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("recovery", type=Path)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    results = demo(args.recovery)
    text = json.dumps({"schema": 1, "results": results}, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
