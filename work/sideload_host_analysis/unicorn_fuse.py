#!/usr/bin/env python3
"""Host-only Unicorn harnesses for the shipped sideload/FUSE AArch64 routines.

No block device, /dev/fuse node, socket, mount, installer or write path is opened.
Imports and virtual provider calls terminate in deterministic host mocks. Results
are control-flow evidence only; they do not establish installation or signature
acceptance.
"""
from __future__ import annotations

import hashlib
import struct
from collections import deque
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_W0, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X19, UC_ARM64_REG_X27, UC_ARM64_REG_X29,
)

EXPECTED = {
    "libfusesideload": "8db54a660c27ba54a7e43a9b0c00dd91ca1df0883be4cd93bc5d4b9f95935683",
    "minadbd": "ef774bc704808bba58bc1098c23badc8ca1e630d4def3f83210997e22d10e0ea",
}

STACK = 0x10000000
STACK_SIZE = 0x20000
SCRATCH = 0x20000000
SCRATCH_SIZE = 0x2000000
STUBS = 0x30000000
STUB_SIZE = 0x1000
RETURN = STUBS + 0xFF0
PROVIDER_READ = STUBS + 0x100

RUN_GATE = 0x6238
RUN_POST_COUNT_GATE = 0x6300
RUN_BLOCK_TOO_SMALL = 0x6B54
RUN_BLOCK_TOO_LARGE = 0x6B64
RUN_TOO_MANY_BLOCKS = 0x6BE4
FETCH_BLOCK = 0x6D10
HANDLE_READ = 0x6534

# libfusesideload.so imports reached by these slices.
LIB_UMOUNT2 = 0xC258
LIB_VECTOR_APPEND = 0xC270
LIB_MEMSET = 0xC240
LIB_MEMCPY = 0xC138
LIB_WRITEV = 0xC330
LIB_WRITE = 0xC390
LIB_SHA256 = 0xC3D8

# minadbd routines and imports.
ADB_PROVIDER = 0x12448
ADB_WRITE_FMT = 0x12BF0
ADB_READ_EXACT = 0x1251C
ADB_READ_CHK = 0x33170
ADB_ERRNO = 0x32CD8
ADB_STRERROR = 0x33110
ADB_FPRINTF = 0x33128
ADB_SHOULD_LOG = 0x32CC0


def s32(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value & 0x80000000 else value


def c_string(uc: Uc, address: int, limit: int = 128) -> str:
    data = bytes(uc.mem_read(address, limit)).split(b"\0", 1)[0]
    return data.decode("ascii", errors="backslashreplace")


class Machine:
    """Shared fixed-address memory and precise emulation-error recording."""

    def __init__(self, binary: Path, expected_key: str, max_instructions: int = 1_000_000):
        self.data = binary.read_bytes()
        digest = hashlib.sha256(self.data).hexdigest()
        if digest != EXPECTED[expected_key]:
            raise ValueError(f"unexpected {expected_key} SHA256 {digest}")
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
        image_size = (len(self.data) + 0x1FFF) & ~0xFFF
        self.uc.mem_map(0, image_size)
        self.uc.mem_write(0, self.data)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(SCRATCH, SCRATCH_SIZE)
        self.uc.mem_map(STUBS, STUB_SIZE)
        self.uc.mem_write(STACK, b"\0" * STACK_SIZE)
        self.uc.mem_write(STUBS, b"\0" * STUB_SIZE)
        self.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, SCRATCH + 0x800)
        self.uc.mem_write(SCRATCH + 0x800 + 0x28, struct.pack("<Q", 0x5A4631305A463130))
        self.uc.reg_write(UC_ARM64_REG_LR, RETURN)
        self.uc.hook_add(UC_HOOK_CODE, self.on_code)
        self.uc.hook_add(UC_HOOK_MEM_INVALID, self.on_invalid)
        self.pcs: set[int] = set()
        self.calls: list[dict] = []
        self.error = None
        self.history = deque(maxlen=32)
        self.instructions = 0
        self.max_instructions = max_instructions
        self.w0 = None
        self.heap = SCRATCH + 0x1000000

    def set_x(self, reg: int, value: int) -> None:
        self.uc.reg_write(reg, value & 0xFFFFFFFFFFFFFFFF)

    def ret(self, value: int = 0) -> None:
        self.set_x(UC_ARM64_REG_X0, value)
        self.uc.reg_write(UC_ARM64_REG_PC, self.uc.reg_read(UC_ARM64_REG_LR))

    def alloc(self, size: int) -> int:
        ptr = self.heap
        self.heap += (max(size, 1) + 15) & ~15
        if self.heap > SCRATCH + SCRATCH_SIZE:
            raise RuntimeError("mock scratch heap exhausted")
        return ptr

    def memset(self) -> None:
        dst, value, count = (self.uc.reg_read(r) for r in
                             (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        self.uc.mem_write(dst, bytes([value & 0xFF]) * count)
        self.ret(dst)

    def memcpy(self) -> None:
        dst, src, count = (self.uc.reg_read(r) for r in
                           (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2))
        data = bytes(self.uc.mem_read(src, count))
        self.uc.mem_write(dst, data)
        self.ret(dst)

    def on_invalid(self, uc, access, address, size, value, user_data):
        self.error = {"kind": "invalid_memory", "access": access, "address": hex(address),
                      "size": size, "pc": hex(uc.reg_read(UC_ARM64_REG_PC))}
        return False

    def on_code(self, uc, address, size, user_data):
        self.pcs.add(address)
        self.history.append(hex(address))
        self.instructions += 1
        if self.instructions > self.max_instructions:
            self.error = {"kind": "instruction_limit", "pc": hex(address)}
            uc.emu_stop()
            return
        if address == RETURN:
            uc.emu_stop()
            return
        self.handle_code(address)

    def handle_code(self, address: int) -> None:
        pass

    def emulate(self, entry: int) -> None:
        try:
            self.uc.emu_start(entry, RETURN, count=self.max_instructions)
            self.w0 = self.uc.reg_read(UC_ARM64_REG_W0)
        except Exception as exc:
            self.error = {"kind": type(exc).__name__, "detail": str(exc),
                          "pc": hex(self.uc.reg_read(UC_ARM64_REG_PC))}

    def base_result(self) -> dict:
        return {
            "w0": self.w0,
            "signed_w0": None if self.w0 is None else s32(self.w0),
            "error": self.error,
            "last_pcs": list(self.history) if self.error else [],
            "instructions": self.instructions,
            "calls": self.calls,
        }


class InitHarness(Machine):
    """Execute run_fuse_sideload only through its initialization/count gates."""

    STOPS = {
        RUN_POST_COUNT_GATE: "post_count_gate",
        RUN_BLOCK_TOO_SMALL: "block_size_too_small",
        RUN_BLOCK_TOO_LARGE: "block_size_too_large",
        RUN_TOO_MANY_BLOCKS: "too_many_blocks",
    }

    def __init__(self, library: Path, file_size: int, block_size: int):
        super().__init__(library, "libfusesideload")
        self.file_size = file_size
        self.block_size = block_size
        self.outcome = None
        self.hash_allocations = []
        provider = SCRATCH + 0x2000
        holder = SCRATCH + 0x2100
        vtable = SCRATCH + 0x2200
        mount = SCRATCH + 0x2300
        self.uc.mem_write(provider, struct.pack("<QQQ", vtable, file_size, block_size))
        self.uc.mem_write(holder, struct.pack("<Q", provider))
        self.uc.mem_write(mount, b"/host-only-mock\0")
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        self.uc.reg_write(UC_ARM64_REG_X0, holder)
        self.uc.reg_write(UC_ARM64_REG_X1, mount)

    def handle_code(self, address: int) -> None:
        if address in self.STOPS:
            self.outcome = self.STOPS[address]
            self.uc.emu_stop()
        elif address == LIB_UMOUNT2:
            self.calls.append({"op": "umount2_mock"})
            self.ret(0)
        elif address == LIB_VECTOR_APPEND:
            vector = self.uc.reg_read(UC_ARM64_REG_X0)
            count = self.uc.reg_read(UC_ARM64_REG_X1)
            allocation = self.alloc(count * 32)
            self.uc.mem_write(allocation, b"\0" * (count * 32)) if count else None
            self.uc.mem_write(vector, struct.pack("<QQQ", allocation, allocation + count * 32,
                                                   allocation + count * 32))
            self.hash_allocations.append({"count": count, "bytes": count * 32})
            self.calls.append({"op": "hash_vector_append_mock", "count": count})
            self.ret(0)

    def run(self) -> dict:
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        self.emulate(RUN_GATE)
        sp = self.uc.reg_read(UC_ARM64_REG_SP)
        quotient = 0 if self.file_size == 0 else (self.file_size - 1) // self.block_size + 1
        file_blocks = struct.unpack("<I", bytes(self.uc.mem_read(sp + 0xCC, 4)))[0]
        result = self.base_result()
        result.update({
            "file_size": self.file_size,
            "block_size": self.block_size,
            "quotient_64": quotient,
            "quotient_narrowed_32": quotient & 0xFFFFFFFF,
            "observed_file_blocks": file_blocks,
            "outcome": self.outcome,
            "hash_allocations": self.hash_allocations,
        })
        return result


class FetchHarness(Machine):
    """Execute fetch_block or the inlined handle_read slice with a mock provider."""

    def __init__(self, library: Path, file_size: int, block_size: int, file_blocks: int,
                 provider_events: list[dict], saved_hashes: list[bytes] | None = None,
                 initial_curr_block: int = 0xFFFFFFFF):
        super().__init__(library, "libfusesideload")
        self.file_size = file_size
        self.block_size = block_size
        self.file_blocks = file_blocks
        self.provider_events = [dict(x) for x in provider_events]
        self.sha_calls = []
        self.response = None
        self.fd = SCRATCH + 0x2000
        self.provider = SCRATCH + 0x3000
        self.vtable = SCRATCH + 0x3100
        self.hashes = SCRATCH + 0x10000
        self.block_data = SCRATCH + 0x400000
        self.extra_block = self.block_data + block_size + 0x1000
        self.uc.mem_write(self.vtable + 0x10, struct.pack("<Q", PROVIDER_READ))
        self.uc.mem_write(self.provider, struct.pack("<Q", self.vtable))
        self.uc.mem_write(self.fd, struct.pack(
            "<I4xQQIIIII4xQQQQQ", 123, self.provider, file_size, block_size, file_blocks,
            1000, 1000, initial_curr_block, self.block_data, self.extra_block,
            self.hashes, self.hashes + file_blocks * 32, self.hashes + file_blocks * 32))
        self.uc.mem_write(self.block_data - 64, b"\x5c" * 64)
        self.uc.mem_write(self.block_data, b"\xa5" * block_size)
        self.uc.mem_write(self.block_data + block_size, b"\x5c" * 64)
        self.uc.mem_write(self.extra_block - 64, b"\x5c" * 64)
        self.uc.mem_write(self.extra_block, b"\xa5" * block_size)
        self.uc.mem_write(self.extra_block + block_size, b"\x5c" * 64)
        saved_hashes = saved_hashes or [bytes(32) for _ in range(file_blocks)]
        if len(saved_hashes) != file_blocks:
            raise ValueError("saved hash count does not match file_blocks")
        for index, digest in enumerate(saved_hashes):
            if len(digest) != 32:
                raise ValueError("saved digest must be 32 bytes")
            self.uc.mem_write(self.hashes + index * 32, digest)
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)

    def handle_code(self, address: int) -> None:
        if address == LIB_MEMSET:
            self.memset()
        elif address == LIB_MEMCPY:
            self.memcpy()
        elif address == PROVIDER_READ:
            block = self.uc.reg_read(UC_ARM64_REG_X3)
            count = self.uc.reg_read(UC_ARM64_REG_X2)
            buf = self.uc.reg_read(UC_ARM64_REG_X1)
            event_index = len([c for c in self.calls if c["op"] == "provider_read"])
            call = {"op": "provider_read", "block": block, "count": count,
                    "event_index": event_index}
            if event_index >= len(self.provider_events):
                call["result"] = "unexpected_call_failed_closed_by_mock"
                self.calls.append(call)
                self.ret(0)
                return
            event = self.provider_events[event_index]
            call["configured_reason"] = event.get("reason", "success")
            data = event.get("data", b"")
            if data:
                self.uc.mem_write(buf, data)
            ok = bool(event.get("ok", True))
            if ok and len(data) != count:
                raise ValueError("successful provider event must supply exactly fetch_size bytes")
            if len(data) > count:
                raise ValueError("provider event exceeds requested bytes")
            call.update(result="ok" if ok else "injected_failure", bytes_copied=len(data))
            self.calls.append(call)
            self.ret(int(ok))
        elif address == LIB_SHA256:
            buf = self.uc.reg_read(UC_ARM64_REG_X0)
            count = self.uc.reg_read(UC_ARM64_REG_X1)
            out = self.uc.reg_read(UC_ARM64_REG_X2)
            data = bytes(self.uc.mem_read(buf, count))
            digest = hashlib.sha256(data).digest()
            self.uc.mem_write(out, digest)
            self.sha_calls.append({"length": count, "sha256": digest.hex()})
            self.calls.append({"op": "SHA256_mock", "length": count, "sha256": digest.hex()})
            self.ret(out)
        elif address == LIB_WRITEV:
            vectors = []
            iov = self.uc.reg_read(UC_ARM64_REG_X1)
            count = self.uc.reg_read(UC_ARM64_REG_X2)
            for index in range(count):
                base, length = struct.unpack("<QQ", bytes(self.uc.mem_read(iov + index * 16, 16)))
                data = bytes(self.uc.mem_read(base, length))
                vectors.append({"length": length, "data_hex": data.hex(),
                                "sha256": hashlib.sha256(data).hexdigest()})
            header = bytes(self.uc.mem_read(struct.unpack("<Q", bytes(self.uc.mem_read(iov, 8)))[0], 16))
            length, error, unique = struct.unpack("<IiQ", header)
            self.response = {"kind": "writev_success_reply", "length": length, "error": error,
                             "unique": unique, "vectors": vectors}
            self.uc.emu_stop()
        elif address == LIB_WRITE:
            buf = self.uc.reg_read(UC_ARM64_REG_X1)
            count = self.uc.reg_read(UC_ARM64_REG_X2)
            data = bytes(self.uc.mem_read(buf, count))
            if count == 16:
                length, error, unique = struct.unpack("<IiQ", data)
            else:
                length, error, unique = count, None, None
            self.response = {"kind": "write_error_reply", "length": length, "error": error,
                             "unique": unique, "data_hex": data.hex()}
            self.uc.emu_stop()

    def current_hashes(self) -> list[str]:
        return [bytes(self.uc.mem_read(self.hashes + i * 32, 32)).hex()
                for i in range(self.file_blocks)]

    def guards_intact(self) -> bool:
        return all([
            bytes(self.uc.mem_read(self.block_data - 64, 64)) == b"\x5c" * 64,
            bytes(self.uc.mem_read(self.block_data + self.block_size, 64)) == b"\x5c" * 64,
            bytes(self.uc.mem_read(self.extra_block - 64, 64)) == b"\x5c" * 64,
            bytes(self.uc.mem_read(self.extra_block + self.block_size, 64)) == b"\x5c" * 64,
        ])

    def complete_result(self) -> dict:
        result = self.base_result()
        curr_block = struct.unpack("<I", bytes(self.uc.mem_read(self.fd + 0x28, 4)))[0]
        data = bytes(self.uc.mem_read(self.block_data, self.block_size))
        result.update({
            "curr_block": curr_block,
            "block_data_sha256": hashlib.sha256(data).hexdigest(),
            "block_data_hex": data.hex(),
            "hashes": self.current_hashes(),
            "guards_intact": self.guards_intact(),
            "sha_calls": self.sha_calls,
            "response": self.response,
        })
        return result

    def fetch(self, block: int) -> dict:
        self.uc.reg_write(UC_ARM64_REG_X0, self.fd)
        self.uc.reg_write(UC_ARM64_REG_X1, block)
        self.emulate(FETCH_BLOCK)
        result = self.complete_result()
        result["requested_block"] = block
        return result

    def read(self, offset: int, size: int, unique: int = 0x5A46) -> dict:
        sp = STACK + 0x10000
        self.fd = sp + 0xB0
        original_fd = SCRATCH + 0x2000
        self.uc.mem_write(self.fd, bytes(self.uc.mem_read(original_fd, 0x58)))
        self.uc.mem_write(sp + 0x140, struct.pack("<Q", unique))
        self.uc.mem_write(sp + 0x148, struct.pack("<Q", 2))  # PACKAGE_FILE_ID
        self.uc.mem_write(sp + 0x168, struct.pack("<Q", offset))
        self.uc.mem_write(sp + 0x170, struct.pack("<I", size))
        self.uc.reg_write(UC_ARM64_REG_SP, sp)
        self.uc.reg_write(UC_ARM64_REG_X29, sp + 0x8240)
        self.uc.reg_write(UC_ARM64_REG_X19, sp + 0x8160)
        self.uc.reg_write(UC_ARM64_REG_X27, 16)
        self.emulate(HANDLE_READ)
        result = self.complete_result()
        result.update(requested_offset=offset, requested_size=size)
        return result


class AdbProviderHarness(Machine):
    """Execute shipped FuseAdbDataProvider and its exact-read loop with mock reads."""

    def __init__(self, minadbd: Path, read_events: list[dict], write_ok: bool = True,
                 fetch_size: int = 16, start_block: int = 7):
        super().__init__(minadbd, "minadbd")
        self.read_events = [dict(x) for x in read_events]
        self.write_ok = write_ok
        self.fetch_size = fetch_size
        self.start_block = start_block
        self.errno = SCRATCH + 0x4000
        self.buffer = SCRATCH + 0x5000
        self.uc.mem_write(self.errno, struct.pack("<i", 0))
        self.uc.mem_write(self.buffer, b"\xa5" * max(fetch_size, 1))
        # Disable the exact-read helper's verbose logging and supply opaque stderr.
        self.uc.mem_write(0x35DC8, struct.pack("<Q", SCRATCH + 0x4100))
        self.uc.mem_write(0x35E00, struct.pack("<Q", SCRATCH + 0x4200))
        self.uc.mem_write(SCRATCH + 0x4100, b"\0")
        provider = SCRATCH + 0x2000
        self.uc.mem_write(provider + 0x14, struct.pack("<i", 123))
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        self.uc.reg_write(UC_ARM64_REG_X0, provider)
        self.uc.reg_write(UC_ARM64_REG_X1, self.buffer)
        self.uc.reg_write(UC_ARM64_REG_X2, fetch_size)
        self.uc.reg_write(UC_ARM64_REG_X3, start_block)

    def handle_code(self, address: int) -> None:
        if address == ADB_WRITE_FMT:
            block = self.uc.reg_read(UC_ARM64_REG_X2)
            fmt = c_string(self.uc, self.uc.reg_read(UC_ARM64_REG_X1))
            self.calls.append({"op": "write_request_mock", "format": fmt, "block": block,
                               "host_modeled_request_text": f"{block:08d}",
                               "result": self.write_ok})
            self.ret(int(self.write_ok))
        elif address == ADB_READ_CHK:
            index = len([c for c in self.calls if c["op"] == "socket_read_mock"])
            buf = self.uc.reg_read(UC_ARM64_REG_X1)
            requested = self.uc.reg_read(UC_ARM64_REG_X2)
            call = {"op": "socket_read_mock", "index": index, "requested": requested}
            if index >= len(self.read_events):
                call.update(result="unexpected_eof", delivered=0)
                self.calls.append(call)
                self.ret(0)
                return
            event = self.read_events[index]
            kind = event["kind"]
            call["configured_kind"] = kind
            if kind == "data":
                data = event["data"]
                if not data or len(data) > requested:
                    raise ValueError("mock data chunk must be nonempty and no larger than requested")
                self.uc.mem_write(buf, data)
                call.update(result="data", chunk_length=len(data), delivered=len(data))
                self.calls.append(call)
                self.ret(len(data))
            elif kind == "eof":
                call.update(result="eof", delivered=0)
                self.calls.append(call)
                self.ret(0)
            elif kind == "error":
                errno = event.get("errno", 5)
                self.uc.mem_write(self.errno, struct.pack("<i", errno))
                call.update(result="error", errno=errno, delivered=0)
                self.calls.append(call)
                self.ret(-1)
            else:
                raise ValueError(kind)
        elif address == ADB_ERRNO:
            self.ret(self.errno)
        elif address == ADB_STRERROR:
            self.ret(SCRATCH + 0x4300)
        elif address == ADB_FPRINTF:
            self.calls.append({"op": "fprintf_mock"})
            self.ret(0)
        elif address == ADB_SHOULD_LOG:
            self.ret(0)

    def run(self) -> dict:
        self.emulate(ADB_PROVIDER)
        result = self.base_result()
        result.update({
            "fetch_size": self.fetch_size,
            "start_block": self.start_block,
            "buffer_hex": bytes(self.uc.mem_read(self.buffer, self.fetch_size)).hex(),
            "returned": None if self.w0 is None else bool(self.w0 & 1),
            "read_events_consumed": len([c for c in self.calls if c["op"] == "socket_read_mock"]),
        })
        return result
