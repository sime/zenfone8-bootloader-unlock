#!/usr/bin/env python3
"""Host-only Unicorn probes for ZF10 sparse worker and GPT update routines.

No target/device code runs natively. Original ARM64 instructions are emulated;
partition lookup, allocation, CRC boot services, and final BlockIo methods are
explicit host mocks. Provider success means mock acceptance only.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import zlib

from unicorn import (
    Uc, UcError, UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN,
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED, UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
    UC_PROT_ALL,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_LR,
    UC_ARM64_REG_PC, UC_ARM64_REG_SP,
)

EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
WORK = Path(__file__).resolve().parent
RAW = Path(os.environ.get("ZF10_LOADER", WORK / "raw" / "zf10_52_linuxloader.efi"))
RESULT_JSON = WORK / "zf10_sparse_gpt_results.json"
RESULT_TXT = WORK / "zf10_sparse_gpt_results.txt"
PAGE = 0x1000
MASK64 = (1 << 64) - 1
INPUT_BASE = 0x10000000
STACK_BASE = 0x20000000
STACK_SIZE = 0x20000
AUX_BASE = 0x30000000
BLOCKIO = AUX_BASE
MEDIA = AUX_BASE + 0x1000
GBS = AUX_BASE + 0x2000
HEAP = AUX_BASE + 0x4000
MOCK_BASE = 0x3F000000
STOP_PC = MOCK_BASE + 0xF000
STATE_WATCH = {
    "cached_unlock+0xd": 0x2B313D,
    "unlock_critical+0xe": 0x2B313E,
    "verity+0x90": 0x2B31C0,
    "authorization_A+0xd72": 0x2B3EA2,
    "authorization_B+0xd73": 0x2B3EA3,
}
ZERO_MOCKS = (
    0x18C0, 0x18E8, 0x6DE0, 0x11AC0, 0x1304,
    0xABF2C, 0xABF40, 0xABF64, 0xABFC0, 0xABFC8, 0xABFEC,
    0xAC00C, 0xAC0B8, 0xAC130, 0xAC2A8, 0xAC300, 0xAC8FC,
)


def align(value: int) -> int:
    return (value + PAGE - 1) & -PAGE


def p32(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFFFFFF)


def p64(value: int) -> bytes:
    return struct.pack("<Q", value & MASK64)


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def sparse_image(block=512, total_blocks=0, chunks=(), magic=0xED26FF3A,
                 file_header=28, chunk_header=12, truncate=0,
                 header_total_chunks=None) -> bytes:
    body = bytearray()
    for chunk in chunks:
        kind = chunk["type"]
        body += struct.pack("<HHII", kind, 0, chunk["blocks"], chunk["total_size"])
        body += chunk.get("data", b"")
    header = struct.pack("<IHHHHIIII", magic, 1, 0, file_header,
                         chunk_header, block, total_blocks,
                         len(chunks) if header_total_chunks is None else header_total_chunks,
                         0)
    image = header + body
    return image[:-truncate] if truncate else image


def raw_chunk(blocks: int, payload: bytes, total_size=None) -> dict:
    return {"type": 0xCAC1, "blocks": blocks,
            "total_size": 12 + len(payload) if total_size is None else total_size,
            "data": payload}


def fill_chunk(blocks: int, value=0x11223344, total_size=16, data=True) -> dict:
    return {"type": 0xCAC2, "blocks": blocks, "total_size": total_size,
            "data": p32(value) if data else b""}


def skip_chunk(blocks: int, total_size=12) -> dict:
    return {"type": 0xCAC3, "blocks": blocks, "total_size": total_size}


def crc_chunk(blocks: int, total_size=12) -> dict:
    return {"type": 0xCAC4, "blocks": blocks, "total_size": total_size}


def chunk(kind: int, blocks=0, total_size=12) -> dict:
    return {"type": kind, "blocks": blocks, "total_size": total_size}


def gpt_image(block=4096, count=128, entry_size=128, active=0,
              declared_span=None, corrupt=None) -> tuple[bytes, int]:
    product = (count * entry_size) & 0xFFFFFFFF
    span = (product if product >> 14 else 0x4000) if declared_span is None else declared_span
    image = bytearray(3 * block + 2 * span)
    image[0x1FE:0x200] = b"\x55\xaa"
    image[0x1C2] = 0xEE
    entries_lba_last = 100000
    device_last = 0x1FFFFF
    primary_off = block
    secondary_off = 2 * block + 2 * span
    primary_entries = 2 * block
    secondary_entries = primary_entries + span
    for index in range(active):
        # The patch loop only requires a nonzero 16-byte type GUID to count an
        # entry. Other fields are deliberately zero to isolate that logic.
        image[primary_entries + index * entry_size] = 0xA5
        image[secondary_entries + index * entry_size] = 0xA5
    for off, current, backup, entries_lba in (
            (primary_off, 1, device_last, 2),
            (secondary_off, device_last, 1, entries_lba_last)):
        hdr = bytearray(block)
        struct.pack_into("<8sIIIIQQQQ16sQIII", hdr, 0, b"EFI PART", 0x10000,
                         92, 0, 0, current, backup, 34, device_last - 34,
                         bytes(range(16)), entries_lba, count, entry_size, 0)
        struct.pack_into("<I", hdr, 16, zlib.crc32(hdr[:92]) & 0xFFFFFFFF)
        image[off:off + block] = hdr
    if corrupt == "primary_crc":
        image[primary_off + 16] ^= 1
    elif corrupt == "count":
        struct.pack_into("<I", image, primary_off + 80, count)
        struct.pack_into("<I", image, secondary_off + 80, count)
        # Re-seal after changing the declared count; this isolates the count check.
        for off in (primary_off, secondary_off):
            struct.pack_into("<I", image, off + 16, 0)
            struct.pack_into("<I", image, off + 16,
                             zlib.crc32(image[off:off + 92]) & 0xFFFFFFFF)
    result = bytes(image)
    if corrupt == "mbr_signature":
        result = result[:0x1FE] + b"\x00\x00" + result[0x200:]
    elif corrupt == "mbr_type":
        result = result[:0x1C2] + b"\x00" + result[0x1C3:]
    return result, span


def gpt_mismatched_image(primary_count, backup_count, primary_active=0,
                         backup_active=0, block=4096):
    """Keep independent, CRC-valid entry counts in primary and backup headers."""
    original, span = gpt_image(block=block, count=primary_count,
                               active=primary_active)
    image = bytearray(original)
    backup_header = 2 * block + 2 * span
    struct.pack_into("<I", image, backup_header + 80, backup_count)
    struct.pack_into("<I", image, backup_header + 16, 0)
    struct.pack_into("<I", image, backup_header + 16,
                     zlib.crc32(image[backup_header:backup_header + 92]) & 0xFFFFFFFF)
    backup_entries = 2 * block + span
    image[backup_entries:backup_entries + span] = bytes(span)
    for index in range(backup_active):
        image[backup_entries + index * 128] = 0xA5
    return bytes(image), span


class DeviceModel:
    def __init__(self, block: int, partition_size: int,
                 write_status=0, malloc_ok=True, witness=False,
                 gpt_last_block=0x1FFFFF):
        self.block = block
        self.partition_size = partition_size
        self.gpt_last_block = gpt_last_block
        self.last_block = partition_size // block - 1
        self.write_status = write_status
        self.malloc_ok = malloc_ok
        self.witness = witness
        self.writes = []
        self.reads = []
        self.flushes = []
        self.mallocs = []
        self.frees = []
        self.crc_calls = []
        self.gpt_callbacks = []
        self.media_writes = []


class FirmwareProbe:
    def __init__(self, firmware: bytes):
        self.firmware = firmware
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
        self.events = []
        self.invalid = None
        self.completed = False
        self.return_value = None
        self.exception = None
        self.instruction_count = 0
        self.unique_functions = []
        self.input = b""
        self.input_base = INPUT_BASE
        self.declared_size = len(self.input)
        self.witness_ranges = []
        self.state_before = {}
        self.state_after = {}
        self.provider_out_of_input = []
        self.unexpected_sparse_writes = []
        self.unexpected_gpt_writes = []
        self.device = None
        self.mode = ""

    def map(self, address: int, size: int, fill=0):
        base = address & -PAGE
        end = align(address + size)
        self.uc.mem_map(base, max(PAGE, end - base), UC_PROT_ALL)
        if fill:
            self.uc.mem_write(base, bytes([fill]) * max(PAGE, end - base))
        return base, max(PAGE, end - base)

    def w64(self, address, value):
        self.uc.mem_write(address, p64(value))

    def w32(self, address, value):
        self.uc.mem_write(address, p32(value))

    def reg(self, register):
        return self.uc.reg_read(register)

    def ret(self, value=0):
        self.uc.reg_write(UC_ARM64_REG_X0, value & MASK64)
        self.uc.reg_write(UC_ARM64_REG_PC, self.reg(UC_ARM64_REG_LR))

    def function_seen(self, address):
        if address not in self.unique_functions:
            self.unique_functions.append(address)

    def setup(self, data: bytes, device: DeviceModel, mode: str,
              witness_addresses=(), declared_size=None, map_witness=False):
        self.input = data
        self.declared_size = len(data) if declared_size is None else declared_size
        self.device = device
        self.mode = mode
        self.map(0, len(self.firmware))
        self.uc.mem_write(0, self.firmware)
        self.map(STACK_BASE, STACK_SIZE)
        self.map(AUX_BASE, 0x10000)
        self.map(MOCK_BASE, 0x10000)
        input_map, _ = self.map(self.input_base, len(data) + 2 * PAGE, 0xA5)
        self.uc.mem_write(self.input_base, data)
        self.input_padding = (input_map, input_map + align(len(data) + 2 * PAGE))
        self.witness_ranges = []
        for address in witness_addresses:
            if map_witness:
                self.map(address, 8, 0xCC)
            self.witness_ranges.append((address, address + 8))

        uc = self.uc
        self.w64(BLOCKIO + 8, MEDIA)
        self.w64(BLOCKIO + 0x18, MOCK_BASE + 0x100)  # ReadBlocks
        self.w64(BLOCKIO + 0x20, MOCK_BASE + 0x200)  # WriteBlocks
        self.w64(BLOCKIO + 0x28, MOCK_BASE + 0x300)  # FlushBlocks
        self.w64(GBS + 0x158, MOCK_BASE + 0x400)     # CalculateCrc32
        self.w64(GBS + 0x160, MOCK_BASE + 0x500)     # CopyMem
        self.w64(GBS + 0x168, MOCK_BASE + 0x600)     # GPT post-update callback
        self.w64(0x2B3098, GBS)
        self.w32(MEDIA, 7)
        self.w32(MEDIA + 0x0C, device.block)
        self.w64(MEDIA + 0x18, device.gpt_last_block if mode == "gpt" else device.last_block)
        for name, address in STATE_WATCH.items():
            self.state_before[name] = bytes(uc.mem_read(address, 2))

        uc.hook_add(UC_HOOK_CODE, self.on_code)
        uc.hook_add(UC_HOOK_MEM_READ, self.on_read)
        uc.hook_add(UC_HOOK_MEM_WRITE, self.on_write)
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED, self.on_invalid)

    def on_read(self, uc, access, address, size, value, user_data):
        for start, end in self.witness_ranges:
            if start <= address and address + size <= end:
                self.events.append({"kind": "witness_read", "pc": self.reg(UC_ARM64_REG_PC),
                                    "address": address, "size": size})
        if self.input_base <= address < self.input_base + len(self.input) + PAGE:
            end = address + size
            declared_end = self.input_base + self.declared_size
            if address >= self.input_base and end > declared_end:
                self.events.append({"kind": "out_of_declared_input_read",
                                    "pc": self.reg(UC_ARM64_REG_PC),
                                    "address": address, "size": size})

    def on_write(self, uc, access, address, size, value, user_data):
        pc = self.reg(UC_ARM64_REG_PC)
        for start, end in self.witness_ranges:
            if start <= address < end:
                self.events.append({"kind": "witness_write", "pc": pc,
                                    "address": address, "size": size,
                                    "value": value & ((1 << (size * 8)) - 1)})
        if self.mode == "gpt":
            in_stack = STACK_BASE <= address < STACK_BASE + STACK_SIZE
            in_input = (self.input_base <= address and
                        address + size <= self.input_base + len(self.input))
            in_witness = any(start <= address and address + size <= end
                             for start, end in self.witness_ranges)
            in_known_flag = (address in (0x2C4168, 0x2C416A) and size == 1)
            if not in_stack and not in_input and not in_witness and not in_known_flag:
                self.unexpected_gpt_writes.append(
                    {"pc": pc, "address": address, "size": size, "value": value})
        for name, watched in STATE_WATCH.items():
            if address < watched + 2 and address + size > watched:
                self.events.append({"kind": "unlock_state_write", "name": name,
                                    "pc": pc, "address": address, "size": size,
                                    "value": value})
        if self.mode == "sparse":
            in_stack = STACK_BASE <= address < STACK_BASE + STACK_SIZE
            in_heap = HEAP <= address < HEAP + 0x4000
            in_aux = AUX_BASE <= address < AUX_BASE + 0x10000
            if not in_stack and not in_heap and not in_aux:
                # No write outside the explicit worker context/stack/fill
                # allocation is expected on this route, including firmware,
                # input, globals, mock space, and high RAM.
                self.unexpected_sparse_writes.append(
                    {"pc": pc, "address": address, "size": size, "value": value})

    def on_invalid(self, uc, access, address, size, value, user_data):
        kinds = {UC_MEM_READ_UNMAPPED: "read", UC_MEM_WRITE_UNMAPPED: "write",
                 UC_MEM_FETCH_UNMAPPED: "fetch"}
        self.invalid = {"operation": kinds.get(access, str(access)),
                        "pc": self.reg(UC_ARM64_REG_PC), "address": address,
                        "size": size, "value": value}
        return False

    def on_code(self, uc, address, size, user_data):
        self.instruction_count += 1
        if self.instruction_count > 500000:
            raise RuntimeError("instruction limit exceeded")
        if address == STOP_PC:
            self.completed = True
            self.return_value = self.reg(UC_ARM64_REG_X0)
            uc.emu_stop()
            return
        d = self.device
        if address == 0x119C:
            raise RuntimeError("firmware stack-check failure reached")
        if self.mode == "gpt" and address == 0x447F0:
            metadata = self.reg(UC_ARM64_REG_X3)
            self.events.append({
                "kind": "gpt_patch_args", "image": self.reg(UC_ARM64_REG_X0),
                "media_size": self.reg(UC_ARM64_REG_X1),
                "array_span": self.reg(UC_ARM64_REG_X2) & 0xFFFFFFFF,
                "metadata": metadata, "block_size": self.reg(UC_ARM64_REG_X4) & 0xFFFFFFFF,
                "entry_size": int.from_bytes(bytes(uc.mem_read(metadata + 8, 4)), "little"),
                "entry_count": int.from_bytes(bytes(uc.mem_read(metadata + 0x10, 4)), "little"),
                "primary_first_guid": bytes(uc.mem_read(
                    self.input_base + 2 * (self.reg(UC_ARM64_REG_X4) & 0xFFFFFFFF), 16)).hex(),
                "backup_first_guid": bytes(uc.mem_read(
                    self.input_base + 2 * (self.reg(UC_ARM64_REG_X4) & 0xFFFFFFFF) +
                    (self.reg(UC_ARM64_REG_X2) & 0xFFFFFFFF), 16)).hex(),
            })
        if address in ZERO_MOCKS:
            self.function_seen(address)
            self.ret(0)
        elif address == 0x9A490:
            self.function_seen(address)
            self.w64(self.reg(UC_ARM64_REG_X1), BLOCKIO)
            self.w64(self.reg(UC_ARM64_REG_X2), AUX_BASE + 0x3000)
            self.ret(0)
        elif address == 0x154C0:
            self.function_seen(address)
            self.ret(1)  # UFS, not NAND/erase protocol
        elif address == 0x9A004:
            self.function_seen(address)
            self.ret(0)
        elif address == 0x5480:
            self.function_seen(address)
            requested = self.reg(UC_ARM64_REG_X0) & 0xFFFFFFFF
            d.mallocs.append({"size": requested, "success": d.malloc_ok})
            self.ret(HEAP if d.malloc_ok else 0)
        elif address == 0x54A4:
            self.function_seen(address)
            d.frees.append(self.reg(UC_ARM64_REG_X0))
            self.ret(0)
        elif address == 0x3C230:
            self.function_seen(address)
            self.w64(self.reg(UC_ARM64_REG_X1) + 8, BLOCKIO)
            self.w32(self.reg(UC_ARM64_REG_X2), 1)
            self.ret(0)
        elif address == MOCK_BASE + 0x100:
            lba = self.reg(UC_ARM64_REG_X2)
            count = self.reg(UC_ARM64_REG_X3)
            buffer = self.reg(UC_ARM64_REG_X4)
            accepted = count % d.block == 0 and (lba + 1) * d.block + count <= d.partition_size
            if count > 0x1000000:
                raise RuntimeError("unexpected giant ReadBlocks")
            uc.mem_write(buffer, b"\x00" * count)
            d.reads.append({"lba": lba, "size": count, "accepted": accepted})
            self.ret(0 if accepted else 0x800000000000000E)
        elif address == MOCK_BASE + 0x200:
            media_id = self.reg(UC_ARM64_REG_X1) & 0xFFFFFFFF
            lba = self.reg(UC_ARM64_REG_X2)
            count = self.reg(UC_ARM64_REG_X3)
            buffer = self.reg(UC_ARM64_REG_X4)
            if count > 0x1000000:
                raise RuntimeError("unexpected giant WriteBlocks")
            payload = bytes(uc.mem_read(buffer, count))
            accepted = (d.write_status == 0 and media_id == 7 and count % d.block == 0
                        and lba * d.block + count <= d.partition_size)
            status = d.write_status or (0 if accepted else 0x800000000000000E)
            record = {"media_id": media_id, "lba": lba, "size": count,
                      "buffer": buffer, "sha256": hashlib.sha256(payload).hexdigest(),
                      "first32": payload[:32].hex(), "accepted": accepted,
                      "status": status}
            d.writes.append(record)
            if accepted:
                d.media_writes.append((lba, payload))
            if self.input_base <= buffer < self.input_base + self.declared_size:
                if buffer + count > self.input_base + self.declared_size:
                    self.provider_out_of_input.append(record)
            self.ret(status)
        elif address == MOCK_BASE + 0x300:
            d.flushes.append({"blockio": self.reg(UC_ARM64_REG_X0)})
            self.ret(0)
        elif address == MOCK_BASE + 0x400:
            buffer = self.reg(UC_ARM64_REG_X0)
            count = self.reg(UC_ARM64_REG_X1)
            output = self.reg(UC_ARM64_REG_X2)
            if count > 0x1000000:
                raise RuntimeError("unexpected giant CRC")
            crc = zlib.crc32(bytes(uc.mem_read(buffer, count))) & 0xFFFFFFFF
            self.w32(output, crc)
            d.crc_calls.append({"buffer": buffer, "size": count, "crc32": crc})
            self.ret(0)
        elif address == MOCK_BASE + 0x500:
            dest = self.reg(UC_ARM64_REG_X0)
            source = self.reg(UC_ARM64_REG_X1)
            count = self.reg(UC_ARM64_REG_X2)
            if count > 0x1000000:
                raise RuntimeError("unexpected giant CopyMem")
            uc.mem_write(dest, bytes(uc.mem_read(source, count)))
            self.ret(0)
        elif address == MOCK_BASE + 0x600:
            d.gpt_callbacks.append({"image": self.reg(UC_ARM64_REG_X0),
                                    "size": self.reg(UC_ARM64_REG_X1)})
            self.ret(0)
        elif address in (0x9A6C8, 0x3CCC0, 0x3D190, 0x43C80, 0x447F0, 0x129B0):
            self.function_seen(address)

    def run(self, entry: int):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, STOP_PC)
        if self.mode == "sparse":
            uc.reg_write(UC_ARM64_REG_X0, AUX_BASE + 0x5000)
            uc.reg_write(UC_ARM64_REG_X1, self.input_base)
            uc.reg_write(UC_ARM64_REG_X2, self.declared_size)
        else:
            uc.reg_write(UC_ARM64_REG_X0, self.input_base)
            uc.reg_write(UC_ARM64_REG_X1, len(self.input))
            uc.reg_write(UC_ARM64_REG_X2, 0)  # UFS LUN selector passed to mock 0x3c230
        try:
            uc.emu_start(entry, STOP_PC + 4, count=500001)
        except (UcError, RuntimeError) as exc:
            self.exception = str(exc)
        for name, address in STATE_WATCH.items():
            self.state_after[name] = bytes(uc.mem_read(address, 2))
        return self.result()

    def result(self):
        d = self.device
        witness_writes = [e for e in self.events if e["kind"] == "witness_write"]
        witness_reads = [e for e in self.events if e["kind"] == "witness_read"]
        state_changes = [name for name in STATE_WATCH
                         if self.state_before[name] != self.state_after[name]]
        witness_values = {}
        for start, end in self.witness_ranges:
            try:
                witness_values[hex(start)] = bytes(self.uc.mem_read(start, 8)).hex()
            except UcError:
                witness_values[hex(start)] = "unmapped"
        return {
            "mode": self.mode, "declared_size": self.declared_size,
            "actual_input_size": len(self.input), "completed": self.completed,
            "return_value": None if self.return_value is None else f"{self.return_value:#x}",
            "exception": self.exception, "invalid_memory": self.invalid,
            "instruction_count": self.instruction_count,
            "functions": [hex(a) for a in self.unique_functions],
            "events": self.events, "provider_writes": d.writes,
            "provider_reads": d.reads, "provider_flushes": d.flushes,
            "mallocs": d.mallocs, "frees": [hex(v) for v in d.frees],
            "crc_calls": d.crc_calls, "gpt_callbacks": d.gpt_callbacks,
            "witness_writes": witness_writes, "witness_reads": witness_reads,
            "witness_values": witness_values,
            "provider_out_of_declared_input": self.provider_out_of_input,
            "unexpected_sparse_writes": self.unexpected_sparse_writes,
            "unexpected_gpt_writes": self.unexpected_gpt_writes,
            "unlock_state_host_canary_changes": state_changes,
            "input_sha256": hashlib.sha256(self.input).hexdigest(),
        }


def witness_addresses(block: int, span: int):
    primary = INPUT_BASE + 2 * block + 0xFFFFFFA8
    return primary, primary + span


def run_sparse(firmware, case):
    data = case.pop("data")
    write_status = case.pop("write_status", 0)
    device = DeviceModel(case.pop("block", 512), case.pop("partition", 0x100000),
                         write_status=write_status,
                         malloc_ok=case.pop("malloc_ok", True))
    probe = FirmwareProbe(firmware)
    probe.setup(data, device, "sparse", declared_size=case.pop("declared_size", None))
    result = probe.run(0x9A6C8)
    result["name"] = case["name"]
    expectations = case["expect"]
    expected_accepted = 0 if write_status else expectations.get("writes", 0)
    checks = {
        "provider_writes": len(result["provider_writes"]) == expectations.get("writes", 0),
        "mock_accepted_writes": sum(w["accepted"] for w in result["provider_writes"]) == expected_accepted,
        "provider_flushes": len(result["provider_flushes"]) == expectations.get("flushes", 0),
        "no_provider_overread": not result["provider_out_of_declared_input"],
        "no_emulated_input_overread": not any(e["kind"] == "out_of_declared_input_read"
                                               for e in result["events"]),
        "no_unexpected_ram_write": not result["unexpected_sparse_writes"],
        "no_unlock_canary_change": not result["unlock_state_host_canary_changes"],
        "no_pc_control": not (result["invalid_memory"] or {}).get("operation") == "fetch",
    }
    if "return_zero" in expectations:
        checks["return_zero"] = result["return_value"] == hex(int(expectations["return_zero"]))
    if "return_value" in expectations:
        checks["return_value"] = result["return_value"] == expectations["return_value"]
    if "invalid_write" in expectations:
        checks["invalid_write"] = bool(result["invalid_memory"] and
                                      result["invalid_memory"]["operation"] == "write")
    result["checks"] = checks
    result["pass"] = all(checks.values())
    return result


def run_gpt(firmware, case):
    data = case["data"]
    block = case.get("block", 4096)
    span = case["span"]
    addresses = witness_addresses(block, span) if case.get("oob") else ()
    witness = case.get("map_witness", False)
    media_blocks = device_blocks = case.get("gpt_last_block", 0x1FFFFF) + 1
    device = DeviceModel(block, case.get("partition", media_blocks * block),
                         write_status=case.get("write_status", 0),
                         gpt_last_block=device_blocks - 1)
    probe = FirmwareProbe(firmware)
    probe.setup(data, device, "gpt", witness_addresses=addresses,
                map_witness=witness)
    result = probe.run(0x3CCC0)
    result["name"] = case["name"]
    expected_fault = case.get("fault", False)
    expected_writes = case.get("writes", 0)
    expected_witness = 1 if expected_fault else (16 if witness else 0)
    expected_value = (device.gpt_last_block - (0x4500 // block + 1)) & MASK64
    expected_accepted = 0 if case.get("write_status", 0) else expected_writes
    checks = {
        "provider_writes": len(result["provider_writes"]) == expected_writes,
        "mock_accepted_writes": sum(w["accepted"] for w in result["provider_writes"]) == expected_accepted,
        "provider_flushes": len(result["provider_flushes"]) == (1 if expected_writes == 5 else 0),
        "no_unlock_canary_change": not result["unlock_state_host_canary_changes"],
        "no_unexpected_gpt_ram_write": not result["unexpected_gpt_writes"],
        "no_witness_readback": not result["witness_reads"],
        "no_pc_fetch_control": not (result["invalid_memory"] or {}).get("operation") == "fetch",
        "expected_fault": bool(result["invalid_memory"] and
                               result["invalid_memory"]["operation"] == "write") == expected_fault,
        "witness_store_count": len(result["witness_writes"]) == expected_witness,
    }
    if witness:
        checks["both_witnesses_fixed_geometry_value"] = all(
            value == p64(expected_value).hex() for value in result["witness_values"].values())
        checks["original_returned_success_under_mocks"] = result["return_value"] == "0x0"
    elif not case.get("oob"):
        checks["returned_status_under_mocks"] = result["return_value"] == hex(case.get("return", 0))
    result["expected_witness_value"] = p64(expected_value).hex()
    result["expected_witness_addresses"] = [hex(a) for a in addresses]
    result["checks"] = checks
    result["pass"] = all(checks.values())
    return result


def sparse_cases():
    raw_data = bytes((i * 37 + 11) & 0xFF for i in range(512))
    invalid = 0x8000000000000002
    cases = []
    def add(name, data, writes=0, flushes=0, **kwargs):
        expect = kwargs.pop("expect", {})
        if "ret" in kwargs:
            expect["return_value"] = hex(kwargs.pop("ret"))
        expect.update(writes=writes, flushes=flushes)
        cases.append(dict(name=name, data=data, expect=expect, **kwargs))
    add("raw_valid", sparse_image(512, 1, [raw_chunk(1, raw_data)]), 1, 1, ret=0)
    add("raw_valid_two_blocks", sparse_image(512, 2, [raw_chunk(2, raw_data * 2)]), 1, 1, ret=0)
    add("fill_valid_two_blocks", sparse_image(512, 2, [fill_chunk(2)]), 2, 1, ret=0)
    mixed = [raw_chunk(1, raw_data), skip_chunk(1), fill_chunk(1)]
    add("mixed_raw_skip_fill", sparse_image(512, 3, mixed), 2, 1, ret=0)
    add("raw_truncated_last_byte", sparse_image(512, 1, [raw_chunk(1, raw_data)], truncate=1),
        ret=invalid)
    add("raw_bad_total_size", sparse_image(512, 1, [raw_chunk(1, raw_data, total_size=12)]),
        ret=invalid)
    add("fill_truncated_word", sparse_image(512, 1, [fill_chunk(1, data=False)]), ret=invalid)
    add("fill_allocation_failure", sparse_image(512, 1, [fill_chunk(1)]), malloc_ok=False,
        ret=0x8000000000000009)
    add("skip_only", sparse_image(512, 1, [skip_chunk(1)]), 0, 1, ret=0)
    add("skip_block_accounting_mismatch", sparse_image(512, 2, [skip_chunk(1)]),
        ret=0x800000000000000A)
    add("unknown_chunk", sparse_image(512, 0, [chunk(0xCAFE)]), ret=invalid)
    add("crc_nonzero_overread_rejected", sparse_image(512, 1, [crc_chunk(1)]), ret=invalid)
    add("zero_chunks_zero_blocks", sparse_image(512, 0, []), 0, 1, ret=0)
    add("zero_block_size", sparse_image(0, 0, []), ret=invalid)
    for size in (0, 1, 27):
        add(f"short_header_{size}", b"\x00" * size, ret=invalid)
    add("file_header_size_mismatch", sparse_image(512, 0, [], file_header=32),
        ret=0x8000000000000004)
    add("chunk_header_size_mismatch", sparse_image(512, 0, [skip_chunk(0)], chunk_header=16),
        ret=invalid)
    add("advertised_image_exceeds_partition", sparse_image(512, 4097, []),
        ret=0x800000000000000B)
    add("chunk_exceeds_partition", sparse_image(512, 2, [raw_chunk(3, b"\x00" * 1536)]),
        partition=1024, ret=0x800000000000000B)
    add("partial_write_then_unknown", sparse_image(
        512, 1, [raw_chunk(1, raw_data), chunk(0xCAFE)], header_total_chunks=2), 1, 0,
        ret=invalid)
    add("provider_rejection", sparse_image(512, 1, [raw_chunk(1, raw_data)]), 1, 0,
        write_status=0x800000000000000E, ret=0x800000000000000E)
    add("declared_pointer_size_wrap", b"", declared_size=(1 << 64) - INPUT_BASE, ret=invalid)
    return cases


def gpt_cases():
    cases = []
    for count in (0, 1, 128):
        data, span = gpt_image(count=count, active=0)
        cases.append({"name": f"empty_entries_count{count}_unmapped", "data": data,
                      "span": span, "oob": True, "fault": True})
        cases.append({"name": f"empty_entries_count{count}_witness", "data": data,
                      "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_image(count=1, active=1)
    cases.append({"name": "one_active_entry_safe_control", "data": data,
                  "span": span, "writes": 5})
    data, span = gpt_image(count=128, active=1)
    cases.append({"name": "active_then_empty_safe_control", "data": data,
                  "span": span, "writes": 5})
    data, span = gpt_image(count=128, active=128)
    cases.append({"name": "all_128_active_entries_boundary", "data": data,
                  "span": span, "writes": 5})
    data, span = gpt_mismatched_image(0, 128, backup_active=1)
    cases.append({"name": "primary_empty_backup_count128_unmapped", "data": data,
                  "span": span, "oob": True, "fault": True})
    cases.append({"name": "primary_empty_backup_count128_witness", "data": data,
                  "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_mismatched_image(128, 1, backup_active=1)
    cases.append({"name": "primary128_empty_backup1_unmapped", "data": data,
                  "span": span, "oob": True, "fault": True})
    cases.append({"name": "primary128_empty_backup1_witness", "data": data,
                  "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_mismatched_image(1, 0, primary_active=1)
    cases.append({"name": "primary_active_backup_count0_witness", "data": data,
                  "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_mismatched_image(128, 0, primary_active=128)
    cases.append({"name": "primary128_all_active_backup_count0_witness", "data": data,
                  "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_mismatched_image(1, 1, primary_active=1)
    cases.append({"name": "backup_entries_empty_positive_count_safe_control", "data": data,
                  "span": span, "writes": 5})
    data, span = gpt_mismatched_image(1, 128, primary_active=1)
    cases.append({"name": "independent_positive_counts_safe_control", "data": data,
                  "span": span, "writes": 5})
    data, span = gpt_image(block=512, count=1, active=0)
    cases.append({"name": "block512_empty_unmapped", "data": data, "block": 512,
                  "span": span, "oob": True, "fault": True})
    cases.append({"name": "block512_empty_witness", "data": data, "block": 512,
                  "span": span, "oob": True, "map_witness": True, "writes": 5})
    data, span = gpt_image(block=512, count=1, active=1)
    cases.append({"name": "block512_active_safe_control", "data": data, "block": 512,
                  "span": span, "writes": 5})
    data, span = gpt_image(count=1, active=1)
    cases.append({"name": "provider_write_rejection", "data": data,
                  "span": span, "writes": 1, "return": 0x800000000000000A,
                  "write_status": 0x800000000000000E})
    for corruption in ("primary_crc", "mbr_signature", "mbr_type"):
        data, span = gpt_image(corrupt=corruption)
        cases.append({"name": corruption, "data": data, "span": span,
                      "return": 0x8000000000000003 if corruption.startswith("mbr") else 0x800000000000000A})
    for count, entry_size in ((129, 128), (128, 256)):
        data, span = gpt_image(count=count, entry_size=entry_size)
        cases.append({"name": f"invalid_geometry_count{count}_size{entry_size}",
                      "data": data, "span": span, "return": 0x800000000000000A})
    return cases


def main():
    image = RAW.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected target SHA-256: {digest}")
    results = []
    for case in sparse_cases():
        result = run_sparse(image, case)
        results.append(result)
        print(("PASS" if result["pass"] else "FAIL"), result["name"],
              f"ret={result['return_value']} writes={len(result['provider_writes'])} "
              f"invalid={result['invalid_memory']} exception={result['exception']}")
    for case in gpt_cases():
        result = run_gpt(image, case)
        results.append(result)
        print(("PASS" if result["pass"] else "FAIL"), result["name"],
              f"ret={result['return_value']} writes={len(result['provider_writes'])} "
              f"witness={len(result['witness_writes'])} invalid={result['invalid_memory']} "
              f"exception={result['exception']}")
    document = {
        "schema": 1, "target": str(RAW), "target_sha256": digest,
        "runtime": "host-only Unicorn ARM64 emulation; no device attached or accessed",
        "boundary": "Original parser/worker/write-engine instructions; host mocks for lookup, allocation, zlib CRC32, and final BlockIo/UEFI services",
        "provider_semantics": "WriteBlocks records a request; accepted=true means only configured mock acceptance, never physical persistence",
        "summary": {
            "total": len(results), "passed": sum(r["pass"] for r in results),
            "failed": sum(not r["pass"] for r in results),
            "sparse_cases": sum(r["mode"] == "sparse" for r in results),
            "gpt_cases": sum(r["mode"] == "gpt" for r in results),
            "gpt_runs_with_witness_events": sum(bool(r["witness_writes"]) for r in results),
            "gpt_mapped_witness_runs": sum(len(r["witness_writes"]) == 16 for r in results),
            "gpt_unmapped_write_faults": sum((r["invalid_memory"] or {}).get("operation") == "write"
                                            for r in results),
            "pc_fetch_faults": sum((r["invalid_memory"] or {}).get("operation") == "fetch"
                                   for r in results),
            "mock_accepted_provider_writes": sum(w["accepted"] for r in results
                                                for w in r["provider_writes"]),
            "gpt_witness_reads": sum(len(r["witness_reads"]) for r in results),
            "unlock_canary_changes": sum(bool(r["unlock_state_host_canary_changes"])
                                         for r in results),
        },
        "results": results,
    }
    RESULT_JSON.write_text(json.dumps(document, indent=2) + "\n")
    with RESULT_TXT.open("w") as out:
        out.write(json.dumps({k: v for k, v in document.items() if k != "results"}, indent=2) + "\n")
        for r in results:
            out.write(f"\n===== {r['name']} =====\n")
            out.write(json.dumps(r, indent=2) + "\n")
    print("SUMMARY", json.dumps(document["summary"], sort_keys=True))
    return 1 if document["summary"]["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
