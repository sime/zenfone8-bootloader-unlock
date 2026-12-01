#!/usr/bin/env python3
"""Deterministic structured inputs and an independent safe-arithmetic oracle.

The corpus models the exact entry points under test.  In particular, sparse
magic recognition is outside worker 0x9a6c8.  DONT_CARE leaves the source
cursor after its header.  CRC32 requires total_sz=12 and advances by the low
32 bits of chunk_blocks*block_size.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import hashlib
import random
import struct
import zlib


def p16(v: int) -> bytes:
    return struct.pack("<H", v & 0xFFFF)


def p32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def p64(v: int) -> bytes:
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


@dataclass
class Case:
    name: str
    kind: str
    data: bytes
    partition: int = 1 << 20
    io_block: int = 512
    fail_after: int | None = None
    note: str = ""

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def sparse_header(chunks: bytes, block: int = 512, total_blocks: int | None = None,
                  total_chunks: int | None = None, magic: int = 0xED26FF3A,
                  file_header: int = 28, chunk_header: int = 12) -> bytes:
    if total_chunks is None:
        # The structured builders below provide their actual chunk count.
        total_chunks = getattr(sparse_header, "_chunk_count", 1)
    if total_blocks is None:
        total_blocks = getattr(sparse_header, "_total_blocks", 1)
    return (p32(magic) + p16(1) + p16(0) + p16(file_header) + p16(chunk_header) +
            p32(block) + p32(total_blocks) + p32(total_chunks) + p32(0) + chunks)


def one_chunk(kind: int, blocks: int = 1, block: int = 512, *, total: int | None = None,
              total_blocks: int | None = None, chunks: int = 1,
              file_header: int = 28, chunk_header: int = 12,
              magic: int = 0xED26FF3A, payload: bytes | None = None,
              trailing: bytes | None = None) -> bytes:
    if payload is None:
        if kind == 0xCAC1:
            payload = bytes((i * 37 + 11) & 0xFF for i in range(blocks * block))
        elif kind == 0xCAC2:
            payload = p32(0xA1B2C3D4)
        else:
            payload = bytes((i * 13 + 7) & 0xFF for i in range(blocks * block))
    if total is None:
        total = 12 + len(payload) if kind in (0xCAC1, 0xCAC2) else 12
    body = p16(kind) + p16(0) + p32(blocks) + p32(total) + payload
    if trailing is not None:
        body += trailing
    h = (p32(magic) + p16(1) + p16(0) + p16(file_header) + p16(chunk_header) +
         p32(block) + p32(blocks if total_blocks is None else total_blocks) +
         p32(chunks) + p32(0))
    return h + body


def make_sparse_cases() -> list[Case]:
    out: list[Case] = []
    add = lambda name, data, **kw: out.append(Case(name, "sparse", data, **kw))
    add("valid_raw", one_chunk(0xCAC1))
    add("valid_fill", one_chunk(0xCAC2))
    add("valid_dontcare_padding", one_chunk(0xCAC3),
        note="final-chunk trailing bytes are ignored; no padding is consumed")
    add("valid_crc_padding", one_chunk(0xCAC4), note="nonstandard source-position padding")
    add("valid_zero_blocks_no_chunks", one_chunk(0xCAC1, total_blocks=0, chunks=0)[:28])
    add("valid_zero_block_fill", one_chunk(0xCAC2, blocks=0, total_blocks=0))
    add("worker_ignores_magic", one_chunk(0xCAC1, magic=0x11223344))

    r = bytearray(one_chunk(0xCAC1))
    f = bytearray(one_chunk(0xCAC2))
    d = bytearray(one_chunk(0xCAC3, payload=b""))
    c = bytearray(one_chunk(0xCAC4, blocks=0))
    mixed = bytes(r) + bytes(f[28:]) + bytes(d[28:]) + bytes(c[28:])
    mixed = bytearray(mixed)
    mixed[16:20] = p32(3)
    mixed[20:24] = p32(4)
    add("valid_mixed_four_chunks", bytes(mixed))

    for n in (0, 1, 4, 27):
        add(f"short_header_{n}", one_chunk(0xCAC1)[:n])
    for value in (0, 27, 29, 0xFFFF):
        add(f"file_header_size_{value}", one_chunk(0xCAC1, file_header=value))
    for value in (0, 11, 13, 0xFFFF):
        add(f"chunk_header_size_{value}", one_chunk(0xCAC1, chunk_header=value))
    for value in (0, 1, 511, 1024):
        # block=1 and 1024 are aligned with the synthetic 512-byte backend.
        add(f"block_size_{value}", one_chunk(0xCAC1, block=value))
    add("oversized_total_partition", one_chunk(0xCAC1, total_blocks=0x10000))
    add("declared_extra_chunk", one_chunk(0xCAC1, chunks=2))
    add("final_block_mismatch", one_chunk(0xCAC1, total_blocks=2))
    add("unknown_chunk", one_chunk(0xCAC5))
    add("raw_total_minus_one", one_chunk(0xCAC1, total=12 + 512 - 1))
    add("raw_total_plus_one", one_chunk(0xCAC1, total=12 + 512 + 1))
    add("raw_truncated_one", one_chunk(0xCAC1)[:-1])
    add("raw_payload_only", (one_chunk(0xCAC1)[:28 + 12]))
    add("fill_total_12", one_chunk(0xCAC2, total=12))
    add("fill_total_20", one_chunk(0xCAC2, total=20))
    add("fill_truncated_three", one_chunk(0xCAC2)[:-1])
    add("fill_no_pattern", one_chunk(0xCAC2)[:28 + 12])
    add("fill_outside_partition", one_chunk(0xCAC2, blocks=0x1000,
                                           total_blocks=0x1000))
    add("dontcare_total_16", one_chunk(0xCAC3, total=16))
    add("dontcare_missing_padding", one_chunk(0xCAC3, payload=b""))
    add("dontcare_partial_padding", one_chunk(0xCAC3,
                                             payload=b"X" * 511))
    add("crc_total_16", one_chunk(0xCAC4, total=16))
    add("crc_missing_padding", one_chunk(0xCAC4, payload=b""))
    add("crc_partial_padding", one_chunk(0xCAC4, payload=b"X" * 511))
    add("crc_cursor_low32_advance", one_chunk(
        0xCAC4, blocks=0x800001, payload=b"X" * 512), partition=1 << 40,
        note="chunk_data=0x100000200; target advances only 0x200 source bytes")
    add("chunk_header_truncated_11", one_chunk(0xCAC1)[:28 + 11])
    add("write_mock_rejects", one_chunk(0xCAC1), fail_after=0)

    rng = random.Random(0x52A6C8)
    seeds = [one_chunk(0xCAC1), bytes(mixed), one_chunk(0xCAC3)]
    for i in range(30):
        data = bytearray(rng.choice(seeds))
        for _ in range(1 + (i % 3 == 0)):
            at = rng.randrange(len(data))
            data[at] ^= 1 << rng.randrange(8)
        if i % 5 == 0:
            data = data[:rng.randrange(len(data) + 1)]
        add(f"mutated_{i:02d}", bytes(data), note="seeded malformed/valid mutation")
    return out


def gpt_header(*, count: int = 1, entry_size: int = 128, block: int = 512,
               partition: int = 0x8600, current: int = 1,
               backup: int | None = None, header_size: int = 92,
               revision: int = 1, good_crc: bool = True,
               declared_size: int | None = None) -> bytes:
    if backup is None:
        backup = partition // block - 1
    h = bytearray(block)
    h[0:8] = b"EFI PART"
    h[8:12] = p32(0x10000)
    h[12:16] = p32(header_size if declared_size is None else declared_size)
    h[16:20] = p32(0)
    h[24:28] = p32(revision)
    h[32:36] = p32(block)
    h[40:48] = p64(current)
    h[48:56] = p64(backup)
    h[56:64] = p64(34)
    h[64:72] = p64(max(0, backup - 1))
    h[72:80] = p64(2)  # first entry-array LBA in the generated download
    h[80:88] = p32(count) + p32(entry_size)
    # A valid CRC covers the represented header-size bytes.  Callers that use a
    # different declared size intentionally become invalid CRC/header cases.
    crc = zlib.crc32(h[:header_size]) & 0xFFFFFFFF
    if not good_crc:
        crc ^= 1
    h[16:20] = p32(crc)
    return bytes(h)


def gpt_image(*, count: int = 1, entry_shape: str = "nonempty",
              block: int = 512, partition: int = 0x8600,
              count_override: int | None = None) -> bytes:
    product = count * 128
    span = product if product >> 14 else 0x4000
    size = 3 * block + 2 * span
    if partition < size:
        partition = size
    image = bytearray(size)
    image[block:2 * block] = gpt_header(count=count, block=block,
                                       partition=partition)
    backup_at = 2 * block + 2 * span
    image[backup_at:backup_at + block] = gpt_header(
        count=count, block=block, partition=partition, current=max(1, partition // block - 1),
        backup=1)
    entries_at = 2 * block
    if entry_shape == "nonempty":
        for index in range(count):
            at = entries_at + index * 128
            image[at:at + 16] = (p64(0x1122334455667788 + index) +
                                 p64(1))
    elif entry_shape == "second_empty":
        image[entries_at:entries_at + 16] = p64(0x1122334455667788) + p64(1)
        # Second entry stays completely zero.  count should be at least two.
    elif entry_shape == "empty":
        pass
    else:
        raise ValueError(entry_shape)
    if count_override is not None:
        # Used only to construct competing parser/repair controls, never to hide
        # the actual header count from the oracle.
        image[block + 80:block + 84] = p32(count_override)
    return bytes(image), partition, span


def make_gpt_cases() -> list[Case]:
    out: list[Case] = []
    add = lambda name, data, **kw: out.append(Case(name, "gpt-header", data, **kw))
    base = gpt_header()
    add("valid_count_1", base)
    add("valid_count_0", gpt_header(count=0))
    add("valid_count_128", gpt_header(count=128, partition=0x10000))
    add("bad_magic", b"NOT GPT!" + base[8:])
    for n in (0, 1, 16, 91):
        add(f"short_header_{n}", base[:n])
    add("header_size_91", gpt_header(declared_size=91))
    add("header_size_513", gpt_header(declared_size=513))
    add("bad_crc", gpt_header(good_crc=False))
    add("entry_size_64", gpt_header(entry_size=64))
    add("entry_size_256", gpt_header(entry_size=256))
    add("entry_count_129", gpt_header(count=129))
    add("current_lba_too_large", gpt_header(current=0x1000000))
    add("backup_lba_too_large", gpt_header(backup=0x1000000))
    add("revision_zero_repair_enabled", gpt_header(revision=0),
        note="0x3d190 sets repair-enabled byte before parser")

    for name, count, shape in (
        ("empty_first_count_1", 1, "empty"),
        ("zero_count", 0, "empty"),
        ("empty_first_count_128", 128, "empty"),
        ("nonempty_count_1_control", 1, "nonempty"),
        ("empty_second_count_2_control", 2, "second_empty"),
        ("nonempty_count_2_control", 2, "nonempty"),
    ):
        image, partition, span = gpt_image(count=count, entry_shape=shape)
        out.append(Case(name, "gpt-repair", image, partition=partition,
                        io_block=512, note=f"entry_span=0x{span:x}; shape={shape}"))
    return out


def all_cases() -> list[Case]:
    return make_sparse_cases() + make_gpt_cases()


@dataclass
class Reference:
    reason: str
    writes: int = 0
    source_read: int = 0
    ram_written: int = 0

    @property
    def accepted(self) -> bool:
        return self.reason == "ok"


def reference_sparse(data: bytes, partition: int, io_block: int,
                     fail_after: int | None = None) -> Reference:
    if len(data) < 28:
        return Reference("short-image")
    block = u32(data, 12)
    total_blocks = u32(data, 16)
    chunks = u32(data, 20)
    if total_blocks * block > partition:
        return Reference("partition-size")
    if u16(data, 8) != 28:
        return Reference("header-size")
    if block == 0:
        return Reference("block-size")
    if block % io_block:
        return Reference("block-alignment")
    cursor = 28
    output = 0
    writes = source_read = ram_written = 0
    for _ in range(chunks):
        if output * block >= partition:
            return Reference("partition-cursor", writes, source_read, ram_written)
        if cursor > len(data) or len(data) - cursor < 12:
            return Reference("short-chunk-header", writes, source_read, ram_written)
        kind = u16(data, cursor)
        chunk_blocks = u32(data, cursor + 4)
        total = u32(data, cursor + 8)
        chunk_data = chunk_blocks * block
        if u16(data, 10) != 12:
            return Reference("chunk-header-size", writes, source_read, ram_written)
        if (output + chunk_blocks) * block > partition:
            return Reference("chunk-out-of-partition", writes, source_read, ram_written)
        if kind not in (0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4):
            return Reference("unknown-chunk", writes, source_read, ram_written)
        nxt = cursor + 12
        if kind == 0xCAC1:
            if chunk_data + 12 != total:
                return Reference("raw-chunk-size", writes, source_read, ram_written)
            if chunk_data > len(data) - nxt:
                return Reference("raw-truncated", writes, source_read, ram_written)
            if fail_after is not None and writes >= fail_after:
                return Reference("mock-write-error", writes + 1, source_read, ram_written)
            writes += 1
            source_read += chunk_data
            if output + chunk_blocks > 0xFFFFFFFF:
                return Reference("block-counter-overflow", writes, source_read, ram_written)
            output += chunk_blocks
            cursor = nxt + chunk_data
        elif kind == 0xCAC2:
            if total != 16:
                return Reference("fill-chunk-size", writes, source_read, ram_written)
            if len(data) - nxt < 4:
                return Reference("fill-truncated", writes, source_read, ram_written)
            source_read += 4
            ram_written += block & ~3
            for b in range(chunk_blocks):
                if (output + b + 1) * block > partition:
                    return Reference("fill-out-of-partition", writes, source_read, ram_written)
                if fail_after is not None and writes >= fail_after:
                    return Reference("mock-write-error", writes + 1, source_read, ram_written)
                writes += 1
            if output + chunk_blocks > 0xFFFFFFFF:
                return Reference("block-counter-overflow", writes, source_read, ram_written)
            output += chunk_blocks
            cursor = nxt + 4
        else:
            # 0xCAC3 at 0x9af30 leaves the cursor immediately after the
            # current header and ignores total_sz.  0xCAC4 checks total_sz,
            # then advances by the low 32 bits of chunk_data (ADD w24,uxtw).
            if kind == 0xCAC4 and total != 12:
                return Reference("crc-chunk-size", writes, source_read, ram_written)
            if output + chunk_blocks > 0xFFFFFFFF:
                return Reference("block-counter-overflow", writes, source_read, ram_written)
            output += chunk_blocks
            cursor = nxt
            if kind == 0xCAC4:
                if chunk_data > 0xFFFFFFFFFFFFFFFF - nxt:
                    return Reference("source-overflow", writes, source_read, ram_written)
                advance = chunk_data & 0xFFFFFFFF
                if advance > len(data) - nxt:
                    return Reference("crc-truncated", writes, source_read, ram_written)
                cursor = nxt + advance
    if output != total_blocks:
        return Reference("total-blocks-mismatch", writes, source_read, ram_written)
    return Reference("ok", writes, source_read, ram_written)


def reference_gpt_header(data: bytes, partition: int, block: int,
                         repair_enabled: bool = True) -> Reference:
    if len(data) < 92:
        return Reference("short-header")
    if data[:8] != b"EFI PART":
        return Reference("magic")
    header_size = u32(data, 12)
    if header_size < 92:
        return Reference("header-size-small")
    if header_size > block or header_size > len(data):
        return Reference("header-size-large")
    tmp = bytearray(data[:header_size])
    expected = u32(tmp, 16)
    tmp[16:20] = b"\0" * 4
    if (zlib.crc32(tmp) & 0xFFFFFFFF) != expected:
        return Reference("crc")
    if u64(data, 40) > partition // block:
        return Reference("current-lba")
    if u64(data, 48) > partition // block:
        return Reference("backup-lba")
    if u32(data, 24) != 1 and not repair_enabled:
        return Reference("revision")
    if u32(data, 84) != 128:
        return Reference("entry-size")
    if u32(data, 80) > 128:
        return Reference("entry-count")
    return Reference("ok")


def expect(case: Case) -> Reference:
    if case.kind == "sparse":
        return reference_sparse(case.data, case.partition, case.io_block, case.fail_after)
    if case.kind == "gpt-header":
        return reference_gpt_header(case.data, case.partition, case.io_block)
    if case.kind == "gpt-repair":
        # Repair cases are judged by real-instruction write traces, not merely a
        # Boolean parser result.  Their primary header must still be valid.
        primary = case.data[case.io_block:2 * case.io_block]
        ref = reference_gpt_header(primary, case.partition, case.io_block)
        if not ref.accepted:
            return ref
        count = u32(primary, 80)
        shape = case.note.split("shape=", 1)[-1]
        index = 1 if count == 1 and shape == "nonempty" else 0
        if shape == "nonempty" and count > 1:
            index = count
        elif shape == "second_empty":
            index = 1
        bad = index == 0
        return Reference("zero-index-underflow" if bad else "within-entry-array",
                         ram_written=16)
    raise ValueError(case.kind)
