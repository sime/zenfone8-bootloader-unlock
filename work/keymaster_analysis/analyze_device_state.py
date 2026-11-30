#!/usr/bin/env python3
"""Verify focused ZF10 .52 device-state conclusions with static assertions.

Inputs are hash-pinned recovered artifacts. The script disassembles bytes but
never executes target code or contacts a device. Any assertion mismatch is
fatal, so a successful run is evidence only for the exact artifacts below.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import struct
from typing import Iterable

import capstone

from inspect_provider import PE_SHA256, UEFI_SHA256, recover_verifiedboot


HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw"
EXPECTED = {
    "keymaster": (
        413_696,
        "11273404d1eee4a9193674ebc79991318bc576e9950a5986887184cf4d4eccc7",
    ),
    "uefi": (
        0x29E000,
        UEFI_SHA256,
    ),
    "verifiedboot": (
        0xF000,
        PE_SHA256,
    ),
    "abl": (
        2_949_136,
        "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b",
    ),
}
TA_ANALYSIS_BASE = 0x100000
TA_FILE_DELTA = -TA_ANALYSIS_BASE + 0x1000
TA_HANDLERS = {
    "read_0x202": (0x11A8D4, 0x11ABE4),
    "write_0x203": (0x11ABE4, 0x11AEF4),
}
FORBIDDEN_FIELD_IMMEDIATES = {
    0xD, 0xE, 0x94, 0x98, 0x800, 0xEC8, 0xD72, 0xD73,
}


class VerificationFailure(RuntimeError):
    pass


class Evidence:
    def __init__(self) -> None:
        self.checks: list[dict[str, object]] = []

    @staticmethod
    def normalize(value: object) -> object:
        if isinstance(value, int):
            return hex(value)
        if isinstance(value, (list, tuple)):
            return [Evidence.normalize(item) for item in value]
        if isinstance(value, dict):
            return {key: Evidence.normalize(item) for key, item in value.items()}
        return value

    def equal(self, check_id: str, actual: object, expected: object) -> None:
        passed = actual == expected
        self.checks.append({
            "id": check_id,
            "passed": passed,
            "expected": self.normalize(expected),
            "actual": self.normalize(actual),
        })
        if not passed:
            raise VerificationFailure(
                f"{check_id}: expected {expected!r}, got {actual!r}"
            )

    def absent(self, check_id: str, values: Iterable[object], forbidden: set[object]) -> None:
        present = sorted(set(values) & forbidden)
        self.equal(check_id, present, [])


def verify_artifact(data: bytes, artifact: str) -> dict[str, object]:
    size, digest = EXPECTED[artifact]
    actual = hashlib.sha256(data).hexdigest()
    if len(data) != size or actual != digest:
        raise VerificationFailure(
            f"{artifact}: expected size/hash {size}/{digest}, got {len(data)}/{actual}"
        )
    return {"size": size, "sha256": actual, "hash_verified": True}


def verified_bytes(path: Path, artifact: str) -> tuple[bytes, dict[str, object]]:
    data = path.read_bytes()
    return data, verify_artifact(data, artifact)


def decoder(skipdata: bool = False) -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = skipdata
    return md


def disassemble(
    data: bytes, start: int, end: int, *, ta_addresses: bool = False
) -> dict[int, capstone.CsInsn]:
    offset = start + TA_FILE_DELTA if ta_addresses else start
    length = end - start
    if offset < 0 or offset + length > len(data) or length <= 0 or length % 4:
        raise VerificationFailure(f"invalid disassembly range {start:#x}..{end:#x}")
    instructions = list(decoder().disasm(data[offset:offset + length], start))
    addresses = [insn.address for insn in instructions]
    expected = list(range(start, end, 4))
    if addresses != expected:
        raise VerificationFailure(
            f"incomplete/misaligned disassembly at {start:#x}..{end:#x}: "
            f"decoded {len(instructions)} of {length // 4} instructions"
        )
    return {insn.address: insn for insn in instructions}


def expect_insn(
    evidence: Evidence,
    instructions: dict[int, capstone.CsInsn],
    address: int,
    mnemonic: str,
    op_str: str,
    label: str,
) -> None:
    insn = instructions[address]
    evidence.equal(f"{label}.mnemonic@{address:#x}", insn.mnemonic, mnemonic)
    evidence.equal(f"{label}.operands@{address:#x}", insn.op_str, op_str)


def direct_bl_calls(
    data: bytes, start: int, end: int
) -> dict[int, list[int]]:
    """Four-byte-aligned direct-BL census; skip undecodable data words."""
    calls: dict[int, list[int]] = defaultdict(list)
    for insn in decoder(skipdata=True).disasm(data[start:end], start):
        if insn.mnemonic != "bl" or not insn.operands:
            continue
        operand = insn.operands[0]
        if operand.type == capstone.arm64.ARM64_OP_IMM:
            calls[operand.imm].append(insn.address)
    return dict(calls)


def immediate_values(instructions: dict[int, capstone.CsInsn]) -> set[int]:
    values: set[int] = set()
    for insn in instructions.values():
        for operand in insn.operands:
            if operand.type == capstone.arm64.ARM64_OP_IMM:
                values.add(operand.imm)
    return values


def ta_elf_file_offset(data: bytes, virtual_address: int) -> int:
    """Map one linked ELF virtual address through its file-backed PT_LOAD."""
    program_offset = struct.unpack_from("<Q", data, 0x20)[0]
    entry_size, entry_count = struct.unpack_from("<HH", data, 0x36)
    for index in range(entry_count):
        fields = struct.unpack_from(
            "<IIQQQQQQ", data, program_offset + index * entry_size
        )
        kind, _, offset, va, _, file_size, _, _ = fields
        if kind == 1 and va <= virtual_address < va + file_size:
            return offset + virtual_address - va
    raise VerificationFailure(f"unmapped TA ELF virtual address {virtual_address:#x}")


def verify_ta_storage_imports(data: bytes, evidence: Evidence) -> dict[str, object]:
    """Bind the two PLT stubs to qsee_stor_* through ELF JMPREL records."""
    dynamic_offset = ta_elf_file_offset(data, 0x5E000)
    dynamic: dict[int, int] = {}
    for index in range(0x130 // 16):
        tag, value = struct.unpack_from("<qQ", data, dynamic_offset + index * 16)
        if tag == 0:
            break
        dynamic[tag] = value
    for tag, expected in ((4, 0x603E0), (5, 0x61308), (6, 0x607B0),
                          (0x17, 0x5FB40), (2, 0x8A0), (10, 0x982)):
        evidence.equal(f"ta.dynamic_tag_{tag:#x}", dynamic.get(tag), expected)

    hash_offset = ta_elf_file_offset(data, dynamic[4])
    _, symbol_count = struct.unpack_from("<II", data, hash_offset)
    symbol_offset = ta_elf_file_offset(data, dynamic[6])
    string_offset = ta_elf_file_offset(data, dynamic[5])
    symbols = []
    for index in range(symbol_count):
        name_offset = struct.unpack_from("<I", data, symbol_offset + index * 24)[0]
        end = data.find(b"\0", string_offset + name_offset,
                        string_offset + dynamic[10])
        if end < 0:
            raise VerificationFailure(f"unterminated TA dynamic symbol {index}")
        symbols.append(data[string_offset + name_offset:end].decode("ascii"))

    relocations = {}
    relocation_offset = ta_elf_file_offset(data, dynamic[0x17])
    for index in range(dynamic[2] // 24):
        where, info, _ = struct.unpack_from(
            "<QQq", data, relocation_offset + index * 24
        )
        symbol_index, relocation_type = info >> 32, info & 0xFFFFFFFF
        name = symbols[symbol_index]
        if name in ("qsee_stor_read_sectors", "qsee_stor_write_sectors"):
            relocations[name] = (where, symbol_index, relocation_type)
    evidence.equal(
        "ta.qsee_stor_import_relocations",
        relocations,
        {
            "qsee_stor_read_sectors": (0x5B1E8, 110, 0x402),
            "qsee_stor_write_sectors": (0x5B1F0, 6, 0x402),
        },
    )
    stubs = disassemble(data, 0x1003C0, 0x1003E0, ta_addresses=True)
    for address, mnemonic, operands in (
        (0x1003C4, "ldr", "x17, [x16, #0x1e8]"),
        (0x1003D4, "ldr", "x17, [x16, #0x1f0]"),
    ):
        expect_insn(evidence, stubs, address, mnemonic, operands, "ta.storage_import_stubs")
    return {
        name: {
            "got_analysis_va": values[0] + TA_ANALYSIS_BASE,
            "dynamic_symbol_index": values[1],
            "relocation_type": values[2],
        }
        for name, values in relocations.items()
    }


def analyze_ta(data: bytes, evidence: Evidence) -> dict[str, object]:
    imports = verify_ta_storage_imports(data, evidence)
    dispatch = []
    for index in range(89):
        offset = 0x5C5E0 + index * 16
        command, flags, handler = struct.unpack_from("<IIQ", data, offset)
        dispatch.append({
            "index": index,
            "file_offset": offset,
            "command": command,
            "flags": flags,
            "stored_handler_elf_va": handler,
            "analysis_va": handler + TA_ANALYSIS_BASE,
        })
    selected = {row["command"]: row for row in dispatch if row["command"] in (0x202, 0x203)}
    evidence.equal("ta.dispatch.entry_count", len(dispatch), 89)
    evidence.equal("ta.dispatch.unique_commands", len({r["command"] for r in dispatch}), 86)
    evidence.equal("ta.dispatch.selected_commands", sorted(selected), [0x202, 0x203])
    evidence.equal(
        "ta.dispatch.0x202",
        (selected[0x202]["file_offset"], selected[0x202]["flags"], selected[0x202]["stored_handler_elf_va"]),
        (0x5C720, 0x100, 0x1A8D4),
    )
    evidence.equal(
        "ta.dispatch.0x203",
        (selected[0x203]["file_offset"], selected[0x203]["flags"], selected[0x203]["stored_handler_elf_va"]),
        (0x5C730, 0x100, 0x1ABE4),
    )
    boot_state_entry = next(row for row in dispatch if row["command"] == 0x208)
    evidence.equal(
        "ta.dispatch.0x208_set_boot_state",
        (boot_state_entry["file_offset"], boot_state_entry["flags"],
         boot_state_entry["stored_handler_elf_va"]),
        (0x5C770, 0, 0xBBD0),
    )

    output_handlers: dict[str, object] = {}
    for name, (start, end) in TA_HANDLERS.items():
        insns = disassemble(data, start, end, ta_addresses=True)
        evidence.equal(f"ta.{name}.instruction_count", len(insns), (end - start) // 4)
        evidence.absent(
            f"ta.{name}.decoded_field_immediates_absent",
            immediate_values(insns),
            FORBIDDEN_FIELD_IMMEDIATES,
        )
        output_handlers[name] = {
            "analysis_va": [start, end],
            "file_offsets": [start + TA_FILE_DELTA, end + TA_FILE_DELTA],
            "decoded_instruction_count": len(insns),
            "field_immediates_absent": sorted(FORBIDDEN_FIELD_IMMEDIATES),
        }

    read = disassemble(data, *TA_HANDLERS["read_0x202"], ta_addresses=True)
    write = disassemble(data, *TA_HANDLERS["write_0x203"], ta_addresses=True)
    common = [
        (0x20, "cmp", "x1, #0xc"),
        (0x38, "cmp", "x8, #0xc"),
        (0x8C, "bl", "#0x11962c"),
        (0x9C, "bl", "#0x11d180"),
        (0xA4, "cmp", "x19, #0x10"),
        (0xAC, "cmp", "x19, #0xc"),
    ]
    for base, insns, label in (
        (0x11A8D4, read, "ta.read_0x202"),
        (0x11ABE4, write, "ta.write_0x203"),
    ):
        for delta, mnemonic, operands in common:
            expect_insn(evidence, insns, base + delta, mnemonic, operands, label)
        storage_delta = 0x278
        for delta, mnemonic, operands in (
            (0x17C, "cbz", f"x19, #{base + 0x1F4:#x}"),
            (0x19C, "bl", "#0x11d194"),
            (0x1A0, "lsl", "x21, x0, #4"),
            (0x1A4, "bl", "#0x11d194"),
            (0x1A8, "cmp", "x21, x20"),
            (0x1AC, "b.ls", f"#{base + 0x224:#x}"),
            (0x224, "mov", "x0, x19"),
            (0x228, "mov", "w1, w21"),
            (0x22C, "bl", "#0x119514"),
            (0x270, "and", "x2, x21, #0xfffffff0"),
            (0x274, "mov", "x1, x19"),
            (storage_delta, "bl", "#0x11d208" if base == 0x11A8D4 else "#0x11d2ac"),
            (storage_delta + 4, "cbz", f"w0, #{base + 0x2B4:#x}"),
            (storage_delta + 0x0C, "mov", "w2, w0"),
            (storage_delta + 0x10, "mov", "w8, #0xf8"),
            (storage_delta + 0x14, "mov", "x9, x22"),
            (storage_delta + 0x18, "mov", "w10, #0xff"),
            (storage_delta + 0x24, "strb", "w8, [x9, #8]!"),
            (storage_delta + 0x28, "strb", "w10, [x9, #3]"),
            (storage_delta + 0x2C, "strb", "w10, [x9, #2]"),
            (storage_delta + 0x30, "strb", "w10, [x9, #1]"),
            (storage_delta + 0x38, "b", f"#{base + 0x2C8:#x}"),
            (storage_delta + 0x50, "mov", "x0, x19"),
            (storage_delta + 0x54, "mov", "w1, w21"),
            (storage_delta + 0x58, "bl", "#0x1195ac"),
            (storage_delta + 0x5C, "mov", "w20, w0"),
        ):
            expect_insn(evidence, insns, base + delta, mnemonic, operands, label)
        # Only the lower-success arm clears response status. The lower-error
        # arm above writes f8 ff ff ff at response +8, i.e. 0xfffffff8 (-8),
        # before converging on the same cleanup call and handler return path.
        for delta in (0x2B8, 0x2BC, 0x2C0, 0x2C4):
            expect_insn(
                evidence, insns, base + delta, "strb", "wzr, [x8, #8]!" if delta == 0x2B8 else {
                    0x2BC: "wzr, [x8, #3]", 0x2C0: "wzr, [x8, #2]", 0x2C4: "wzr, [x8, #1]"
                }[delta], label,
            )

    dispatcher = disassemble(data, 0x10B0BC, 0x10B2F4, ta_addresses=True)
    for address, mnemonic, operands in (
        (0x10B1D0, "bl", "#0x10b2f4"),
        (0x10B1D4, "and", "w8, w20, #0xfffffffe"),
        (0x10B1D8, "cmp", "w8, #0x202"),
        (0x10B1DC, "b.ne", "#0x10b258"),
        (0x10B1E0, "ldr", "x8, [x19, #8]"),
        (0x10B1E4, "cmp", "x8, #0xc"),
        (0x10B1EC, "ldr", "x8, [x19]"),
        (0x10B1F0, "lsr", "w9, w0, #0x18"),
        (0x10B1F4, "lsr", "w10, w0, #0x10"),
        (0x10B1F8, "lsr", "w11, w0, #8"),
        (0x10B1FC, "strb", "w0, [x8, #8]!"),
        (0x10B200, "strb", "w9, [x8, #3]"),
        (0x10B204, "strb", "w10, [x8, #2]"),
        (0x10B208, "strb", "w11, [x8, #1]"),
    ):
        expect_insn(evidence, dispatcher, address, mnemonic, operands,
                    "ta.command_entry_response_overwrite")

    boot_state = disassemble(data, 0x10BBD0, 0x10BF30, ta_addresses=True)
    boot_state_getter = disassemble(data, 0x10BF30, 0x10BFA0, ta_addresses=True)
    for address, mnemonic, operands in (
        (0x10BC18, "adrp", "x21, #0x15c000"),
        (0x10BC1C, "ldrb", "w8, [x21, #0xa58]"),
        (0x10BC54, "cmp", "x20, #0x10"),
        (0x10BDA0, "adrp", "x19, #0x15c000"),
        (0x10BDA4, "add", "x19, x19, #0xa7c"),
        (0x10BE34, "strb", "w12, [x21, #0xa58]"),
    ):
        expect_insn(evidence, boot_state, address, mnemonic, operands,
                    "ta.set_boot_state_ram_globals")
    for address, mnemonic, operands in (
        (0x10BF40, "adrp", "x8, #0x15c000"),
        (0x10BF44, "ldrb", "w8, [x8, #0xa58]"),
        (0x10BF54, "add", "x8, x8, #0xa7c"),
        (0x10BF7C, "cset", "w2, eq"),
        (0x10BF80, "str", "w2, [x0]"),
    ):
        expect_insn(evidence, boot_state_getter, address, mnemonic, operands,
                    "ta.lock_getter_ram_globals")
    boot_state_calls = [
        insn.operands[0].imm
        for insns in (boot_state, boot_state_getter)
        for insn in insns.values()
        if insn.mnemonic == "bl"
        and insn.operands[0].type == capstone.arm64.ARM64_OP_IMM
    ]
    evidence.absent(
        "ta.set_boot_state_no_direct_device_state_or_sector_calls",
        boot_state_calls,
        {0x11A8D4, 0x11ABE4, 0x11D208, 0x11D2AC, 0x1003C0, 0x1003D0},
    )

    primitives = disassemble(data, 0x11D180, 0x11D300, ta_addresses=True)
    for address, mnemonic, operands in (
        (0x11D198, "mov", "w0, #0x200"),
        (0x11D268, "lsr", "w1, w0, #9"),
        (0x11D270, "lsr", "x2, x2, #9"),
        (0x11D25C, "mov", "w0, wzr"),
        (0x11D278, "bl", "#0x1003c0"),
        (0x11D29C, "mov", "w0, #-8"),
        (0x11D2C0, "lsr", "w1, w0, #9"),
        (0x11D2C8, "lsr", "x2, x2, #9"),
        (0x11D2D0, "bl", "#0x1003d0"),
        (0x11D2F4, "mov", "w0, #-8"),
    ):
        expect_insn(evidence, primitives, address, mnemonic, operands, "ta.storage_primitives")

    return {
        "dispatch_file_offset": 0x5C5E0,
        "dispatch_entry_format": "<IIQ",
        "dispatch_entry_count": 89,
        "selected_entries": selected,
        "set_boot_state_entry": boot_state_entry,
        "handlers": output_handlers,
        "declared_buffer_length_rule": "nonzero address and declared length >= 0x2000",
        "sector_size": 0x200,
        "sector_count": 16,
        "registered_and_transfer_bytes": 0x2000,
        "transport_bytes": 0x2000,
        "storage_import_relocations": imports,
        "read_call": "0x11d208 (external read stub 0x1003c0)",
        "write_call": "0x11d2ac (external write stub 0x1003d0)",
        "lower_storage_error_response_status": {
            "u32_before_cleanup_and_outer_dispatch": 0xFFFFFFF8,
            "signed": -8,
            "original_lower_error_replaced_by_generic_error": True,
            "handler_returns_shared_buffer_cleanup_result": True,
            "outer_dispatch_overwrites_response_plus_8_with_handler_return": True,
            "successful_cleanup_masks_lower_error_at_provider_boundary": True,
        },
        "disabled_read_primitive_returns_zero_without_reading": True,
        "set_boot_state": {
            "handler_analysis_va": 0x10BBD0,
            "lock_getter_analysis_va": 0x10BF30,
            "separate_ram_global_state": True,
            "no_direct_device_state_or_sector_calls_in_reviewed_functions": True,
        },
        "external_backend_boundary": True,
    }


def analyze_provider(data: bytes, evidence: Evidence) -> dict[str, object]:
    insns = disassemble(data, 0x15A4, 0x1AC4)
    for address, mnemonic, operands in (
        (0x16E0, "sxtb", "w24, w8"),
        (0x16E8, "tbz", "w24, #0x1f, #0x17a4"),
        (0x1640, "mov", "x0, x22"),
        (0x17C0, "mov", "w0, #0x2000"),
        (0x17D0, "mov", "w24, #0x2000"),
        (0x17F4, "bl", "#0x67c8"),
        (0x17FC, "cbz", "x0, #0x1974"),
        (0x1808, "mov", "w8, #0x202"),
        (0x1814, "mov", "w3, #0xc"),
        (0x181C, "mov", "w5, #0xc"),
        (0x1824, "stp", "w8, w19, [sp, #0x30]"),
        (0x1828, "str", "w24, [sp, #0x38]"),
        (0x1830, "blr", "x9"),
        (0x1838, "ldr", "w8, [sp, #0x28]"),
        (0x183C, "cbz", "w8, #0x19b0"),
        (0x1874, "mov", "w0, #0x2000"),
        (0x1884, "mov", "w22, #0x2000"),
        (0x18A8, "mov", "w9, #0x202"),
        (0x18C4, "stp", "w9, w19, [sp, #0x30]"),
        (0x18C8, "str", "w22, [sp, #0x38]"),
        (0x18D4, "blr", "x10"),
        (0x18DC, "ldr", "w8, [sp, #0x28]"),
        (0x18E0, "cbz", "w8, #0x1a14"),
        (0x19B0, "mov", "w3, " + "w21"),
        (0x19B4, "mov", "x0, x19"),
        (0x19B8, "mov", "w1, #0x2000"),
        (0x19BC, "mov", "x2, x20"),
        (0x19C0, "mov", "w20, #0x2000"),
        (0x19C4, "bl", "#0x4b90"),
        (0x19CC, "mov", "w8, #0x203"),
        (0x19D8, "mov", "x4, sp"),
        (0x19DC, "mov", "w3, #0xc"),
        (0x19E0, "mov", "w5, #0xc"),
        (0x19E4, "stp", "w8, w19, [sp, #0x10]"),
        (0x19EC, "str", "w20, [sp, #0x18]"),
        (0x19F0, "blr", "x9"),
        (0x19F4, "ldr", "w3, [sp, #8]"),
        (0x19FC, "cbnz", "x0, #0x1a04"),
        (0x1A00, "cbz", "w3, #0x1a28"),
        (0x1A20, "mov", "w3, #0x2000"),
        (0x1A24, "bl", "#0x4b90"),
        (0x1984, "mov", "x22, xzr"),
        (0x1988, "b", "#0x1a80"),
        (0x1A80, "cbz", "x19, #0x1a8c"),
        (0x1A8C, "cbnz", "x22, #0x162c"),
        (0x1ABC, "mov", "x22, xzr"),
    ):
        expect_insn(evidence, insns, address, mnemonic, operands, "provider.rw_device_state")

    template = data[0x97CC:0x97D8]
    evidence.equal("provider.response_template.bytes", template.hex(), "ffffffff0000000000000000")
    evidence.equal("provider.response_template.u32", struct.unpack("<3I", template), (0xFFFFFFFF, 0, 0))
    copy_min = disassemble(data, 0x4B90, 0x4BC0)
    for address, mnemonic, operands in (
        (0x4B9C, "cmp", "x1, x3"),
        (0x4BA0, "csel", "x19, x1, x3, lo"),
        (0x4BA8, "mov", "x2, x19"),
    ):
        expect_insn(evidence, copy_min, address, mnemonic, operands, "provider.copy_bound")
    policy = disassemble(data, 0x38E4, 0x3950)
    for address, mnemonic, operands in (
        (0x38F8, "bl", "#0x3828"),
        (0x3908, "mov", "w8, #0x8723"),
        (0x390C, "tst", "w0, w8"),
        (0x3910, "strb", "wzr, [x19]"),
        (0x3928, "mov", "x0, xzr"),
        (0x3930, "mov", "w0, #0x50"),
        (0x3938, "mov", "w8, #1"),
        (0x393C, "mov", "x0, xzr"),
        (0x3940, "strb", "w8, [x19]"),
    ):
        expect_insn(evidence, policy, address, mnemonic, operands,
                    "provider.security_state_response_policy")
    return {
        "rw_device_state_va": 0x15A4,
        "response_template_file_offset": 0x97CC,
        "response_template_u32": [0xFFFFFFFF, 0, 0],
        "request_and_response_lengths": 12,
        "allocation_and_transport_bytes": 0x2000,
        "write_sequence": ["0x202 read", "overlay caller bytes", "0x203 write"],
        "provider_checks": ["transport x0", "post-dispatch response word at +8"],
        "zero_status_preinitialized": True,
        "caller_overlay_is_bounded_by_destination_and_requested_lengths": True,
        "abl_sized_overlay_bytes": 0xEC8,
        "conditional_tail_bytes_for_abl_sized_overlay": 0x2000 - 0xEC8,
        "tail_preservation_limit": (
            "Only bytes actually obtained through the initial 0x202 read can be "
            "retained; a masked read error leaves their contents unestablished."
        ),
        "allocation_failure_pending_status_is_zero": True,
        "security_state_policy_helper": {
            "analysis_rva": 0x38E4,
            "security_state_helper": 0x3828,
            "tested_mask": 0x8723,
            "invalid_query_result_status": 0x50,
        },
        "alternate_devinfo_partition_helpers": {
            "read_partition_rva": 0x28CC,
            "write_partition_rva": 0x2A70,
            "durable_commit_established": False,
        },
    }


def analyze_abl(data: bytes, evidence: Evidence) -> dict[str, object]:
    calls = direct_bl_calls(data, 0x1000, 0x121000)
    expected_callers = {
        0x1E1B0: [0x4D20C],
        0x18970: [0x9D848],
        0x1DC10: [0x9ED3C],
        0x1DF50: [0xA1BEC],
        0x19070: [0x18DAC, 0x18E18],
        0x191E0: [0x18DBC, 0x18E3C],
        0x18D30: [0x81FD0, 0xE1368],
    }
    for target, expected in expected_callers.items():
        evidence.equal(f"abl.direct_bl_callers@{target:#x}", calls.get(target, []), expected)

    raw_pointer_refs = {}
    for target in (0x1E1B0, 0x18970, 0x1DC10, 0x1DF50):
        needle = struct.pack("<Q", target)
        hits = []
        start = data.find(needle)
        while start >= 0:
            hits.append(start)
            start = data.find(needle, start + 1)
        raw_pointer_refs[target] = hits
        evidence.equal(f"abl.raw_u64_function_pointer_refs@{target:#x}", hits, [])

    state_pointer = disassemble(data, 0x18970, 0x189C0)
    for address, mnemonic, operands in (
        (0x1898C, "adrp", "x8, #0x2b3000"),
        (0x18990, "add", "x8, x8, #0x130"),
        (0x18994, "str", "x8, [x9]"),
    ):
        expect_insn(evidence, state_pointer, address, mnemonic, operands, "abl.state_pointer_helper")
    consumer = disassemble(data, 0x9D844, 0x9D874)
    version_fields = []
    for insn in consumer.values():
        if insn.mnemonic == "add" and insn.op_str.startswith("x1, x8, #"):
            version_fields.append((insn.address, insn.operands[2].imm))
    evidence.equal(
        "abl.only_state_pointer_consumer_fields",
        version_fields,
        [(0x9D858, 0x10), (0x9D86C, 0x50)],
    )

    unlock_accessors = disassemble(data, 0x18830, 0x188D0)
    for address, mnemonic, operands in (
        (0x18844, "adrp", "x8, #0x2b3000"),
        (0x18848, "ldrb", "w8, [x8, #0x13d]"),
        (0x18894, "adrp", "x8, #0x2b3000"),
        (0x18898, "ldrb", "w8, [x8, #0x13e]"),
    ):
        expect_insn(evidence, unlock_accessors, address, mnemonic, operands,
                    "abl.unlock_accessors")

    unlock_setters = disassemble(data, 0x18D30, 0x18DC8)
    for address, mnemonic, operands in (
        (0x18DA8, "ldrb", "w0, [sp, #0x40]"),
        (0x18DAC, "bl", "#0x19070"),
        (0x18DB8, "ldrb", "w0, [sp, #0x40]"),
        (0x18DBC, "bl", "#0x191e0"),
    ):
        expect_insn(evidence, unlock_setters, address, mnemonic, operands,
                    "abl.unlock_setter_dispatch")
    unlock_setter_bodies = disassemble(data, 0x19070, 0x1934C)
    for address, mnemonic, operands in (
        (0x190AC, "add", "x1, x1, #0x130"),
        (0x190B0, "strb", "w8, [x1, #0xd]"),
        (0x190B4, "mov", "w0, #1"),
        (0x190B8, "mov", "w2, #0xec8"),
        (0x190BC, "bl", "#0x12480"),
        (0x1921C, "add", "x1, x1, #0x130"),
        (0x19220, "strb", "w8, [x1, #0xe]"),
        (0x19224, "mov", "w0, #1"),
        (0x19228, "mov", "w2, #0xec8"),
        (0x1922C, "bl", "#0x12480"),
    ):
        expect_insn(evidence, unlock_setter_bodies, address, mnemonic, operands,
                    "abl.full_state_unlock_writes")

    ordinary_unlock = disassemble(data, 0xA1DC4, 0xA1E70)
    for address, mnemonic, operands in (
        (0xA1DF0, "bl", "#0x18830"),
        (0xA1DF8, "cmp", "w8, #1"),
        (0xA1DFC, "b.ne", "#0xa1e18"),
        (0xA1E18, "mov", "w0, wzr"),
        (0xA1E1C, "bl", "#0xac958"),
    ):
        expect_insn(evidence, ordinary_unlock, address, mnemonic, operands,
                    "abl.fastboot_unlock_path")
    unlock_stub = disassemble(data, 0xAC958, 0xAC960)
    expect_insn(evidence, unlock_stub, 0xAC958, "mov", "w1, #1",
                "abl.fastboot_unlock_value")
    expect_insn(evidence, unlock_stub, 0xAC95C, "b", "#0x18d30",
                "abl.fastboot_unlock_dispatch")
    critical_unlock = disassemble(data, 0xA1F24, 0xA1FD0)
    for address, mnemonic, operands in (
        (0xA1F50, "bl", "#0x18880"),
        (0xA1F78, "mov", "w0, #1"),
        (0xA1F7C, "bl", "#0xac958"),
    ):
        expect_insn(evidence, critical_unlock, address, mnemonic, operands,
                    "abl.fastboot_critical_unlock_path")
    unlock_worker = disassemble(data, 0xE1354, 0xE136C)
    for address, mnemonic, operands in (
        (0xE1358, "bl", "#0x2d090"),
        (0xE135C, "cbz", "w0, #0xe17a4"),
        (0xE1360, "mov", "w0, wzr"),
        (0xE1364, "mov", "w1, #1"),
        (0xE1368, "bl", "#0x18d30"),
    ):
        expect_insn(evidence, unlock_worker, address, mnemonic, operands,
                    "abl.observed_unlock_worker")

    setter = disassemble(data, 0x1DC10, 0x1DF50)
    for address, mnemonic, operands in (
        (0x1DD14, "ldr", "w8, [sp, #0x44]"),
        (0x1DD18, "subs", "w8, w8, #0x801"),
        (0x1DD1C, "b.lo", "#0x1ddec"),
        (0x1DE10, "add", "x0, x9, #0x98"),
        (0x1DE20, "str", "w8, [x1, #0x94]"),
        (0x1DE24, "mov", "w0, #1"),
        (0x1DE28, "mov", "w2, #0xec8"),
        (0x1DE2C, "bl", "#0x12480"),
    ):
        expect_insn(evidence, setter, address, mnemonic, operands, "abl.custom_key_setter")
    setter_call_targets = [
        insn.operands[0].imm
        for insn in setter.values()
        if insn.mnemonic == "bl"
        and insn.operands[0].type == capstone.arm64.ARM64_OP_IMM
    ]
    evidence.absent("abl.custom_key_setter_unlock_setters_absent", setter_call_targets, {0x19070, 0x191E0})

    getter = disassemble(data, 0x1E1B0, 0x1E2F4)
    for address, mnemonic, operands in (
        (0x1E2AC, "add", "x8, x8, #0x1c4"),
        (0x1E2B0, "add", "x9, x8, #4"),
        (0x1E2B4, "str", "x9, [x10]"),
        (0x1E2B8, "ldr", "w8, [x8]"),
    ):
        expect_insn(evidence, getter, address, mnemonic, operands, "abl.custom_key_getter")
    fingerprint = disassemble(data, 0x4D1E0, 0x4D3BC)
    for address, mnemonic, operands in (
        (0x4D1E4, "cmp", "w0, #2"),
        (0x4D20C, "bl", "#0x1e1b0"),
        (0x4D334, "bl", "#0x87ecc"),
        (0x4D33C, "bl", "#0x87ff4"),
        (0x4D350, "bl", "#0x438c"),
    ):
        expect_insn(evidence, fingerprint, address, mnemonic, operands, "abl.recovery_fingerprint")

    return {
        "mirror_va": 0x2B3130,
        "mirror_size": 0xEC8,
        "custom_key_length_offset": 0x94,
        "custom_key_data_offset": 0x98,
        "custom_key_capacity": 0x800,
        "write_request_size": 0xEC8,
        "unlock_offsets": [0xD, 0xE],
        "unlock_accessors": {"unlock": 0x18830, "unlock_critical": 0x18880},
        "unlock_setters": {
            "dispatch": 0x18D30,
            "unlock": 0x19070,
            "unlock_critical": 0x191E0,
            "full_state_write_size": 0xEC8,
        },
        "fastboot_unlock_observations": {
            "ordinary_path": 0xA1DC4,
            "critical_path": 0xA1F24,
            "value_one_stub": 0xAC958,
            "worker": 0xE1354,
        },
        "unlock_byte_one_is_compared_as_unlocked": True,
        "raw_0x203_to_persistent_unlock_transition_established": False,
        "authorization_offsets": [0xD72, 0xD73],
        "direct_bl_callers": {target: callers for target, callers in expected_callers.items()},
        "raw_u64_function_pointer_references": raw_pointer_refs,
        "only_direct_state_pointer_consumer_fields": [0x10, 0x50],
        "established_custom_key_consumer": "recovery type 2 fingerprint hashing at 0x4d20c..0x4d350",
        "bounded_negative": (
            "No direct general-AVB key-selection or unlock caller was established. "
            "The scans do not exclude every possible indirect runtime data flow."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keymaster", type=Path, default=RAW / "zf10_52_keymaster.img")
    parser.add_argument("--uefi", type=Path, default=RAW / "zf10_52_uefi.img")
    parser.add_argument("--abl", type=Path, default=RAW / "zf10_52_linuxloader.efi")
    parser.add_argument("--json", type=Path, help="atomically write deterministic evidence JSON")
    args = parser.parse_args()

    evidence = Evidence()
    ta_data, ta_meta = verified_bytes(args.keymaster, "keymaster")
    uefi_data, uefi_meta = verified_bytes(args.uefi, "uefi")
    try:
        recovered = recover_verifiedboot(uefi_data)
    except ValueError as error:
        raise VerificationFailure(str(error)) from error
    vb_data = recovered["image"]
    vb_meta = verify_artifact(recovered["structural_pe"], "verifiedboot")
    evidence.equal(
        "verifiedboot.in_memory_and_structural_pe_match",
        hashlib.sha256(vb_data).hexdigest(), vb_meta["sha256"],
    )
    vb_meta.update({
        "recovered_in_memory": True,
        "pe_offset_in_decompressed_fv": recovered["pe_offset"],
        "decompressed_fv_sha256": recovered["decompressed_sha256"],
    })
    abl_data, abl_meta = verified_bytes(args.abl, "abl")
    result = {
        "schema": "zf10-52-device-state-static-evidence-v2",
        "artifacts": {
            "keymaster": ta_meta,
            "uefi": uefi_meta,
            "verifiedboot": vb_meta,
            "abl": abl_meta,
        },
        "coordinates": {
            "ta": (
                "stored ELF VA + 0x100000 = analysis VA; "
                "analysis VA - 0x100000 + 0x1000 = file offset"
            ),
            "verifiedboot": "ImageBase-zero in-memory PE RVA (sections have matching raw offsets here)",
            "abl": "ImageBase-zero PE RVA = file offset for reviewed .text ranges",
        },
        "keymaster": analyze_ta(ta_data, evidence),
        "verifiedboot": analyze_provider(vb_data, evidence),
        "abl": analyze_abl(abl_data, evidence),
        "unresolved": [
            "Persistent commit and concrete stored bytes below the external qsee_stor_* boundary.",
            "RPMB MAC/write-counter verification, replay rejection, atomicity, and rollback protection.",
            "Whether a lower storage failure occurs on any real device or firmware execution.",
            "Any externally supplied raw command reaching a persistent mirror mutation and later ABL reload.",
            "Every possible indirect runtime custom-key consumer outside the enumerated static audit.",
        ],
        "checks_passed": len(evidence.checks),
        "checks": evidence.checks,
    }
    encoded = json.dumps(result, indent=2) + "\n"
    if args.json:
        temporary = args.json.with_suffix(args.json.suffix + ".tmp")
        temporary.write_text(encoded)
        os.replace(temporary, args.json)
    print(
        f"PASS: {len(evidence.checks)} focused assertions; "
        f"TA=0x{ta_meta['sha256'][:16]}… VB=0x{vb_meta['sha256'][:16]}… "
        f"ABL=0x{abl_meta['sha256'][:16]}…"
    )
    print(
        "Established: fixed 0x2000-byte transport; no decoded field-aware TA validation; "
        "provider read/overlay/write; successful cleanup plus outer dispatch can mask lower errors."
    )
    print(
        "Status edge: the handler-local lower error is 0xfffffff8, but outer dispatch "
        "overwrites response +8 with the cleanup-derived handler return."
    )
    print("Unresolved: lower backend persistence, replay/rollback guarantees, and atomic commit.")


if __name__ == "__main__":
    try:
        main()
    except VerificationFailure as error:
        raise SystemExit(f"FAIL: {error}")
