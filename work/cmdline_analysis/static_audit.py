#!/usr/bin/env python3
"""Raw Capstone assertions and bounded caller/global-access inventory.

No decompiler, target execution, or generated firmware is used.  PE RVA equals
file offset in this target; ImageBase is zero for all addresses in this audit.
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG

from common import (
    CANARY, COMMAND_TABLE, EXPECTED_SHA256, GENERATED, LAYOUTS, RESULTS,
    TARGET, TEXT_HI, TEXT_LO, public_layout,
)

MASK64 = (1 << 64) - 1
DIRECT_25D8 = {
    0x53880, 0x828FC, 0x833A8, 0xA14AC, 0xA1A98, 0xA33F4,
    0xA4600, 0xA4CE8, 0xA81A8, 0xA8620, 0xA8828, 0xA8CE0,
    0xAB388, 0xAB788,
}
DIRECT_GETTER = 0x18830
UNLOCK_SETTER = 0x19070
UNLOCK_CRITICAL_SETTER = 0x191E0
CONVERSION_TAIL_THUNK = 0xAC66C
ASUSFWCK_GENERIC_CONVERTER = 0xAB33C
ASUSFWCK_GENERIC_CRC_CONVERTER = 0xAB764
EXPECTED_TAIL_THUNK_CALLERS = {0x9BC88, 0x9BCC0, 0x9E93C, 0xA37F4, 0xA7B50}
EXPECTED_ASUSFWCK_GENERIC_CALLERS = {0xA3C60, 0xA3C88}
EXPECTED_ASUSFWCK_CRC_CALLERS = {0xA3CCC, 0xA3D2C, 0xA3EF4, 0xA3FAC}
EXPECTED_STORAGE_HELPER_CALLERS = {
    0x55948, 0x56CE0, 0x56D38, 0x56D74, 0x58AE0, 0x58B38, 0x58B74,
    0x5B564, 0x5BC9C, 0x5E0C4, 0x811AC, 0x812DC, 0x81340, 0x813A4,
    0x81414, 0x8158C,
}

# Transcripts deliberately include the surrounding gates and epilogues, not
# just the six-instruction conversion loop.
DISASSEMBLY_RANGES = (
    (0x119C, 0x11FC, "stack_chk_failure_and_intentional_loop"),
    (0x235C, 0x244C, "bounded_prefix_compare"),
    (0x25D8, 0x26FC, "unbounded_byte_to_utf16_complete_function"),
    (0x9C278, 0x9C3B4, "dispatcher_truncation"),
    (0x9C5A4, 0x9C5EC, "dispatcher_prefix_and_argument_forwarding"),
    (0x9E7A8, 0x9E810, "protocol_pair_to_dispatcher"),
    (0x9C69C, 0x9C6C4, "prefix_length_helper"),
    (0xE05BC, 0xE05FC, "guard_constant_store"),
    (0xA45CC, 0xA484C, "asus_lock_complete_handler"),
    (0xA7B00, 0xA7C18, "shared_crc_hash_complete_handler"),
    (0xA818C, 0xA85CC, "update_cmdline_complete_handler"),
    (0xA8604, 0xA8804, "get_pmic_complete_handler"),
    (0xA8804, 0xA8A14, "write_pmic_complete_handler"),
    (0xA8CCC, 0xA8EB0, "force_dtid_complete_handler"),
    (0x2D9A0, 0x2DDAC, "force_dtid_denied_helper_complete"),
    (0xA8DCC, 0xA8EB0, "force_dtid_numeric_and_tail_detail"),
    (0x9E810, 0x9E940, "flash_entry_and_command_name_conversion"),
    (0xA1460, 0xA14D0, "metadata_name_72_byte_scan_and_conversion"),
    (0xA1A24, 0xA1AC0, "erase_entry_and_conversion"),
    (0x9BB18, 0x9BD24, "set_active_gates_and_conversions"),
    (0xA324C, 0xA3420, "getvar_relevant_conversion_paths"),
    (0xA3758, 0xA3814, "crc32check_entry_and_conversion"),
    (0xA4B40, 0xA4D08, "partition_entry_and_conversion"),
    (0xA3C20, 0xA3D3C, "asusfwck_bounded_formatted_inputs"),
    (0xA3EAC, 0xA3F14, "asusfwck_second_bounded_loop"),
    (0xAB33C, 0xAB3A0, "generic_converter_frame"),
    (0xAB764, 0xAB7A8, "generic_crc_converter_frame"),
    (0x53540, 0x535C0, "non_table_storage_helper_prologue"),
    (0x53778, 0x538BC, "non_table_storage_helper_conversion"),
    (0x82854, 0x82920, "storage_string_72_byte_rejection"),
    (0x83240, 0x833B8, "storage_second_string_rejection_and_conversion"),
    (0x18830, 0x18888, "cached_unlock_getter"),
    (0x19070, 0x191E0, "cached_unlock_setter"),
    (0x18D40, 0x18E80, "unlock_setter_direct_callers"),
    (0x1D514, 0x1D580, "separate_device_state_initialization_writes"),
    (0xAC52C, 0xAC544, "shared_handler_prologue_and_a0_epilogue_thunks"),
    (0xAC660, 0xAC674, "guard_and_conversion_tail_thunks"),
    (0xABF88, 0xABF94, "guard_compare_thunk"),
    (0xAC704, 0xAC70C, "f0_epilogue_thunk"),
    (0xAC924, 0xAC92C, "110_epilogue_thunk"),
    (0xACB64, 0xACB78, "pmic_force_prologue_thunk"),
)

# address, expected mnemonic, operands with all whitespace removed
INSTRUCTION_ASSERTIONS = (
    (0x26A0, "ldrb", "w9,[x20,x8]"),
    (0x26A4, "cbz", "w9,#0x26b4"),
    (0x26A8, "strh", "w9,[x19,x8,lsl#1]"),
    (0x26AC, "add", "x8,x8,#1"),
    (0x26B0, "b", "#0x26a0"),
    (0x26B4, "strh", "wzr,[x19,x8,lsl#1]"),
    (0x9C2A8, "cmp", "x0,#0x40"),
    (0x9C2B0, "csel", "x21,x0,x8,lo"),
    (0x9C2B8, "strb", "wzr,[x1,x21]"),
    (0x9C5BC, "ldr", "w2,[x20,#0x10]"),
    (0x9C5DC, "add", "x0,x19,x9"),
    (0x9C5E4, "blr", "x8"),
    (0x9E7E8, "ldp", "x0,x1,[x19]"),
    (0x9E7EC, "bl", "#0x9c278"),
    (0xE05DC, "adrp", "x8,#0x121000"),
    (0xE05E0, "mov", "w9,#-0x3f3f3f40"),
    (0xE05E4, "str", "x9,[x8]"),
    (0xAC52C, "adrp", "x8,#0x121000"),
    (0xAC530, "mov", "x19,x0"),
    (0xAC534, "ldr", "x8,[x8]"),
    (0xAC53C, "add", "sp,sp,#0xa0"),
    (0xAC540, "ret", ""),
    (0xAC660, "mov", "x19,x0"),
    (0xAC664, "ldr", "x8,[x8]"),
    (0xAC66C, "mov", "x0,x19"),
    (0xAC670, "b", "#0x25d8"),
    (0xACB64, "adrp", "x8,#0x121000"),
    (0xACB68, "add", "x1,sp,#8"),
    (0xACB6C, "mov", "x20,x0"),
    (0xACB70, "ldr", "x8,[x8]"),
    (0xABF88, "ldr", "x9,[x9]"),
    (0xABF8C, "cmp", "x9,x8"),
    (0xAC704, "add", "sp,sp,#0xf0"),
    (0xAC924, "add", "sp,sp,#0x110"),
    (0x11A0, "mov", "w8,#1"),
    (0x11A4, "str", "w8,[sp,#0xc]"),
    (0x11F0, "ldr", "w8,[sp,#0xc]"),
    (0x11F4, "cbnz", "w8,#0x11f0"),
    (0xA45CC, "sub", "sp,sp,#0xa0"),
    (0xA45D0, "stp", "x30,x19,[sp,#0x90]"),
    (0xA45E0, "str", "x8,[sp,#0x88]"),
    (0xA45F8, "add", "x1,sp,#0x40"),
    (0xA4600, "bl", "#0x25d8"),
    (0xA47CC, "ldr", "x8,[sp,#0x88]"),
    (0xA47D0, "bl", "#0xabf88"),
    (0xA47D4, "b.ne", "#0xa4848"),
    (0xA47D8, "ldp", "x30,x19,[sp,#0x90]"),
    (0xA4848, "bl", "#0x119c"),
    (0xA7B00, "sub", "sp,sp,#0xf0"),
    (0xA7B04, "stp", "x30,x19,[sp,#0xe0]"),
    (0xA7B0C, "str", "x8,[sp,#0xd8]"),
    (0xA7B4C, "add", "x1,sp,#0x48"),
    (0xA7B50, "bl", "#0xac66c"),
    (0xA7C00, "ldr", "x8,[sp,#0xd8]"),
    (0xA7C0C, "ldp", "x30,x19,[sp,#0xe0]"),
    (0xA7C14, "bl", "#0x119c"),
    (0xA818C, "sub", "sp,sp,#0xf0"),
    (0xA8190, "str", "x30,[sp,#0xd0]"),
    (0xA8194, "stp", "x20,x19,[sp,#0xe0]"),
    (0xA819C, "add", "x1,sp,#8"),
    (0xA81A4, "str", "x8,[sp,#0xc8]"),
    (0xA81A8, "bl", "#0x25d8"),
    (0xA856C, "ldr", "x8,[sp,#0xc8]"),
    (0xA8578, "ldp", "x20,x19,[sp,#0xe0]"),
    (0xA857C, "ldr", "x30,[sp,#0xd0]"),
    (0xA85C8, "bl", "#0x119c"),
    (0xA8604, "sub", "sp,sp,#0x110"),
    (0xA8608, "str", "x29,[sp,#0xe0]"),
    (0xA860C, "stp", "x30,x21,[sp,#0xf0]"),
    (0xA8618, "str", "x8,[sp,#0xd8]"),
    (0xA8620, "bl", "#0x25d8"),
    (0xA8634, "bl", "#0x137d0"),
    (0xA8640, "bl", "#0x1ae10"),
    (0xA864C, "bl", "#0x1ae60"),
    (0xA87DC, "ldr", "x8,[sp,#0xd8]"),
    (0xA87E8, "ldp", "x20,x19,[sp,#0x100]"),
    (0xA87EC, "ldp", "x30,x21,[sp,#0xf0]"),
    (0xA87F0, "ldr", "x29,[sp,#0xe0]"),
    (0xA8800, "bl", "#0x119c"),
    (0xA8804, "sub", "sp,sp,#0x110"),
    (0xA8808, "stp", "x29,x30,[sp,#0xe0]"),
    (0xA8818, "add", "x1,sp,#8"),
    (0xA8824, "str", "x8,[sp,#0xd8]"),
    (0xA8828, "bl", "#0x25d8"),
    (0xA8844, "bl", "#0x137d0"),
    (0xA8850, "bl", "#0x1ae10"),
    (0xA885C, "bl", "#0x1ae60"),
    (0xA89EC, "ldr", "x8,[sp,#0xd8]"),
    (0xA89F8, "ldp", "x20,x19,[sp,#0x100]"),
    (0xA89FC, "ldp", "x22,x21,[sp,#0xf0]"),
    (0xA8A00, "ldp", "x29,x30,[sp,#0xe0]"),
    (0xA8A10, "bl", "#0x119c"),
    (0xA8CCC, "sub", "sp,sp,#0xf0"),
    (0xA8CD0, "str", "x30,[sp,#0xd0]"),
    (0xA8CD4, "stp", "x20,x19,[sp,#0xe0]"),
    (0xA8CDC, "str", "x8,[sp,#0xc8]"),
    (0xA8CE0, "bl", "#0x25d8"),
    (0xA8CE4, "bl", "#0x137d0"),
    (0xA8CF0, "bl", "#0x1ae10"),
    (0xA8CFC, "bl", "#0x1ae60"),
    (0xA8D08, "bl", "#0x2d9a0"),
    (0xA8D58, "bl", "#0xac998"),
    (0xA8DCC, "mov", "w0,w19"),
    (0xA8E8C, "ldr", "x8,[sp,#0xc8]"),
    (0xA8E98, "ldp", "x20,x19,[sp,#0xe0]"),
    (0xA8E9C, "ldr", "x30,[sp,#0xd0]"),
    (0xA8EAC, "bl", "#0x119c"),
    (0x2D9B4, "mov", "w8,wzr"),
    (0x2D9B8, "str", "w8,[sp,#0x44]"),
    (0x2DD58, "ldr", "w3,[sp,#0x44]"),
    (0x2DD68, "add", "x2,x2,#0xbac"),
    (0x2DD74, "bl", "#0x5774"),
    (0xA1494, "cmp", "x8,#0x48"),
    (0xA1498, "b.eq", "#0xa1658"),
    (0xA14A8, "add", "x1,sp,#0x120"),
    (0xA14AC, "bl", "#0x25d8"),
    (0x8289C, "sub", "x8,x0,#0x48"),
    (0x828A0, "cmn", "x8,#0x4a"),
    (0x828A4, "b.hi", "#0x828f4"),
    (0x828FC, "bl", "#0x25d8"),
    (0x832F4, "sub", "x8,x0,#0x48"),
    (0x832F8, "cmn", "x8,#0x4a"),
    (0x832FC, "b.hi", "#0x833a0"),
    (0x833A8, "bl", "#0x25d8"),
    (0x53550, "str", "x8,[sp,#0x288]"),
    (0x5387C, "add", "x1,sp,#0x88"),
    (0x53880, "bl", "#0x25d8"),
    (0x18848, "ldrb", "w8,[x8,#0x13d]"),
    (0x190B0, "strb", "w8,[x1,#0xd]"),
    (0x190BC, "bl", "#0x12480"),
    (0x1D530, "strb", "w8,[x9]"),
    (0x1D548, "strb", "w8,[x9]"),
)


def norm(value: str) -> str:
    return value.replace(" ", "")


def c_string(image: bytes, address: int) -> bytes:
    end = image.index(0, address)
    return image[address:end]


def maybe_one(md: Cs, image: bytes, address: int):
    decoded = list(md.disasm(image[address:address + 4], address, count=1))
    if len(decoded) == 1 and decoded[0].size == 4:
        return decoded[0]
    return None


def one(md: Cs, image: bytes, address: int):
    decoded = maybe_one(md, image, address)
    assert decoded is not None, hex(address)
    return decoded


def immediate_target(insn) -> int | None:
    if insn.mnemonic not in {"bl", "b"} or not insn.operands:
        return None
    operand = insn.operands[0]
    return operand.imm if operand.type == ARM64_OP_IMM else None


def bounded_global_accesses(md: Cs, image: bytes):
    """Straight-line constant propagation; deliberately not an indirect-CFG proof."""
    constants: dict[str, int] = {}
    stores_to_guard = []
    cached_byte_accesses = []
    targets = {0x121000, 0x2B313D, 0x2B313E}
    for address in range(TEXT_LO, TEXT_HI, 4):
        insn = maybe_one(md, image, address)
        if insn is None:
            constants.clear()
            continue
        ops = insn.operands
        computed = None
        if insn.mnemonic == "adrp" and len(ops) == 2 and ops[1].type == ARM64_OP_IMM:
            computed = (insn.reg_name(ops[0].reg), ops[1].imm & MASK64)
        elif (insn.mnemonic == "add" and len(ops) == 3 and
              ops[0].type == ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM):
            source = insn.reg_name(ops[1].reg)
            if source in constants:
                computed = (insn.reg_name(ops[0].reg), (constants[source] + ops[2].imm) & MASK64)
        elif (insn.mnemonic == "mov" and len(ops) == 2 and
              ops[0].type == ops[1].type == ARM64_OP_REG):
            source = insn.reg_name(ops[1].reg)
            if source in constants:
                computed = (insn.reg_name(ops[0].reg), constants[source])

        is_store = insn.mnemonic.startswith("str") or insn.mnemonic.startswith("stp")
        for operand in ops:
            if operand.type != ARM64_OP_MEM:
                continue
            base = insn.reg_name(operand.mem.base)
            if base not in constants:
                continue
            effective = (constants[base] + operand.mem.disp) & MASK64
            record = {
                "address": address, "instruction": f"{insn.mnemonic} {insn.op_str}",
                "effective_address": effective,
            }
            if effective == 0x121000 and is_store:
                stores_to_guard.append(record)
            if effective in targets - {0x121000}:
                record["kind"] = "store" if is_store else "load"
                cached_byte_accesses.append(record)

        try:
            _, written = insn.regs_access()
        except Exception:
            written = []
        for register in written:
            constants.pop(insn.reg_name(register), None)
        if computed:
            constants[computed[0]] = computed[1]
        if insn.mnemonic in {"b", "ret", "br", "bl", "blr"}:
            constants.clear()
    return stores_to_guard, cached_byte_accesses


def main():
    image = TARGET.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    assert digest == EXPECTED_SHA256, (digest, EXPECTED_SHA256)
    assert image[0x121000:0x121008] == CANARY.to_bytes(8, "little")
    # Every converted pair has a zero high byte, including the terminator.
    # The second saved-canary byte is 0xc0, so touching that pair necessarily
    # changes the canary regardless of the non-NUL source alphabet.
    assert image[0x121001] != 0
    assert c_string(image, 0xF6BAC) == b" androidboot.pre-ftm=%d "

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    for address, mnemonic, operands in INSTRUCTION_ASSERTIONS:
        insn = one(md, image, address)
        assert insn.mnemonic == mnemonic, (hex(address), insn.mnemonic, mnemonic)
        assert norm(insn.op_str) == norm(operands), (hex(address), insn.op_str, operands)

    direct_calls: dict[int, list[int]] = {
        0x25D8: [], DIRECT_GETTER: [], UNLOCK_SETTER: [], UNLOCK_CRITICAL_SETTER: [],
        CONVERSION_TAIL_THUNK: [], ASUSFWCK_GENERIC_CONVERTER: [],
        ASUSFWCK_GENERIC_CRC_CONVERTER: [], 0x53540: [],
    }
    tail_25d8 = []
    for address in range(TEXT_LO, TEXT_HI, 4):
        insn = maybe_one(md, image, address)
        if insn is None:
            continue
        target = immediate_target(insn)
        if target is None:
            continue
        if insn.mnemonic == "bl" and target in direct_calls:
            direct_calls[target].append(address)
        if insn.mnemonic == "b" and target == 0x25D8:
            tail_25d8.append(address)
    assert set(direct_calls[0x25D8]) == DIRECT_25D8, direct_calls[0x25D8]
    assert tail_25d8 == [0xAC670], tail_25d8
    assert set(direct_calls[CONVERSION_TAIL_THUNK]) == EXPECTED_TAIL_THUNK_CALLERS
    assert set(direct_calls[ASUSFWCK_GENERIC_CONVERTER]) == EXPECTED_ASUSFWCK_GENERIC_CALLERS
    assert set(direct_calls[ASUSFWCK_GENERIC_CRC_CONVERTER]) == EXPECTED_ASUSFWCK_CRC_CALLERS
    assert set(direct_calls[0x53540]) == EXPECTED_STORAGE_HELPER_CALLERS

    entry_rows = []
    for index in range(100):
        name_pointer, handler = struct.unpack_from("<QQ", image, COMMAND_TABLE + 16 * index)
        entry_rows.append({
            "index": index, "name": c_string(image, name_pointer).decode("ascii"),
            "name_pointer": name_pointer, "handler": handler,
        })
    for layout in LAYOUTS:
        for index, prefix, expected_max in zip(layout["entries"], layout["prefixes"], layout["max_suffixes"]):
            row = entry_rows[index]
            assert row["name"] == prefix
            assert row["handler"] == layout["handler"]
            assert len(prefix.encode("ascii")) + expected_max == 64

    guard_stores, cached_accesses = bounded_global_accesses(md, image)
    assert [x["address"] for x in guard_stores] == [0xE05E4], guard_stores
    assert {x["address"] for x in cached_accesses} >= {0x18848, 0x190B0, 0x1D530, 0x1D548}

    generated = GENERATED / "static_disassembly.txt"
    with generated.open("w") as output:
        output.write(f"target={TARGET}\nsha256={digest}\n")
        output.write("address_convention=PE_RVA_equals_file_offset,ImageBase_zero\n")
        for start, end, label in DISASSEMBLY_RANGES:
            output.write(f"\n=== {label} {start:#x}..{end:#x} ===\n")
            for insn in md.disasm(image[start:end], start):
                line = f"{insn.address:08x}  {insn.bytes.hex():8}  {insn.mnemonic:8} {insn.op_str}"
                output.write(line.rstrip() + "\n")

    result = {
        "target": str(TARGET.relative_to(TARGET.parents[2])),
        "sha256": digest,
        "method": "raw Capstone 4-byte-aligned scan and bounded straight-line constant propagation",
        "coverage_limit": "No claim is made about unmodeled indirect flows beyond the explicit fastboot paths.",
        "conversion_loop": {
            "start": 0x26A0, "end_after_terminator": 0x26B8,
            "machine_code_sha256": hashlib.sha256(image[0x26A0:0x26B8]).hexdigest(),
            "output_bytes_for_n_input_bytes": "2*n+2",
            "source_reads": "one nonzero byte per character, then the terminating zero",
        },
        "dispatcher": {
            "logical_limit_complete_command": 64,
            "protocol_pair_load": 0x9E7E8,
            "length_clamp": [0x9C2A8, 0x9C2B0],
            "terminator_store": 0x9C2B8,
            "argument_forwarding": 0x9C5DC,
            "receive_allocation_not_equated_to_64": True,
        },
        "guard": {
            "address": 0x121000,
            "initial_value": CANARY,
            "initial_bytes_hex": image[0x121000:0x121008].hex(),
            "statically_resolved_stores": guard_stores,
        },
        "layouts": [public_layout(layout) for layout in LAYOUTS],
        "direct_bl_0x25d8_sites": direct_calls[0x25D8],
        "direct_tail_b_0x25d8_sites": tail_25d8,
        "direct_bl_0xac66c_conversion_thunk_sites": direct_calls[CONVERSION_TAIL_THUNK],
        "direct_bl_0xab33c_sites": direct_calls[ASUSFWCK_GENERIC_CONVERTER],
        "direct_bl_0xab764_sites": direct_calls[ASUSFWCK_GENERIC_CRC_CONVERTER],
        "direct_bl_0x53540_sites": direct_calls[0x53540],
        "cached_unlock_getter_0x18830_direct_callers": direct_calls[DIRECT_GETTER],
        "unlock_setter_0x19070_direct_callers": direct_calls[UNLOCK_SETTER],
        "unlock_critical_setter_0x191e0_direct_callers": direct_calls[UNLOCK_CRITICAL_SETTER],
        "cached_unlock_byte_accesses": cached_accesses,
        "force_dtid_denied_helper": {
            "entry": 0x2D9A0, "format_address": 0xF6BAC,
            "format_ascii": c_string(image, 0xF6BAC).decode("ascii"),
            "local_value": 0, "format_call": 0x2DD74,
            "interpretation": "RAM command-line formatting only; no DTID persistence or unlock setter call in this helper",
        },
        "other_caller_bounds": [
            {"site": 0x9E93C, "path": "flash command name", "dest": 0x288, "canary": 0x318, "first_canary_n": 72, "source_limit": "<0x48 and dispatch suffix <=58"},
            {"site": 0xA14AC, "path": "metadata record name", "dest": 0x120, "canary": 0x318, "first_canary_n": 252, "source_limit": "NUL required among first 72 bytes; maximum 71"},
            {"site": 0xA1A98, "path": "erase", "dest": 0x58, "canary": 0x2E8, "first_canary_n": 328, "source_limit": "<0x48 and dispatch suffix <=58"},
            {"site": 0x9BC88, "path": "set_active", "dest": 0x20, "canary": 0xB8, "first_canary_n": 76, "source_limit": "dispatch suffix <=54 plus shorter local checks"},
            {"site": 0x9BCC0, "path": "set_active", "dest": 0x18, "canary": 0xB8, "first_canary_n": 80, "source_limit": "dispatch suffix <=54 plus shorter local checks"},
            {"site": 0xA33F4, "path": "getvar derived name", "dest": 0x18, "canary": 0xA8, "first_canary_n": 72, "source_limit": "<0x48 and dispatch suffix <=57"},
            {"site": 0xA37F4, "path": "oem crc32check_", "dest": 0x58, "canary": 0xE8, "first_canary_n": 72, "source_limit": "dispatch suffix <=49"},
            {"site": 0xA4CE8, "path": "oem partition; source starts at suffix+1", "dest": 0x28, "canary": 0xB8, "first_canary_n": 72, "source_limit": "at most 50 source bytes"},
            {"site": 0xAB388, "path": "generic helper; direct callers in oem asusfwck pass fixed asusfwck_a/b", "dest": 0x128, "canary": 0x1B8, "first_canary_n": 72, "source_limit": "10 for proven direct calls"},
            {"site": 0xAB788, "path": "generic CRC helper; asusfwck formatted names", "dest": 0x8, "canary": 0x98, "first_canary_n": 72, "source_limit": "snprintf-like bound 0x1e, at most 29 characters"},
            {"site": 0x828FC, "path": "non-table storage string helper", "dest": 0x28, "canary": 0xB8, "first_canary_n": 72, "source_limit": "length <72 before conversion"},
            {"site": 0x833A8, "path": "non-table storage string helper", "dest": 0x10, "canary": 0xB8, "first_canary_n": 84, "source_limit": "length <72 before conversion"},
            {"site": 0x53880, "path": "non-table storage helper; original x0 also has fields read through +0x110", "dest": 0x88, "canary": 0x288, "first_canary_n": 256, "source_limit": "no conversion-length guard at this site", "fastboot_reachability": "not established; no direct table-handler caller of enclosing 0x53540 found", "resolution": "coverage limit, not a safety conclusion"},
        ],
        "static_disassembly": str(generated.relative_to(GENERATED.parent)),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "static_results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"static audit passed: {len(INSTRUCTION_ASSERTIONS)} instruction assertions; "
          f"{len(DIRECT_25D8)} direct conversion sites; {len(LAYOUTS)} emulated layouts")
    print(f"wrote {RESULTS / 'static_results.json'}")
    print(f"wrote {generated}")


if __name__ == "__main__":
    main()
