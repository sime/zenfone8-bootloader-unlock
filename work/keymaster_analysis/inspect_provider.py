#!/usr/bin/env python3
"""Recover and disassemble VerifiedBootDxe in memory from the ZF10 .52 UEFI.

No PE or decompressed image is written. The source UEFI and selected structural
PE slice must match their pinned SHA-256 values before any result is printed.
Addresses are PE RVAs with ImageBase normalized to zero, matching the existing
ABL analysis reports. Requires Python 3 and Capstone 5 for AArch64.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

UEFI_SHA256 = "8ddc93ab162be155e4da5a0552d657e729acaae6f7d156c01912a9f02ce64c20"
PE_SHA256 = "916ef3141394e780007aebf850af6789ee6a6bbe43f17e2616d49fdb87e86a95"
VERIFIEDBOOT_DEBUG_PATH = (b"/QcomPkg/Drivers/VerifiedBootDxe/VerifiedBootDxe/"
                           b"DEBUG/VerifiedBootDxe.dll")
GZIP_SECTION_OFFSET = 0x49010
GZIP_SECTION_SIZE = 0x144192
EXPECTED_GZIP_PLAIN_SHA256 = "d2a09ac0323e46d161e1a55b07f274d4422daa9b8f366607b4640f9faabaf1f2"


def candidate_pes(data: bytes):
    """Yield (offset, structural size) for PE images with complete sections."""
    pos = 0
    while True:
        pos = data.find(b"MZ", pos)
        if pos < 0:
            return
        if pos + 0x40 <= len(data):
            pe_offset = struct.unpack_from("<I", data, pos + 0x3C)[0]
            pe = pos + pe_offset
            if pe_offset < 0x2000 and pe + 24 <= len(data) and data[pe:pe + 4] == b"PE\0\0":
                machine, section_count = struct.unpack_from("<HH", data, pe + 4)
                optional_size = struct.unpack_from("<H", data, pe + 20)[0]
                section_table = pe + 24 + optional_size
                end = 0
                if machine == 0xAA64 and section_table + 40 * section_count <= len(data):
                    for index in range(section_count):
                        raw_size, raw_offset = struct.unpack_from(
                            "<II", data, section_table + 40 * index + 16)
                        end = max(end, raw_offset + raw_size)
                    if 0 < end <= len(data) - pos:
                        yield pos, end
        pos += 2


def load_pe(blob: bytes):
    """Return an ImageBase-zero in-memory PE map and raw-offset mapping tables."""
    pe_offset = struct.unpack_from("<I", blob, 0x3C)[0]
    pe = pe_offset
    section_count = struct.unpack_from("<H", blob, pe + 6)[0]
    optional_size = struct.unpack_from("<H", blob, pe + 20)[0]
    image_size = struct.unpack_from("<I", blob, pe + 24 + 56)[0]
    section_table = pe + 24 + optional_size
    image = bytearray(image_size)
    mappings = []
    headers_size = struct.unpack_from("<I", blob, pe + 24 + 60)[0]
    image[:min(headers_size, len(blob), image_size)] = blob[:min(headers_size, len(blob), image_size)]
    for index in range(section_count):
        entry = section_table + 40 * index
        name = blob[entry:entry + 8].rstrip(b"\0").decode("ascii", "replace")
        virtual_size, virtual_address = struct.unpack_from("<II", blob, entry + 8)
        raw_size, raw_offset = struct.unpack_from("<II", blob, entry + 16)
        if raw_offset + raw_size > len(blob) or virtual_address + raw_size > image_size:
            raise ValueError("section exceeds structural PE or SizeOfImage")
        image[virtual_address:virtual_address + raw_size] = blob[raw_offset:raw_offset + raw_size]
        mappings.append({
            "name": name, "rva": virtual_address, "virtual_size": virtual_size,
            "raw_offset": raw_offset, "raw_size": raw_size,
        })
    return bytes(image), mappings


def recover_verifiedboot(source: bytes) -> dict[str, object]:
    """Recover the pinned provider without writing a PE or firmware volume."""
    source_hash = hashlib.sha256(source).hexdigest()
    if source_hash != UEFI_SHA256:
        raise ValueError(f"unexpected UEFI SHA-256: {source_hash}")
    section = source[GZIP_SECTION_OFFSET:GZIP_SECTION_OFFSET + GZIP_SECTION_SIZE]
    if int.from_bytes(section[:3], "little") != len(section) or section[3] != 2:
        raise ValueError("GUID-defined section header/size mismatch")
    if section[24:26] != b"\x1f\x8b":
        raise ValueError("expected gzip stream at section data offset 0x18")
    decompressed = gzip.decompress(section[24:])
    plain_hash = hashlib.sha256(decompressed).hexdigest()
    if plain_hash != EXPECTED_GZIP_PLAIN_SHA256:
        raise ValueError(f"unexpected decompressed FV SHA-256: {plain_hash}")

    matches = []
    for offset, size in candidate_pes(decompressed):
        blob = decompressed[offset:offset + size]
        if hashlib.sha256(blob).hexdigest() == PE_SHA256:
            matches.append((offset, blob))
    if len(matches) != 1:
        raise ValueError(f"expected one VerifiedBootDxe hash match, got {len(matches)}")
    pe_offset, blob = matches[0]
    if VERIFIEDBOOT_DEBUG_PATH not in blob:
        raise ValueError("hash-matched PE lacks the VerifiedBootDxe embedded debug path")
    image, mappings = load_pe(blob)
    return {
        "image": image,
        "structural_pe": blob,
        "pe_offset": pe_offset,
        "decompressed_sha256": plain_hash,
        "mappings": mappings,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("uefi", type=Path)
    parser.add_argument("--start", type=lambda s: int(s, 0), default=0x15A4)
    parser.add_argument("--end", type=lambda s: int(s, 0), default=0x1B00)
    args = parser.parse_args()

    try:
        recovered = recover_verifiedboot(args.uefi.read_bytes())
    except ValueError as error:
        raise SystemExit(str(error)) from error
    image = recovered["image"]
    blob = recovered["structural_pe"]
    if not (0 <= args.start < args.end <= len(image)):
        raise SystemExit(f"requested RVA range outside SizeOfImage={len(image):#x}")

    print(f"uefi_sha256={UEFI_SHA256}")
    print(f"guid_defined_section_file_offset={GZIP_SECTION_OFFSET:#x} size={GZIP_SECTION_SIZE:#x}")
    print(f"decompressed_fv_sha256={recovered['decompressed_sha256']}")
    print(f"verifiedboot_pe_offset_in_decompressed_fv={recovered['pe_offset']:#x}")
    print(f"verifiedboot_pe_size={len(blob):#x} sha256={PE_SHA256}")
    for item in recovered["mappings"]:
        print("section {name}: rva={rva:#x} virtual_size={virtual_size:#x} "
              "raw_offset={raw_offset:#x} raw_size={raw_size:#x}".format(**item))
    print(f"disassembly_rva={args.start:#x}..{args.end - 1:#x}")
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    for insn in md.disasm(image[args.start:args.end], args.start):
        print((f"{insn.address:08x}: {insn.bytes.hex():8s}  "
               f"{insn.mnemonic:8s} {insn.op_str}").rstrip())


if __name__ == "__main__":
    main()
