#!/usr/bin/env python3
"""Reproduce focused, read-only disassembly of the ZF10 .52 ABL mirror users.

The ABL PE has ImageBase zero. The reviewed .text RVAs equal raw file offsets.
This script parses bytes with Capstone; it never executes target code, contacts
hardware, or claims coverage beyond the selected regions.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN


EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
TEXT_START = 0x1000
TEXT_END = 0x121000

REGIONS = {
    "unlock_accessors": (0x18830, 0x188D0),
    "unlock_setter_dispatch": (0x18D30, 0x18DC8),
    "unlock_setters": (0x19070, 0x1934C),
    "fastboot_unlock": (0xA1DC4, 0xA1E70),
    "fastboot_unlock_critical": (0xA1F24, 0xA1FD0),
    "unlock_value_stub": (0xAC958, 0xAC960),
    # An observed branch, not complete analysis of the wider unlock protocol.
    "observed_unlock_worker_branch": (0xE1354, 0xE136C),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("region", choices=sorted(REGIONS))
    args = parser.parse_args()

    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected SHA-256: {digest}")
    start, end = REGIONS[args.region]
    if not (TEXT_START <= start < end <= TEXT_END) or (start | end) & 3:
        raise SystemExit("invalid aligned range in verified .text")

    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    print(f"sha256={digest}")
    print(f"region={args.region} rva={start:#x}..{end - 1:#x} "
          f"file_offset={start:#x}..{end - 1:#x}")
    for insn in md.disasm(data[start:end], start):
        print((f"{insn.address:08x}: {insn.bytes.hex():8s}  "
               f"{insn.mnemonic:8s} {insn.op_str}").rstrip())


if __name__ == "__main__":
    main()
