#!/usr/bin/env python3
"""Reproduce focused, read-only static disassembly of the ZF10 .52 keymaster TA.

The ELF has a PT_LOAD segment with file offset 0x1000 and linked virtual
address 0. This analysis places that segment at 0x100000. The script reports
both analysis addresses and raw file offsets; it never executes TA code.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

EXPECTED_SHA256 = "11273404d1eee4a9193674ebc79991318bc576e9950a5986887184cf4d4eccc7"
ANALYSIS_BASE = 0x100000
TEXT_FILE_OFFSET = 0x1000
TEXT_VA = 0x100000
TEXT_SIZE = 0x59250

REGIONS = {
    # Entry/dispatcher, callback binder, and command-table-backed handlers.
    "command_entry": (0x10B0A4, 0x10B2F4),
    "callback_binder": (0x10B2F4, 0x10B4E4),
    "read_0x202": (0x11A8D4, 0x11ABE4),
    "write_0x203": (0x11ABE4, 0x11AEF4),
    # Diagnostic command-name jump tables, not a device-state parser.
    "command_name_mapper": (0x10D070, 0x10DD4C),
    # Keymaster boot-state implementation and device-info serialization.
    "km_set_boot_state": (0x10BBD0, 0x10C204),
    "device_info_serializer": (0x139724, 0x139A00),
    # Imported storage calls and their one-time initialization paths.
    "rpmb_buffer_and_fuse": (0x1194C0, 0x1196D0),
    "rpmb_primitives": (0x11D180, 0x11D400),
    "storage_security_checks": (0x11DA80, 0x11DC20),
    "storage_init": (0x11DB18, 0x11E060),
    "bti_veneers": (0x102480, 0x102540),
}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("image", type=Path)
    parser.add_argument("region", choices=sorted(REGIONS))
    parser.add_argument("--start", type=lambda s: int(s, 0))
    parser.add_argument("--end", type=lambda s: int(s, 0))
    args = parser.parse_args()

    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected SHA-256: {digest}")
    start, end = REGIONS[args.region]
    start = args.start if args.start is not None else start
    end = args.end if args.end is not None else end
    if not (TEXT_VA <= start < end <= TEXT_VA + TEXT_SIZE):
        raise SystemExit("requested range is outside the verified executable PT_LOAD")
    offset = TEXT_FILE_OFFSET + start - TEXT_VA
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    print(f"sha256={digest}")
    print(f"region={args.region} analysis_va={start:#x}..{end - 1:#x} "
          f"file_offset={offset:#x}..{offset + end - start - 1:#x}")
    for insn in md.disasm(data[offset:offset + end - start], start):
        print((f"{insn.address:08x}: {insn.bytes.hex():8s}  "
               f"{insn.mnemonic:8s} {insn.op_str}").rstrip())


if __name__ == "__main__":
    main()
