#!/usr/bin/env python3
"""Bound the literal-ASCII device-state search in the ZF10 .52 uefisecapp.

This checks exact case-insensitive byte substrings and retains generic "custom"
printable strings as a control. It does not claim coverage of encoded strings,
indirect consumers, or runtime behavior. No target code is executed.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
EXPECTED_SIZE = 0x2C000
EXPECTED_SHA256 = "b9fba1c7369d63347d989d3fa15c55b4d967eccd018c4057469f8cae6c02d536"
FOCUSED_MARKERS = (b"devinfo", b"avb", b"avb_custom_key", b"unlock")
EXPECTED_CUSTOM_STRINGS = {
    0x28754: b"TA_CUSTOM_PROPERTIES_NUM",
    0x289C0: b"ta_customProperties",
}


def offsets(haystack: bytes, needle: bytes) -> list[int]:
    result = []
    start = haystack.find(needle)
    while start >= 0:
        result.append(start)
        start = haystack.find(needle, start + 1)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image", type=Path, nargs="?",
        default=HERE.parent / "raw" / "zf10_52_uefisecapp.img",
    )
    args = parser.parse_args()
    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit(f"unexpected size/SHA-256: {len(data):#x}/{digest}")

    print(f"sha256={digest} size={len(data):#x}")
    lowered = data.lower()
    for marker in FOCUSED_MARKERS:
        hits = offsets(lowered, marker)
        if hits:
            raise SystemExit(f"unexpected focused marker {marker!r}: {hits!r}")
        print(f"focused_marker={marker.decode('ascii')} case_insensitive_ascii_hits=[]")

    custom_strings = {
        match.start(): match.group()
        for match in re.finditer(rb"[ -~]{4,}", data)
        if b"custom" in match.group().lower()
    }
    if custom_strings != EXPECTED_CUSTOM_STRINGS:
        raise SystemExit(f"unexpected generic custom strings: {custom_strings!r}")
    for offset, value in custom_strings.items():
        print(f"generic_custom_printable offset={offset:#x} value={value.decode('ascii')}")
    print(
        "PASS: bounded literal-ASCII search only; encoded strings, indirect "
        "consumers, and runtime behavior remain outside coverage."
    )


if __name__ == "__main__":
    main()
