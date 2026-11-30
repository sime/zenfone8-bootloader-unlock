#!/usr/bin/env python3
"""Shared constants for the ZF10 .52 command-line conversion audit."""
from __future__ import annotations

from pathlib import Path

ANALYSIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = ANALYSIS_DIR.parent.parent
TARGET = REPO_ROOT / "work" / "raw" / "zf10_52_linuxloader.efi"
RESULTS = ANALYSIS_DIR / "results"
GENERATED = ANALYSIS_DIR / "generated"
EXPECTED_SHA256 = "c6367be5b3647094b66e25a8cd95e6c53f07a1a3f2fa2d6f04a42a910c90930b"
CANARY = 0x00000000C0C0C0C0
INITIAL_LR = 0x1122334455667788
TEXT_LO = 0x1000
TEXT_HI = 0x121000
COMMAND_TABLE = 0x1062D8

# Offsets are from the handler's SP after its own allocation.  A suffix of n
# non-NUL input bytes occupies [dest, dest + 2*n + 2), including the UTF-16 NUL.
# The first-touch value is the n at which a slot starts changing; it can be the
# terminator rather than an input character.  Fully replacing an 8-byte slot
# aligned to converted pairs requires first_touch + 4 bytes of input.
LAYOUTS = (
    {
        "key": "shared_crc_hash",
        "display": "oem crc32_ / oem hash_ (shared body)",
        "entries": (70, 71),
        "prefixes": ("oem crc32_", "oem hash_"),
        "max_suffixes": (54, 55),
        "handler": 0xA7B00,
        "conversion": 0xA7B50,
        "conversion_route": "0xac66c -> 0x25d8",
        "frame_size": 0xF0,
        "dest": 0x48,
        "canary": 0xD8,
        "lr": 0xE0,
        "canary_check": 0xA7C04,
        "saved": {"x30": 0xE0, "x19": 0xE8},
        "requested": True,
    },
    {
        "key": "update_cmdline",
        "display": "oem update-cmdline_",
        "entries": (76,),
        "prefixes": ("oem update-cmdline_",),
        "max_suffixes": (45,),
        "handler": 0xA818C,
        "conversion": 0xA81A8,
        "conversion_route": "direct BL 0x25d8; prologue uses 0xac660",
        "frame_size": 0xF0,
        "dest": 0x8,
        "canary": 0xC8,
        "lr": 0xD0,
        "canary_check": 0xA8570,
        "saved": {"x30": 0xD0, "x20": 0xE0, "x19": 0xE8},
        "requested": True,
    },
    {
        "key": "get_pmic",
        "display": "oem get-pmic-reg_",
        "entries": (79,),
        "prefixes": ("oem get-pmic-reg_",),
        "max_suffixes": (47,),
        "handler": 0xA8604,
        "conversion": 0xA8620,
        "conversion_route": "direct BL 0x25d8; prologue uses 0xacb64",
        "frame_size": 0x110,
        "dest": 0x8,
        "canary": 0xD8,
        "lr": 0xF0,
        "canary_check": 0xA87E0,
        "saved": {"x30": 0xF0, "x21": 0xF8, "x20": 0x100, "x19": 0x108, "x29": 0xE0},
        "requested": True,
    },
    {
        "key": "write_pmic",
        "display": "oem write-pmic-reg_",
        "entries": (80,),
        "prefixes": ("oem write-pmic-reg_",),
        "max_suffixes": (45,),
        "handler": 0xA8804,
        "conversion": 0xA8828,
        "conversion_route": "direct BL 0x25d8",
        "frame_size": 0x110,
        "dest": 0x8,
        "canary": 0xD8,
        "lr": 0xE8,
        "canary_check": 0xA89F0,
        "saved": {"x30": 0xE8, "x29": 0xE0, "x22": 0xF0, "x21": 0xF8, "x20": 0x100, "x19": 0x108},
        "requested": True,
    },
    {
        "key": "force_dtid",
        "display": "oem force-dtid_",
        "entries": (87,),
        "prefixes": ("oem force-dtid_",),
        "max_suffixes": (49,),
        "handler": 0xA8CCC,
        "conversion": 0xA8CE0,
        "conversion_route": "direct BL 0x25d8; prologue uses 0xacb64",
        "frame_size": 0xF0,
        "dest": 0x8,
        "canary": 0xC8,
        "lr": 0xD0,
        "canary_check": 0xA8E90,
        "saved": {"x30": 0xD0, "x20": 0xE0, "x19": 0xE8},
        "requested": True,
    },
    {
        "key": "asus_lock",
        "display": "oem asus-lock (materially shorter related caller)",
        "entries": (27,),
        "prefixes": ("oem asus-lock",),
        "max_suffixes": (51,),
        "handler": 0xA45CC,
        "conversion": 0xA4600,
        "conversion_route": "direct BL 0x25d8",
        "frame_size": 0xA0,
        "dest": 0x40,
        "canary": 0x88,
        "lr": 0x90,
        "canary_check": 0xA47D0,
        "saved": {"x30": 0x90, "x19": 0x98},
        "requested": False,
    },
)

LAYOUT_BY_KEY = {layout["key"]: layout for layout in LAYOUTS}


def first_touch(layout: dict, slot: str) -> int:
    distance = layout[slot] - layout["dest"]
    if distance <= 0 or distance % 2:
        raise ValueError(f"slot {slot} is not forward and pair-aligned")
    return distance // 2


def input_values(layout: dict) -> list[int]:
    """Boundary, maximum-dispatch, and synthetic values used by both emulators."""
    canary_n = first_touch(layout, "canary")
    lr_n = first_touch(layout, "lr")
    maximum = max(layout["max_suffixes"])
    values = {0, 1, max(0, maximum - 1), maximum,
              canary_n - 1, canary_n, canary_n + 1,
              lr_n - 1, lr_n, lr_n + 1, lr_n + 4}
    if layout["key"] == "shared_crc_hash":
        values.update(layout["max_suffixes"])
    return sorted(values)


def public_layout(layout: dict) -> dict:
    result = {k: v for k, v in layout.items() if k not in {"saved", "requested"}}
    result["saved"] = dict(layout["saved"])
    result["canary_first_touch_n"] = first_touch(layout, "canary")
    result["lr_first_touch_n"] = first_touch(layout, "lr")
    result["lr_fully_overwritten_n"] = first_touch(layout, "lr") + 4
    result["canary_reachable_by_dispatch"] = any(
        maximum >= result["canary_first_touch_n"] for maximum in layout["max_suffixes"]
    )
    result["lr_reachable_by_dispatch"] = any(
        maximum >= result["lr_first_touch_n"] for maximum in layout["max_suffixes"]
    )
    return result
