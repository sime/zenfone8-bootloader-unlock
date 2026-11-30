#!/usr/bin/env python3
"""Emulate raw ZF10 .52 conversion and epilogue instructions with Unicorn.

Only instructions already present in the hashed target are emulated.  No
firmware is generated or executed on a device.  Epilogue tests stop in the
intentional failure loop or before the normal tail branch; neither test claims
that a target crash or controlled RET occurred.
"""
from __future__ import annotations

import hashlib
import json

import capstone
import unicorn
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_W0,
    UC_ARM64_REG_X8, UC_ARM64_REG_X19, UC_ARM64_REG_X20, UC_ARM64_REG_X30,
)

from common import (
    CANARY, EXPECTED_SHA256, INITIAL_LR, LAYOUTS, RESULTS, TARGET,
    first_touch, input_values,
)

LOOP_START = 0x26A0
LOOP_END = 0x26B8
FRAME_ADDRESS = 0x408000
SOURCE_ADDRESS = 0x500000
SOURCE_MAP_SIZE = 0x10000
STACK_ADDRESS = 0x400000
STACK_SIZE = 0x20000
PAGE_SIZE = 0x1000
FILL_BYTE = 0xA5


def align_up(value: int, alignment: int = PAGE_SIZE) -> int:
    return (value + alignment - 1) & -alignment


def u64(frame: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(frame[offset:offset + 8], "little")


def put_u64(frame: bytearray, offset: int, value: int) -> None:
    frame[offset:offset + 8] = value.to_bytes(8, "little")


def source_byte(index: int) -> int:
    """Match host_model.c exactly: deterministic printable non-NUL ASCII."""
    return 0x21 + (index * 17) % 90


def source_for(n: int) -> bytes:
    return bytes(source_byte(i) for i in range(n)) + b"\0"


def reference_convert(initial: bytes, dest: int, source: bytes) -> bytearray:
    """Independent byte-level reference for the real STRH instruction sequence."""
    expected = bytearray(initial)
    index = 0
    while source[index] != 0:
        expected[dest + 2 * index] = source[index]
        expected[dest + 2 * index + 1] = 0
        index += 1
    expected[dest + 2 * index] = 0
    expected[dest + 2 * index + 1] = 0
    return expected


def new_machine(image: bytes) -> Uc:
    emu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    emu.mem_map(0, align_up(len(image)))
    emu.mem_write(0, image)
    emu.mem_map(STACK_ADDRESS, STACK_SIZE)
    emu.mem_map(SOURCE_ADDRESS, SOURCE_MAP_SIZE)
    return emu


def initial_frame(layout: dict, extra: int = 0x20) -> bytearray:
    frame = bytearray([FILL_BYTE]) * (layout["frame_size"] + extra)
    put_u64(frame, layout["canary"], CANARY)
    put_u64(frame, layout["lr"], INITIAL_LR)
    return frame


def run_conversion(image: bytes, layout: dict, n: int) -> dict:
    emu = new_machine(image)
    initial = initial_frame(layout)
    source = source_for(n)
    emu.mem_write(FRAME_ADDRESS, bytes(initial))
    emu.mem_write(SOURCE_ADDRESS, source)
    emu.reg_write(UC_ARM64_REG_SP, FRAME_ADDRESS)
    emu.reg_write(UC_ARM64_REG_X19, FRAME_ADDRESS + layout["dest"])
    emu.reg_write(UC_ARM64_REG_X20, SOURCE_ADDRESS)
    emu.reg_write(UC_ARM64_REG_X8, 0)
    writes: list[dict] = []

    def on_write(uc: Uc, access: int, address: int, size: int, value: int, _user) -> None:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        writes.append({"pc": pc, "address": address, "size": size, "value": value})

    emu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    emu.emu_start(LOOP_START, LOOP_END, count=5 * n + 8)
    assert emu.reg_read(UC_ARM64_REG_PC) == LOOP_END
    assert emu.reg_read(UC_ARM64_REG_X8) == n

    expected_writes = []
    for index in range(n):
        expected_writes.append({
            "pc": 0x26A8,
            "address": FRAME_ADDRESS + layout["dest"] + 2 * index,
            "size": 2,
            "value": source[index],
        })
    expected_writes.append({
        "pc": 0x26B4,
        "address": FRAME_ADDRESS + layout["dest"] + 2 * n,
        "size": 2,
        "value": 0,
    })
    assert writes == expected_writes, (layout["key"], n, writes, expected_writes)

    actual = bytes(emu.mem_read(FRAME_ADDRESS, len(initial)))
    expected = reference_convert(initial, layout["dest"], source)
    assert actual == bytes(expected), (layout["key"], n)

    canary = u64(actual, layout["canary"])
    saved_lr = u64(actual, layout["lr"])
    canary_n = first_touch(layout, "canary")
    lr_n = first_touch(layout, "lr")
    canary_touched = n >= canary_n
    lr_touched = n >= lr_n
    lr_full = n >= lr_n + 4
    assert (canary == CANARY) != canary_touched
    assert (saved_lr == INITIAL_LR) != lr_touched
    assert lr_full == (n >= lr_n + 4)

    if lr_full:
        constrained_lr = bytearray(8)
        for index in range(4):
            constrained_lr[2 * index] = source_byte(lr_n + index)
        assert actual[layout["lr"]:layout["lr"] + 8] == bytes(constrained_lr)
        assert all(constrained_lr[index] != 0 for index in (0, 2, 4, 6))
        assert all(constrained_lr[index] == 0 for index in (1, 3, 5, 7))

    epilogue = ("0x119c-before-saved-LR-load" if canary != CANARY
                else "saved-LR-load-eligible")
    dispatch_reachable = any(n <= maximum for maximum in layout["max_suffixes"])
    is_maximum = n in layout["max_suffixes"]
    if layout["key"] != "asus_lock":
        # All suffixes shorter than a threshold leave the slot untouched.
        if canary_n > max(layout["max_suffixes"]):
            assert not any(maximum >= canary_n for maximum in layout["max_suffixes"])
    elif is_maximum:
        assert canary != CANARY and lr_full

    return {
        "layout": layout["key"],
        "n": n,
        "dispatch_reachable_at_this_length": dispatch_reachable,
        "is_dispatch_maximum": is_maximum,
        "output_bytes": 2 * n + 2,
        "write_count": len(writes),
        "canary_first_touch_n": canary_n,
        "lr_first_touch_n": lr_n,
        "canary_hex": f"{canary:016x}",
        "canary_matches_guard": canary == CANARY,
        "saved_lr_hex": f"{saved_lr:016x}",
        "saved_lr_little_endian_hex": actual[layout["lr"]:layout["lr"] + 8].hex(),
        "saved_lr_touched": lr_touched,
        "saved_lr_fully_overwritten": lr_full,
        "epilogue_consequence": epilogue,
        "interpretation": (
            "memory value only; normal epilogue does not load the corrupted LR"
            if canary != CANARY else "saved LR remains the initial sentinel"
        ),
    }


def run_asus_epilogue(image: bytes, layout: dict, n: int) -> dict:
    """Run 0xa47c8 onward using the post-conversion frame from the real loop."""
    conversion_emu = new_machine(image)
    initial = initial_frame(layout)
    source = source_for(n)
    conversion_emu.mem_write(FRAME_ADDRESS, bytes(initial))
    conversion_emu.mem_write(SOURCE_ADDRESS, source)
    conversion_emu.reg_write(UC_ARM64_REG_X19, FRAME_ADDRESS + layout["dest"])
    conversion_emu.reg_write(UC_ARM64_REG_X20, SOURCE_ADDRESS)
    conversion_emu.reg_write(UC_ARM64_REG_X8, 0)
    conversion_emu.emu_start(LOOP_START, LOOP_END, count=5 * n + 8)
    converted = bytes(conversion_emu.mem_read(FRAME_ADDRESS, len(initial)))

    emu = new_machine(image)
    emu.mem_write(FRAME_ADDRESS, converted)
    emu.reg_write(UC_ARM64_REG_SP, FRAME_ADDRESS)
    emu.reg_write(UC_ARM64_REG_X30, INITIAL_LR)
    trace: list[int] = []
    failure_iterations = 0
    stopped_at_normal_restore = False

    def on_code(uc: Uc, address: int, _size: int, _user) -> None:
        nonlocal failure_iterations, stopped_at_normal_restore
        trace.append(address)
        if address == 0x11A8:
            # Deterministic lock/debug stub: force 0x18c0 == 0 and skip its BL.
            uc.reg_write(UC_ARM64_REG_W0, 0)
            uc.reg_write(UC_ARM64_REG_PC, 0x11AC)
        if address == 0x11F4:
            failure_iterations += 1
            if failure_iterations == 3:
                uc.emu_stop()
        if address == 0xA47DC:
            # LDP at 0xa47d8 has executed; stop before its tail branch/RET.
            stopped_at_normal_restore = True
            uc.emu_stop()

    emu.hook_add(UC_HOOK_CODE, on_code)
    emu.emu_start(0xA47C8, 0, count=160)
    canary = u64(converted, layout["canary"])
    if canary == CANARY:
        assert stopped_at_normal_restore, (n, [hex(x) for x in trace])
        assert 0xA47D8 in trace
        assert 0x119C not in trace
        assert emu.reg_read(UC_ARM64_REG_X30) == INITIAL_LR
        outcome = "saved-LR-LDP-executed; stopped-before-tail-branch"
    else:
        assert failure_iterations == 3, (n, [hex(x) for x in trace])
        assert 0xA4848 in trace and 0x119C in trace
        assert 0xA47D8 not in trace
        assert 0x11F8 not in trace
        outcome = "canary-mismatch->0x119c; intentional-loop-prevents-LR-restore"
    return {
        "layout": layout["key"],
        "n": n,
        "canary_hex": f"{canary:016x}",
        "failure_loop_iterations_observed": failure_iterations,
        "saved_lr_restore_instruction_executed": 0xA47D8 in trace,
        "saved_x30_after_stop_hex": f"{emu.reg_read(UC_ARM64_REG_X30):016x}",
        "post_11f8_ret_path_reached": 0x11F8 in trace,
        "outcome": outcome,
        "trace_hex": [f"{address:x}" for address in trace],
    }


def main() -> None:
    image = TARGET.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    assert digest == EXPECTED_SHA256
    cases = []
    epilogues = []
    for layout in LAYOUTS:
        for n in input_values(layout):
            cases.append(run_conversion(image, layout, n))
        if layout["key"] == "asus_lock":
            for n in (first_touch(layout, "canary") - 1,
                      first_touch(layout, "canary"),
                      max(layout["max_suffixes"])):
                epilogues.append(run_asus_epilogue(image, layout, n))

    # Ordinary fastboot maxima must stay below the named handlers' thresholds.
    for case in cases:
        if case["is_dispatch_maximum"] and case["layout"] != "asus_lock":
            assert case["canary_matches_guard"]
            assert not case["saved_lr_touched"]
            assert case["epilogue_consequence"] == "saved-LR-load-eligible"

    result = {
        "target_sha256": digest,
        "capstone_version": capstone.__version__,
        "unicorn_version": unicorn.__version__,
        "emulated_conversion": {
            "start": LOOP_START,
            "stop_before": LOOP_END,
            "machine_code_sha256": hashlib.sha256(image[LOOP_START:LOOP_END]).hexdigest(),
            "register_setup": "x19=dest, x20=source, x8=0, as required by 0x269c and callers",
            "validation": "every STRH address/value and every resulting frame byte checked against an independent reference",
        },
        "epilogue_emulation": {
            "start": 0xA47C8,
            "external_stub": "at 0x11a8 set w0=0 and skip BL 0x18c0 to select 0x11f0 deterministically",
            "normal_stop": "0xa47dc after saved-LR LDP and before tail branch",
            "failure_stop": "after three observations of 0x11f4; no post-loop RET path",
        },
        "cases": cases,
        "asus_lock_epilogues": epilogues,
        "limitations": [
            "Synthetic lengths are not claims of dispatcher reachability.",
            "A corrupted saved-LR memory value is not a demonstration of RET/PC control.",
            "The deliberate failure-loop emulation is not a target-device crash test.",
            "No authorization or unlock-state transition is emulated.",
        ],
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    output = RESULTS / "unicorn_results.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    maximum_cases = [case for case in cases if case["is_dispatch_maximum"]]
    print(f"Unicorn passed: {len(cases)} conversion cases; {len(maximum_cases)} maximum-command cases")
    for case in maximum_cases:
        print(f"  {case['layout']} n={case['n']}: canary_match={case['canary_matches_guard']} "
              f"lr_touched={case['saved_lr_touched']} lr_full={case['saved_lr_fully_overwritten']}")
    print(f"  asus-lock epilogues: {len(epilogues)} (including three-pass intentional failure loops)")
    print(f"wrote {output}")


if __name__ == "__main__":
    main()
