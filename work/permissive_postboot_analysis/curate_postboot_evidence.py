#!/usr/bin/env python3
"""Copy focused post-boot evidence out of large, regenerable analysis trees."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "evidence"

COPY_FILES = {
    "producer_analysis/DMClient/jadx/resources/AndroidManifest.xml":
        "DMClient/AndroidManifest.xml",
    "producer_analysis/DMClient/jadx/sources/com/asus/dm/c2dm/UnlockService.java":
        "DMClient/UnlockService.java",
    "producer_analysis/DMClient/UnlockService.fallback.java":
        "DMClient/UnlockService.fallback.java",
    "producer_analysis/DMClient/jadx/sources/e2/h.java":
        "DMClient/AuthorizationHelper.java",
    "producer_analysis/OpenBeta/jadx/resources/AndroidManifest.xml":
        "OpenBeta/AndroidManifest.xml",
    "producer_analysis/OpenBeta/jadx/sources/com/asus/unlockservice/IAsusUnlockService.java":
        "OpenBeta/IAsusUnlockService.java",
    "producer_analysis/OpenBeta/jadx_fallback/sources/com/asus/unlockservice/IAsusUnlockService.java":
        "OpenBeta/IAsusUnlockService.fallback.java",
    "producer_analysis/OpenBeta/jadx/sources/com/asus/openbeta2/utils/Utils.java":
        "OpenBeta/Utils.java",
    "producer_analysis/OpenBeta/jadx/sources/com/asus/openbeta2/utils/BindService.java":
        "OpenBeta/BindService.java",
    "producer_analysis/OpenBeta/jadx_fallback/sources/com/asus/openbeta2/utils/Utils.java":
        "OpenBeta/Utils.fallback.java",
    "producer_analysis/OpenBeta/jadx_fallback/sources/com/asus/openbeta2/utils/BindService.java":
        "OpenBeta/BindService.fallback.java",
    "producer_analysis/libunlock32.disasm.txt": "native/libunlock32.disasm.txt",
    "producer_analysis/libunlock32.elf.txt": "native/libunlock32.elf.txt",
    "producer_analysis/libunlock32.thumb.txt": "native/libunlock32.thumb.txt",
    "producer_analysis/libunlock64.disasm.txt": "native/libunlock64.disasm.txt",
    "producer_analysis/libunlock64.elf.txt": "native/libunlock64.elf.txt",
    "system_root/system/etc/init/init.asus.unlock.rc":
        "config/init.asus.unlock.rc",
    "system_root/system/build.prop": "config/system.build.prop",
    "system_root/system/etc/selinux/plat_file_contexts":
        "config/plat_file_contexts",
    "vendor_root/etc/init/hw/init.asus.rc": "config/vendor.init.asus.rc",
    "vendor_root/build.prop": "config/vendor.build.prop",
    "vendor_root/etc/ueventd.rc": "config/vendor.ueventd.rc",
    "vendor_root/etc/selinux/vendor_file_contexts":
        "config/vendor_file_contexts",
    "vendor_root/etc/selinux/vendor_property_contexts":
        "config/vendor_property_contexts",
    "adbd_apex/root/etc/init.rc": "config/adbd_apex.init.rc",
}

SEARCHES = {
    "writeSignKey": (
        "producer_analysis/OpenBeta/jadx/sources",
        "producer_analysis/OpenBeta/jadx_fallback/sources",
    ),
}

DISASM_WINDOWS = {
    "init.disasm.txt": (0x1362C0, 0x1362FC, "init_selinux.disasm.txt"),
    "adbd.disasm.txt": (0x9A3E0, 0x9A420, "adbd_uid.disasm.txt"),
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def copy_file(source: Path, destination: Path) -> dict[str, object]:
    if not source.is_file():
        raise FileNotFoundError(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    return {
        "source": str(source.relative_to(BASE)),
        "destination": str(destination.relative_to(OUT)),
        "size": destination.stat().st_size,
        "sha256": digest(destination),
    }


def extract_window(source: Path, start: int, end: int, destination: Path) -> dict[str, object]:
    selected = []
    for line in source.read_text(errors="replace").splitlines(keepends=True):
        match = re.match(r"^\s*([0-9a-fA-F]+):", line)
        if match and start <= int(match.group(1), 16) <= end:
            selected.append(line)
    if not selected:
        raise RuntimeError(f"no instructions found in {source} at {start:#x}..{end:#x}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        f"Source: {source.name}; inclusive VA range {start:#x}..{end:#x}\n" + "".join(selected)
    )
    return {
        "source": str(source.relative_to(BASE)),
        "destination": str(destination.relative_to(OUT)),
        "range": [start, end],
        "instructions": len(selected),
        "size": destination.stat().st_size,
        "sha256": digest(destination),
    }


def search_sources(needle: str, sources: tuple[str, ...]) -> dict[str, object]:
    destination = OUT / "OpenBeta" / f"{needle}_search.txt"
    destination.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"Literal search: {needle}\n"]
    match_count = 0
    file_count = 0
    for source in sources:
        source_path = BASE / source
        files = sorted(source_path.rglob("*.java"))
        file_count += len(files)
        lines.append(f"Source: {source} ({len(files)} Java files)\n")
        for file in files:
            for number, line in enumerate(file.read_text(errors="replace").splitlines(), 1):
                if needle in line:
                    relative = file.relative_to(BASE).as_posix()
                    lines.append(f"{relative}:{number}:{line}\n")
                    match_count += 1
    lines.append(f"Total: {match_count} matching lines in {file_count} Java files\n")
    destination.write_text("".join(lines))
    return {
        "source": list(sources),
        "destination": str(destination.relative_to(OUT)),
        "needle": needle,
        "java_files": file_count,
        "matching_lines": match_count,
        "size": destination.stat().st_size,
        "sha256": digest(destination),
    }


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    records = []
    for source, destination in COPY_FILES.items():
        records.append(copy_file(BASE / source, OUT / destination))
    for needle, sources in SEARCHES.items():
        records.append(search_sources(needle, sources))
    for source, (start, end, destination) in DISASM_WINDOWS.items():
        records.append(extract_window(BASE / source, start, end, OUT / destination))
    manifest = {
        "schema": 1,
        "purpose": "Focused, regenerable evidence for PERMISSIVE_POSTBOOT_AUDIT.md",
        "file_count": len(records),
        "files": records,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Curated {len(records)} files into {OUT}")


if __name__ == "__main__":
    main()
