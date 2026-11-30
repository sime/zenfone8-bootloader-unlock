#!/usr/bin/env python3
"""Statically unpack the ZF10 recovery boot-v4 image and newc ramdisk.

No extracted code is executed. Device nodes are inventoried but not created;
symlinks are created only after all regular files, and archive paths are
validated against traversal. Requires the lz4 command-line decompressor.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
IMAGE = HERE.parent / "raw" / "zf10_52_recovery.img"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def align4(value):
    return (value + 3) & ~3


def safe_relative(name):
    path = PurePosixPath(name)
    if path.is_absolute() or not name or "\x00" in name or any(p in ("", ".", "..") for p in path.parts):
        raise ValueError(f"unsafe cpio path: {name!r}")
    return Path(*path.parts)


def parse_cpio(data):
    entries = []
    offset = 0
    while offset + 110 <= len(data):
        start = offset
        header = data[offset:offset + 110]
        magic = header[:6]
        if magic not in (b"070701", b"070702"):
            if not any(data[offset:]):
                break
            raise ValueError(f"bad newc magic at {offset:#x}: {magic!r}")
        values = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        (ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor,
         rdevmajor, rdevminor, namesize, check) = values
        offset += 110
        name_bytes = data[offset:offset + namesize]
        if len(name_bytes) != namesize or not name_bytes.endswith(b"\0"):
            raise ValueError(f"truncated name at {start:#x}")
        name = name_bytes[:-1].decode("utf-8", "surrogateescape")
        offset = align4(offset + namesize)
        file_data = data[offset:offset + filesize]
        if len(file_data) != filesize:
            raise ValueError(f"truncated data for {name!r}")
        offset = align4(offset + filesize)
        if magic == b"070702" and (sum(file_data) & 0xffffffff) != check:
            raise ValueError(f"CRC mismatch for {name!r}")
        entries.append({
            "index": len(entries), "name": name, "archive_offset": start,
            "data_offset": offset - align4(filesize) if filesize else offset,
            "ino": ino, "mode": mode, "uid": uid, "gid": gid, "nlink": nlink,
            "mtime": mtime, "size": filesize, "devmajor": devmajor,
            "devminor": devminor, "rdevmajor": rdevmajor, "rdevminor": rdevminor,
            "data": file_data,
        })
        if name == "TRAILER!!!":
            break
    return entries


def main():
    image_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else IMAGE.resolve()
    image = image_path.read_bytes()
    if image[:8] != b"ANDROID!":
        raise SystemExit("not an Android boot image")
    version = struct.unpack_from("<I", image, 40)[0]
    header_size = struct.unpack_from("<I", image, 20)[0]
    kernel_size = struct.unpack_from("<I", image, 8)[0]
    ramdisk_size = struct.unpack_from("<I", image, 12)[0]
    if version != 4 or header_size != 0x630 or kernel_size != 0:
        raise SystemExit(f"unexpected boot layout: v{version}, header={header_size:#x}, kernel={kernel_size:#x}")
    ramdisk_offset = 0x1000
    ramdisk_end = ramdisk_offset + ramdisk_size
    if ramdisk_end > len(image):
        raise SystemExit("ramdisk extends beyond image")
    ramdisk_lz4 = HERE / "ramdisk.lz4"
    ramdisk_cpio = HERE / "ramdisk.cpio"
    ramdisk_lz4.write_bytes(image[ramdisk_offset:ramdisk_end])
    subprocess.run(["lz4", "-d", "--force", str(ramdisk_lz4), str(ramdisk_cpio)], check=True)
    cpio_data = ramdisk_cpio.read_bytes()
    entries = parse_cpio(cpio_data)
    root = HERE / "root"
    root.mkdir(exist_ok=False)
    inventory = []
    symlinks = []
    hardlinks = {}
    for entry in entries:
        name = entry["name"]
        public = {k: v for k, v in entry.items() if k != "data"}
        public["sha256"] = hashlib.sha256(entry["data"]).hexdigest()
        inventory.append(public)
        if name == "TRAILER!!!":
            continue
        relative = safe_relative(name)
        destination = root / relative
        mode = entry["mode"]
        if stat.S_ISDIR(mode):
            destination.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISREG(mode):
            destination.parent.mkdir(parents=True, exist_ok=True)
            key = (entry["devmajor"], entry["devminor"], entry["ino"])
            if entry["nlink"] > 1 and entry["size"] == 0 and key in hardlinks:
                os.link(hardlinks[key], destination)
                public["hardlink_to"] = str(hardlinks[key].relative_to(root))
            else:
                destination.write_bytes(entry["data"])
                os.chmod(destination, stat.S_IMODE(mode))
                if entry["nlink"] > 1:
                    hardlinks[key] = destination
        elif stat.S_ISLNK(mode):
            symlinks.append((entry, destination))
        else:
            public["materialization"] = "skipped non-regular/non-directory/non-symlink node"
    for entry, destination in symlinks:
        destination.parent.mkdir(parents=True, exist_ok=True)
        target = entry["data"].decode("utf-8", "surrogateescape")
        destination.symlink_to(target)
        inventory[entry["index"]]["symlink_target"] = target
    header = {
        "source_image": str(image_path), "source_size": len(image),
        "source_sha256": sha256(image_path), "boot_header_version": version,
        "boot_header_size": header_size, "kernel_size": kernel_size,
        "ramdisk_size": ramdisk_size, "ramdisk_offset": ramdisk_offset,
        "ramdisk_end_exclusive": ramdisk_end,
        "ramdisk_lz4_sha256": sha256(ramdisk_lz4),
        "ramdisk_cpio_size": len(cpio_data), "ramdisk_cpio_sha256": sha256(ramdisk_cpio),
        "os_version": struct.unpack_from("<I", image, 16)[0],
        "reserved_hex": image[24:40].hex(),
        "cmdline": image[44:44 + 1536].split(b"\0", 1)[0].decode("utf-8", "replace"),
        "bytes_after_ramdisk_before_first_boot_signature": image[ramdisk_end:align4(ramdisk_end)].hex(),
    }
    (HERE / "unpack_metadata.json").write_text(json.dumps(header, indent=2) + "\n")
    (HERE / "cpio_inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    print(json.dumps(header, indent=2))
    print(f"entries={len(entries)} root={root}")


if __name__ == "__main__":
    main()
