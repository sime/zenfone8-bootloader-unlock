#!/usr/bin/env python3
"""Statically unpack verified ZF10 boot-v4/init_boot-v4/vendor_boot-v4 images.

Recovered target programs are never executed. newc device nodes are inventoried but
not created. Archive paths are traversal checked; regular files are written before
symlinks. The host lz4 utility is used only as a decompressor.
"""
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def align4(value):
    return align(value, 4)


def safe_relative(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or not name or "\x00" in name or
            any(p in ("", ".", "..") for p in path.parts)):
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
        data_offset = offset
        file_data = data[offset:offset + filesize]
        if len(file_data) != filesize:
            raise ValueError(f"truncated data for {name!r}")
        offset = align4(offset + filesize)
        if magic == b"070702" and (sum(file_data) & 0xffffffff) != check:
            raise ValueError(f"CRC mismatch for {name!r}")
        entries.append({
            "index": len(entries), "name": name, "archive_offset": start,
            "data_offset": data_offset, "ino": ino, "mode": mode, "uid": uid,
            "gid": gid, "nlink": nlink, "mtime": mtime, "size": filesize,
            "devmajor": devmajor, "devminor": devminor, "rdevmajor": rdevmajor,
            "rdevminor": rdevminor, "data": file_data,
        })
        if name == "TRAILER!!!":
            break
    return entries


def decompress_ramdisk(data, stem):
    """Return (cpio bytes, codec, compressed artifact path, cpio artifact path)."""
    compressed_path = stem.with_suffix(".compressed")
    cpio_path = stem.with_suffix(".cpio")
    compressed_path.write_bytes(data)
    if data.startswith(b"\x1f\x8b"):
        decoded = gzip.decompress(data)
        codec = "gzip"
        cpio_path.write_bytes(decoded)
    elif data.startswith(b"\xfd7zXZ\x00"):
        decoded = lzma.decompress(data)
        codec = "xz"
        cpio_path.write_bytes(decoded)
    elif data.startswith(b"BZh"):
        import bz2
        decoded = bz2.decompress(data)
        codec = "bzip2"
        cpio_path.write_bytes(decoded)
    elif data.startswith((b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18")):
        codec = "lz4"
        subprocess.run(["lz4", "-d", "--force", str(compressed_path), str(cpio_path)],
                       check=True, stdout=subprocess.DEVNULL)
        decoded = cpio_path.read_bytes()
    elif data.startswith(b"070701") or data.startswith(b"070702"):
        codec = "uncompressed-newc"
        decoded = data
        cpio_path.write_bytes(decoded)
    else:
        raise ValueError(f"unknown ramdisk compression: {data[:16].hex()}")
    return decoded, codec, compressed_path, cpio_path


def extract_cpio(data, root, fragment, inventory):
    entries = parse_cpio(data)
    root.mkdir(exist_ok=False)
    symlinks = []
    hardlinks = {}
    for entry in entries:
        name = entry["name"]
        public = {k: v for k, v in entry.items() if k != "data"}
        public["fragment"] = fragment
        public["sha256"] = sha256_bytes(entry["data"])
        inventory.append(public)
        if name == "TRAILER!!!":
            continue
        destination = root / safe_relative(name)
        mode = entry["mode"]
        if stat.S_ISDIR(mode):
            destination.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISREG(mode):
            destination.parent.mkdir(parents=True, exist_ok=True)
            key = (entry["devmajor"], entry["devminor"], entry["ino"])
            if entry["nlink"] > 1 and entry["size"] == 0 and key in hardlinks:
                if destination.exists() or destination.is_symlink():
                    destination.unlink()
                os.link(hardlinks[key], destination)
                public["hardlink_to"] = str(hardlinks[key].relative_to(root))
            else:
                destination.write_bytes(entry["data"])
                os.chmod(destination, stat.S_IMODE(mode))
                if entry["nlink"] > 1:
                    hardlinks[key] = destination
        elif stat.S_ISLNK(mode):
            symlinks.append((entry, destination, public))
        else:
            public["materialization"] = "skipped special/device node"
    for entry, destination, public in symlinks:
        destination.parent.mkdir(parents=True, exist_ok=True)
        target = entry["data"].decode("utf-8", "surrogateescape")
        if destination.exists() or destination.is_symlink():
            if destination.is_dir() and not destination.is_symlink():
                raise ValueError(f"symlink would replace directory: {destination}")
            destination.unlink()
        destination.symlink_to(target)
        public["symlink_target"] = target
    return entries


def unpack_boot(name):
    image_path = RAW / f"zf10_52_{name}.img"
    image = image_path.read_bytes()
    if image[:8] != b"ANDROID!":
        raise ValueError(f"{name}: not an Android boot image")
    kernel_size, ramdisk_size, os_version, header_size = struct.unpack_from("<IIII", image, 8)
    version = struct.unpack_from("<I", image, 40)[0]
    if version != 4 or header_size != 0x630:
        raise ValueError(f"{name}: unexpected header v{version}, size={header_size:#x}")
    out = HERE / name
    out.mkdir(exist_ok=True)
    page_size = 4096
    kernel_offset = page_size
    ramdisk_offset = kernel_offset + align(kernel_size, page_size)
    ramdisk_end = ramdisk_offset + ramdisk_size
    if ramdisk_end > len(image):
        raise ValueError(f"{name}: ramdisk beyond image")
    kernel = image[kernel_offset:kernel_offset + kernel_size]
    kernel_path = out / "kernel.bin"
    kernel_path.write_bytes(kernel)
    header = {
        "image": str(image_path), "image_size": len(image),
        "image_sha256": sha256_bytes(image), "header_version": version,
        "header_size": header_size, "page_size_assumed_from_v4_layout": page_size,
        "kernel_size": kernel_size, "kernel_offset": kernel_offset,
        "kernel_sha256": sha256_bytes(kernel),
        "ramdisk_size": ramdisk_size, "ramdisk_offset": ramdisk_offset,
        "ramdisk_end_exclusive": ramdisk_end,
        "os_version": os_version, "reserved_hex": image[24:40].hex(),
        "cmdline": image[44:44 + 1536].split(b"\0", 1)[0].decode("utf-8", "replace"),
        "signature_size": struct.unpack_from("<I", image, 1580)[0],
    }
    inventory = []
    if ramdisk_size:
        compressed = image[ramdisk_offset:ramdisk_end]
        decoded, codec, compressed_path, cpio_path = decompress_ramdisk(
            compressed, out / "ramdisk")
        header.update({
            "ramdisk_codec": codec, "ramdisk_compressed_sha256": sha256_bytes(compressed),
            "ramdisk_cpio_size": len(decoded), "ramdisk_cpio_sha256": sha256_bytes(decoded),
        })
        entries = extract_cpio(decoded, out / "root", "default", inventory)
        header["cpio_entry_count_including_trailer"] = len(entries)
    (out / "cpio_inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    (out / "unpack_metadata.json").write_text(json.dumps(header, indent=2) + "\n")
    print(json.dumps(header, indent=2))


def unpack_vendor_boot():
    name = "vendor_boot"
    image_path = RAW / f"zf10_52_{name}.img"
    image = image_path.read_bytes()
    if image[:8] != b"VNDRBOOT":
        raise ValueError("not a vendor_boot image")
    version, page_size = struct.unpack_from("<II", image, 8)
    kernel_addr, ramdisk_addr, ramdisk_size = struct.unpack_from("<III", image, 16)
    header_size = struct.unpack_from("<I", image, 2096)[0]
    dtb_size = struct.unpack_from("<I", image, 2100)[0]
    dtb_addr = struct.unpack_from("<Q", image, 2104)[0]
    table_entry_size, table_count, table_size, bootconfig_size = struct.unpack_from("<IIII", image, 2112)
    if version != 4 or header_size != 0x850 or table_entry_size != 108:
        raise ValueError(f"unexpected vendor header v{version}, header={header_size:#x}, "
                         f"table entry={table_entry_size}")
    out = HERE / name
    out.mkdir(exist_ok=True)
    ramdisk_offset = page_size
    dtb_offset = ramdisk_offset + align(ramdisk_size, page_size)
    table_offset = dtb_offset + align(dtb_size, page_size)
    bootconfig_offset = table_offset + align(table_size, page_size)
    bootconfig_end = bootconfig_offset + bootconfig_size
    if bootconfig_end > len(image):
        raise ValueError("vendor sections extend beyond image")
    ramdisk = image[ramdisk_offset:ramdisk_offset + ramdisk_size]
    dtb = image[dtb_offset:dtb_offset + dtb_size]
    bootconfig = image[bootconfig_offset:bootconfig_end]
    (out / "vendor_ramdisk.combined").write_bytes(ramdisk)
    (out / "dtb.bin").write_bytes(dtb)
    (out / "bootconfig.txt").write_bytes(bootconfig)
    table_entries = []
    inventory = []
    for index in range(table_count):
        pos = table_offset + index * table_entry_size
        size, offset, ramdisk_type = struct.unpack_from("<III", image, pos)
        ramdisk_name = image[pos + 12:pos + 44].split(b"\0", 1)[0].decode("utf-8", "replace")
        board_id = struct.unpack_from("<IIII", image, pos + 44)
        if offset + size > len(ramdisk):
            raise ValueError(f"fragment {index} beyond vendor ramdisk")
        fragment = ramdisk[offset:offset + size]
        safe_name = ramdisk_name if ramdisk_name and "/" not in ramdisk_name else f"fragment_{index}"
        fragment_dir = out / "fragments" / f"{index:02d}_{safe_name}"
        fragment_dir.mkdir(parents=True, exist_ok=True)
        decoded, codec, compressed_path, cpio_path = decompress_ramdisk(
            fragment, fragment_dir / "ramdisk")
        entries = extract_cpio(decoded, fragment_dir / "root", ramdisk_name, inventory)
        table_entries.append({
            "index": index, "ramdisk_size": size, "ramdisk_offset": offset,
            "ramdisk_type": ramdisk_type, "ramdisk_name": ramdisk_name,
            "board_id": board_id, "codec": codec,
            "compressed_sha256": sha256_bytes(fragment),
            "cpio_size": len(decoded), "cpio_sha256": sha256_bytes(decoded),
            "cpio_entry_count_including_trailer": len(entries),
            "root": str(fragment_dir / "root"),
        })
    header = {
        "image": str(image_path), "image_size": len(image),
        "image_sha256": sha256_bytes(image), "header_version": version,
        "header_size": header_size, "page_size": page_size,
        "kernel_addr": kernel_addr, "ramdisk_addr": ramdisk_addr,
        "vendor_ramdisk_size": ramdisk_size, "vendor_ramdisk_offset": ramdisk_offset,
        "vendor_ramdisk_sha256": sha256_bytes(ramdisk),
        "cmdline": image[28:28 + 2048].split(b"\0", 1)[0].decode("utf-8", "replace"),
        "tags_addr": struct.unpack_from("<I", image, 2076)[0],
        "board": image[2080:2096].split(b"\0", 1)[0].decode("utf-8", "replace"),
        "dtb_size": dtb_size, "dtb_offset": dtb_offset, "dtb_addr": dtb_addr,
        "dtb_sha256": sha256_bytes(dtb),
        "ramdisk_table_offset": table_offset, "ramdisk_table_count": table_count,
        "ramdisk_table_entry_size": table_entry_size, "ramdisk_table_size": table_size,
        "bootconfig_offset": bootconfig_offset, "bootconfig_size": bootconfig_size,
        "bootconfig_end_exclusive": bootconfig_end,
        "bootconfig_sha256": sha256_bytes(bootconfig),
        "ramdisk_table": table_entries,
    }
    (out / "cpio_inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
    (out / "unpack_metadata.json").write_text(json.dumps(header, indent=2) + "\n")
    print(json.dumps(header, indent=2))


def main():
    requested = sys.argv[1:] or ["init_boot", "boot", "vendor_boot"]
    for name in requested:
        if name == "vendor_boot":
            unpack_vendor_boot()
        elif name in ("boot", "init_boot"):
            unpack_boot(name)
        else:
            raise SystemExit(f"unsupported image: {name}")


if __name__ == "__main__":
    main()
