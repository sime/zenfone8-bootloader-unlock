#!/usr/bin/env python3
"""Extract and hash ELF64 little-endian .gnu_debugdata without executing it."""
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def extract(path):
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4:6] != b"\x02\x01":
        raise ValueError(f"{path}: expected little-endian ELF64")
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    shoff, shentsize, shnum, shstrndx = header[6], header[11], header[12], header[13]
    if shentsize != 64 or shnum == 0 or shstrndx >= shnum:
        raise ValueError(f"{path}: unsupported section table")

    def section(index):
        values = struct.unpack_from("<IIQQQQIIQQ", data, shoff + index * shentsize)
        return {
            "name_offset": values[0], "type": values[1], "offset": values[4],
            "size": values[5],
        }

    shstr = section(shstrndx)
    strings = data[shstr["offset"]:shstr["offset"] + shstr["size"]]
    sections = []
    for index in range(shnum):
        item = section(index)
        end = strings.find(b"\0", item["name_offset"])
        item["name"] = strings[item["name_offset"]:end].decode("ascii")
        item["index"] = index
        sections.append(item)
    debug = next((s for s in sections if s["name"] == ".gnu_debugdata"), None)
    if debug is None:
        raise ValueError(f"{path}: .gnu_debugdata not found")
    compressed = data[debug["offset"]:debug["offset"] + debug["size"]]
    decoded = lzma.decompress(compressed, format=lzma.FORMAT_XZ)
    if not decoded.startswith(b"\x7fELF"):
        raise ValueError(f"{path}: decompressed data is not ELF")
    out = path.with_name(path.name + ".gnu_debugdata.elf")
    out.write_bytes(decoded)
    metadata = {
        "input": str(path),
        "input_size": len(data),
        "input_sha256": sha256(data),
        "section_index": debug["index"],
        "section_offset": debug["offset"],
        "compressed_size": len(compressed),
        "compressed_sha256": sha256(compressed),
        "output": str(out),
        "output_size": len(decoded),
        "output_sha256": sha256(decoded),
    }
    metadata_path = path.with_name(path.name + ".gnu_debugdata_metadata.json")
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n")
    return metadata


def main():
    for argument in sys.argv[1:]:
        result = extract(Path(argument).resolve())
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
