#!/usr/bin/env python3
"""Range-fetch and verify the ZF10 .52 recovery partition.

The stock work/fetch_part.py handles the XZ REPLACE_XZ blocks but leaves the
following REPLACE_BZ blocks compressed.  This recovery image is a sequential
stream of 50 2 MiB output blocks: 9 XZ blocks followed by 41 bzip2 blocks.
Only the manifest-verified image is moved into place.
"""
import bz2
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.dirname(HERE)
sys.path.insert(0, WORK)
from fetch_part import get_blob, read_head, xz_multi  # noqa: E402
from payload_manifest import parse_manifest, payload_offsets  # noqa: E402

URL = ("https://dlcdnets.asus.com/pub/ASUS/ZenFone/AI2302/"
       "UL-ASUS_AI2302-ASUS-33.0220.0220.52-1.1.4-2308-user.zip")
OUT = os.path.join(WORK, "raw", "zf10_52_recovery.img")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else URL
    out = sys.argv[2] if len(sys.argv) > 2 else OUT
    head = read_head(src)
    crau = head.find(b"CrAU")
    if crau < 0:
        raise SystemExit("CrAU payload header not found in head fetch")
    version, manifest_size, signature_size = payload_offsets(head[crau:crau + 24])
    data_base = crau + 24 + manifest_size + signature_size
    manifest = head[crau + 24:crau + 24 + manifest_size]
    if len(manifest) != manifest_size:
        manifest = get_blob(src, crau + 24, manifest_size)
    record = next(r for r in parse_manifest(manifest) if r.get("name") == "recovery")
    expected = record["new"]
    image = bytearray()
    print(f"payload v{version}; expected size={expected['size']} sha256={expected['sha256']}")
    for index, op in enumerate(record["ops"]):
        start = data_base + op["data_offset"]
        raw = get_blob(src, start, op["data_length"])
        if len(raw) != op["data_length"]:
            raise SystemExit(f"op {index}: short read")
        actual_data_hash = hashlib.sha256(raw).hexdigest()
        if actual_data_hash != op["data_sha256"]:
            raise SystemExit(f"op {index}: compressed-data SHA-256 mismatch")
        if raw.startswith(b"\xfd7zXZ\x00"):
            decoded = xz_multi(raw)
            codec = "xz"
        elif raw.startswith(b"BZh"):
            decoded = bz2.decompress(raw)
            codec = "bzip2"
        elif op["type"] == 0:
            decoded = bytes(op["data_length"])
            codec = "zero"
        else:
            decoded = raw
            codec = "raw"
        image.extend(decoded)
        print(f"op {index:02d}: type={op['type']} {codec:5s} "
              f"compressed={len(raw):#x} decoded={len(decoded):#x} output={len(image):#x}")
    actual_hash = hashlib.sha256(image).hexdigest()
    if len(image) != expected["size"] or actual_hash != expected["sha256"]:
        raise SystemExit(f"final verification failed: size={len(image)} sha256={actual_hash}")
    temporary = out + ".tmp"
    with open(temporary, "wb") as stream:
        stream.write(image)
    os.replace(temporary, out)
    print(f"VERIFIED {out}: size={len(image)} sha256={actual_hash}")


if __name__ == "__main__":
    main()
