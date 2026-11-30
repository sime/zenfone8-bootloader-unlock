#!/usr/bin/env python3
"""Range-fetch and verify selected ZF10 .52 normal-boot partitions.

Every operation's transferred bytes are checked against InstallOperation.data_sha256
before decoding. XZ (including concatenated streams), bzip2, and raw operations are
supported. The completed image is checked against PartitionInfo.size/sha256 and is
atomically moved into place only after both checks pass. Per-operation evidence is
saved beside the image as JSON.
"""
import bz2
import hashlib
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
sys.path.insert(0, str(WORK))
from fetch_part import get_blob, read_head, xz_multi  # noqa: E402
from payload_manifest import parse_manifest, payload_offsets  # noqa: E402

URL = ("https://dlcdnets.asus.com/pub/ASUS/ZenFone/AI2302/"
       "UL-ASUS_AI2302-ASUS-33.0220.0220.52-1.1.4-2308-user.zip")
PARTITIONS = ("boot", "init_boot", "vendor_boot")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else URL
    requested = tuple(sys.argv[2:]) or PARTITIONS
    unknown = set(requested) - set(PARTITIONS)
    if unknown:
        raise SystemExit(f"unsupported partition(s): {sorted(unknown)}")
    head = read_head(src)
    crau = head.find(b"CrAU")
    if crau < 0:
        raise SystemExit("CrAU payload header not found in head fetch")
    version, manifest_size, signature_size = payload_offsets(head[crau:crau + 24])
    data_base = crau + 24 + manifest_size + signature_size
    manifest = head[crau + 24:crau + 24 + manifest_size]
    if len(manifest) != manifest_size:
        manifest = get_blob(src, crau + 24, manifest_size)
    records = {r["name"]: r for r in parse_manifest(manifest)}

    for name in requested:
        record = records[name]
        expected = record["new"]
        image = bytearray()
        operations = []
        print(f"{name}: payload v{version}; expected size={expected['size']} "
              f"sha256={expected['sha256']}", flush=True)
        for index, op in enumerate(record["ops"]):
            start = data_base + op["data_offset"]
            raw = get_blob(src, start, op["data_length"])
            if len(raw) != op["data_length"]:
                raise SystemExit(f"{name} op {index}: short read")
            actual_data_hash = hashlib.sha256(raw).hexdigest()
            if actual_data_hash != op["data_sha256"]:
                raise SystemExit(f"{name} op {index}: transferred-data SHA-256 mismatch")
            if raw.startswith(b"\xfd7zXZ\x00"):
                decoded = xz_multi(raw)
                codec = "xz"
            elif raw.startswith(b"BZh"):
                decoded = bz2.decompress(raw)
                codec = "bzip2"
            else:
                decoded = raw
                codec = "raw"
            image.extend(decoded)
            evidence = {
                "index": index,
                "type": op["type"],
                "data_offset": op["data_offset"],
                "absolute_offset": start,
                "data_length": op["data_length"],
                "data_sha256_expected": op["data_sha256"],
                "data_sha256_actual": actual_data_hash,
                "data_sha256_verified": True,
                "codec": codec,
                "decoded_length": len(decoded),
                "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                "output_offset": len(image) - len(decoded),
            }
            operations.append(evidence)
            print(f"  op {index:02d}: type={op['type']} {codec:5s} "
                  f"transferred={len(raw):#x} decoded={len(decoded):#x} "
                  f"output={len(image):#x}", flush=True)
        actual_hash = hashlib.sha256(image).hexdigest()
        if len(image) != expected["size"] or actual_hash != expected["sha256"]:
            raise SystemExit(f"{name}: final verification failed: size={len(image)} "
                             f"sha256={actual_hash}")
        out = WORK / "raw" / f"zf10_52_{name}.img"
        temporary = out.with_suffix(out.suffix + ".tmp")
        temporary.write_bytes(image)
        os.replace(temporary, out)
        metadata = {
            "source_url": src,
            "payload_version": version,
            "payload_header_offset": crau,
            "manifest_size": manifest_size,
            "manifest_signature_size": signature_size,
            "payload_data_base": data_base,
            "partition": name,
            "image": str(out),
            "expected_size": expected["size"],
            "actual_size": len(image),
            "expected_sha256": expected["sha256"],
            "actual_sha256": actual_hash,
            "final_verified": True,
            "operations": operations,
        }
        metadata_path = HERE / f"fetch_{name}_metadata.json"
        metadata_path.write_text(json.dumps(metadata, indent=2) + "\n")
        print(f"VERIFIED {out}: size={len(image)} sha256={actual_hash}", flush=True)


if __name__ == "__main__":
    main()
