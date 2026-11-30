#!/usr/bin/env python3
"""Range-fetch and verify selected ZF10 .52 firmware partitions.

The remote ZIP is never downloaded in full. Every transferred operation blob
is checked against its manifest data hash, and the reconstructed image is
atomically retained only after its final size and SHA-256 match the manifest.
Small JSON sidecars preserve source, ranges, hashes, and decoded lengths.
No recovered firmware is executed.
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
PARTITIONS = ("keymaster", "uefisecapp", "tz")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else URL
    requested = tuple(sys.argv[2:]) or PARTITIONS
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
    missing = sorted(set(requested) - set(records))
    if missing:
        raise SystemExit(f"partition(s) absent from manifest: {missing}")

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
                raise SystemExit(f"{name} op {index}: short read: "
                                 f"{len(raw)} != {op['data_length']}")
            actual_data_hash = hashlib.sha256(raw).hexdigest()
            expected_data_hash = op.get("data_sha256")
            if expected_data_hash != actual_data_hash:
                raise SystemExit(f"{name} op {index}: transferred-data SHA-256 mismatch")
            if raw.startswith(b"\xfd7zXZ\x00"):
                decoded = xz_multi(raw)
                codec = "xz"
            elif raw.startswith(b"BZh"):
                decoded = bz2.decompress(raw)
                codec = "bzip2"
            elif not raw and op["type"] == 0:
                decoded = bytes(op["data_length"])
                codec = "zero"
            else:
                decoded = raw
                codec = "raw"
            image.extend(decoded)
            operations.append({
                "index": index,
                "type": op["type"],
                "data_offset": op["data_offset"],
                "absolute_offset": start,
                "http_range_inclusive": [start, start + op["data_length"] - 1],
                "data_length": op["data_length"],
                "data_sha256_expected": expected_data_hash,
                "data_sha256_actual": actual_data_hash,
                "data_sha256_verified": True,
                "codec": codec,
                "decoded_length": len(decoded),
                "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                "output_offset": len(image) - len(decoded),
            })
            print(f"  op {index:02d}: type={op['type']} {codec:5s} "
                  f"range={start:#x}..{start + op['data_length'] - 1:#x} "
                  f"transferred={len(raw):#x} decoded={len(decoded):#x}", flush=True)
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
            "head_range_inclusive": [0, len(head) - 1],
            "head_actual_length": len(head),
            "manifest_size": manifest_size,
            "manifest_signature_size": signature_size,
            "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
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
        temporary_metadata = metadata_path.with_suffix(".json.tmp")
        temporary_metadata.write_text(json.dumps(metadata, indent=2) + "\n")
        os.replace(temporary_metadata, metadata_path)
        print(f"VERIFIED {out}: size={len(image)} sha256={actual_hash}", flush=True)


if __name__ == "__main__":
    main()
