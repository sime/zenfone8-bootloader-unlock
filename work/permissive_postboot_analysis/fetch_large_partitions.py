#!/usr/bin/env python3
"""Range-fetch and verify the ZF10 .52 system/vendor filesystem images.

Contiguous operation blobs are coalesced into bounded HTTP reads to avoid one
request per 2 MiB chunk. Every operation's transferred bytes are still checked
against InstallOperation.data_sha256 before decoding. XZ (including concatenated
streams), bzip2, and raw operations are supported. Output is written sparsely
when an entire decoded operation is zero. The completed file is re-read for its
final size/SHA-256 check and atomically moved into place only after both pass.
No recovered target program is executed.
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
PARTITIONS = ("system", "vendor")
MAX_GROUP_BYTES = 64 << 20


def sha256_file(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while True:
            block = stream.read(8 << 20)
            if not block:
                break
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def groups_for(record, data_base):
    groups = []
    for index, op in enumerate(record["ops"]):
        item = (index, op, data_base + op["data_offset"])
        if groups:
            group = groups[-1]
            end = group["absolute_offset"] + group["data_length"]
            if (item[2] == end and
                    group["data_length"] + op["data_length"] <= MAX_GROUP_BYTES):
                group["items"].append(item)
                group["data_length"] += op["data_length"]
                continue
        groups.append({
            "absolute_offset": item[2],
            "data_length": op["data_length"],
            "items": [item],
        })
    return groups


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
        groups = groups_for(record, data_base)
        out = WORK / "raw" / f"zf10_52_{name}.img"
        temporary = out.with_suffix(out.suffix + ".tmp")
        if temporary.exists():
            temporary.unlink()
        operations = []
        fetch_groups = []
        output_offset = 0
        transferred_bytes = 0
        print(f"{name}: expected size={expected['size']} sha256={expected['sha256']}; "
              f"{len(record['ops'])} ops in {len(groups)} range reads", flush=True)
        try:
            with temporary.open("w+b") as image:
                image.truncate(expected["size"])
                for group_number, group in enumerate(groups):
                    blob = get_blob(src, group["absolute_offset"], group["data_length"])
                    if len(blob) != group["data_length"]:
                        raise SystemExit(f"{name} group {group_number}: short read")
                    transferred_bytes += len(blob)
                    cursor = 0
                    for index, op, absolute in group["items"]:
                        raw = blob[cursor:cursor + op["data_length"]]
                        cursor += len(raw)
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
                        if output_offset + len(decoded) > expected["size"]:
                            raise SystemExit(f"{name} op {index}: decoded output exceeds partition")
                        image.seek(output_offset)
                        if any(decoded):
                            image.write(decoded)
                        operations.append({
                            "index": index,
                            "type": op["type"],
                            "data_offset": op["data_offset"],
                            "absolute_offset": absolute,
                            "data_length": op["data_length"],
                            "data_sha256_expected": op["data_sha256"],
                            "data_sha256_actual": actual_data_hash,
                            "data_sha256_verified": True,
                            "codec": codec,
                            "decoded_length": len(decoded),
                            "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                            "decoded_all_zero": not any(decoded),
                            "output_offset": output_offset,
                            "range_group": group_number,
                        })
                        output_offset += len(decoded)
                    fetch_groups.append({
                        "index": group_number,
                        "absolute_offset": group["absolute_offset"],
                        "data_length": group["data_length"],
                        "data_sha256": hashlib.sha256(blob).hexdigest(),
                        "operation_indices": [item[0] for item in group["items"]],
                    })
                    print(f"  group {group_number + 1:03d}/{len(groups)}: "
                          f"ops={len(group['items']):3d} transferred={len(blob):#x} "
                          f"output={output_offset:#x}", flush=True)
                if output_offset != expected["size"]:
                    raise SystemExit(f"{name}: decoded size {output_offset} != {expected['size']}")
                image.truncate(output_offset)
                image.flush()
                os.fsync(image.fileno())
            actual_size, actual_hash = sha256_file(temporary)
            if actual_size != expected["size"] or actual_hash != expected["sha256"]:
                raise SystemExit(f"{name}: final verification failed: size={actual_size} "
                                 f"sha256={actual_hash}")
            os.replace(temporary, out)
        except BaseException:
            if temporary.exists():
                temporary.unlink()
            raise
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
            "actual_size": actual_size,
            "expected_sha256": expected["sha256"],
            "actual_sha256": actual_hash,
            "final_verified": True,
            "final_verification": "complete re-read of decoded output file",
            "max_range_group_bytes": MAX_GROUP_BYTES,
            "transferred_bytes": transferred_bytes,
            "range_request_count": len(groups),
            "operations": operations,
            "range_groups": fetch_groups,
        }
        metadata_path = HERE / f"fetch_{name}_metadata.json"
        metadata_path.write_text(json.dumps(metadata, indent=2) + "\n")
        print(f"VERIFIED {out}: size={actual_size} sha256={actual_hash}; "
              f"all {len(operations)} operation hashes passed", flush=True)


if __name__ == "__main__":
    main()
