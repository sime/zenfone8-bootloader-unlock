#!/usr/bin/env python3
"""Extract and hash the in-kernel IKCONFIG gzip stream without executing it."""
import gzip
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
kernel_path = HERE / "boot" / "kernel.bin"
kernel = kernel_path.read_bytes()
start_marker = kernel.find(b"IKCFG_ST")
if start_marker < 0:
    raise SystemExit("IKCFG_ST not found")
start = start_marker + len(b"IKCFG_ST")
end = kernel.find(b"IKCFG_ED", start)
if end < 0:
    raise SystemExit("IKCFG_ED not found")
compressed = kernel[start:end]
config = gzip.decompress(compressed)
out = HERE / "boot" / "kernel.config"
out.write_bytes(config)
metadata = {
    "kernel": str(kernel_path),
    "kernel_size": len(kernel),
    "kernel_sha256": hashlib.sha256(kernel).hexdigest(),
    "ikcfg_st_offset": start_marker,
    "gzip_offset": start,
    "ikcfg_ed_offset": end,
    "compressed_size": len(compressed),
    "compressed_sha256": hashlib.sha256(compressed).hexdigest(),
    "config_size": len(config),
    "config_sha256": hashlib.sha256(config).hexdigest(),
    "config": str(out),
}
(HERE / "boot" / "ikconfig_metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
print(json.dumps(metadata, indent=2))
