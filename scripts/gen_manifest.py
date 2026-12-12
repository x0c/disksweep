#!/usr/bin/env python3
import hashlib, json, sys
from pathlib import Path

version = sys.argv[1] if len(sys.argv) > 1 else "dev"
commit = sys.argv[2] if len(sys.argv) > 2 else "dev"
dist = Path(__file__).resolve().parent.parent / "dist"

artifacts = []
for p in sorted(dist.iterdir()):
    if not p.is_file() or p.name == "manifest.json":
        continue
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    artifacts.append({
        "name": p.name,
        "size_bytes": p.stat().st_size,
        "sha256": h,
    })

manifest = {
    "name": "disksweep",
    "version": version,
    "commit": commit,
    "artifacts": artifacts,
}
(dist / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(f"Wrote dist/manifest.json ({len(artifacts)} artifacts)")
