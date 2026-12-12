#!/usr/bin/env python3
"""Package 6-platform release archives (.tar.gz / .zip) and SHA256SUMS."""
import hashlib
import io
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

TARGETS = [
    ("darwin", "arm64"),
    ("darwin", "amd64"),
    ("linux", "arm64"),
    ("linux", "amd64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
]

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: package_release.py <vX.Y.Z>", file=sys.stderr)
        return 2
    version = sys.argv[1].strip()
    if not version.startswith("v"):
        print(f"version must start with v: {version}", file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent.parent
    dist = root / "dist"
    rel_dir = dist / "release"
    if rel_dir.exists():
        shutil.rmtree(rel_dir)
    rel_dir.mkdir(parents=True, exist_ok=True)
    extra_files = ["LICENSE", "README.md", "README.zh-CN.md"]
    checksums = []
    for goos, goarch in TARGETS:
        is_win = goos == "windows"
        bin_src = dist / f"disksweep-{goos}-{goarch}{'.exe' if is_win else ''}"
        if not bin_src.is_file():
            raise FileNotFoundError(f"missing built binary: {bin_src}")
        bin_name = "disksweep.exe" if is_win else "disksweep"
        if is_win:
            archive_name = f"disksweep_{version}_{goos}_{goarch}.zip"
            archive_path = rel_dir / archive_name
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.write(bin_src, arcname=bin_name)
                for doc in extra_files:
                    doc_path = root / doc
                    if doc_path.is_file():
                        zf.write(doc_path, arcname=doc)
        else:
            archive_name = f"disksweep_{version}_{goos}_{goarch}.tar.gz"
            archive_path = rel_dir / archive_name
            with tarfile.open(archive_path, "w:gz") as tf:
                data = bin_src.read_bytes()
                ti = tarfile.TarInfo(name=bin_name)
                ti.size = len(data)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(data))
                for doc in extra_files:
                    doc_path = root / doc
                    if doc_path.is_file():
                        dbytes = doc_path.read_bytes()
                        di = tarfile.TarInfo(name=doc)
                        di.size = len(dbytes)
                        di.mode = 0o644
                        tf.addfile(di, io.BytesIO(dbytes))
        digest = sha256_file(archive_path)
        checksums.append(f"{digest}  {archive_name}")
        print(f"Packaged {archive_name} ({digest[:12]}...)")
    (rel_dir / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="utf-8")
    print(f"Wrote {rel_dir / 'SHA256SUMS'} ({len(checksums)} archives)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
