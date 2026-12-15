"""Detect missing, changed, and unexpected files in a local backup tree."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

FORMAT = "backup-integrity-v1"
MAX_ENTRIES = 20_000
MAX_MANIFEST = 8 * 1024 * 1024
BLOCK_SIZE = 256 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")


def safe_relative(path: str):
    if (not isinstance(path, str) or len(path) > 1000 or not path
            or any(not part or part in {".", ".."} for part in path.split("/"))
            or any(ch in "\\:" or ord(ch) < 32 for ch in path)):
        raise ValueError("Manifest must use safe, root-relative slash-separated paths")
    path.encode("utf-8")


def scan_error(error: OSError):
    raise error


def hash_file(path: Path, observed):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(os.open(path, flags), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or not os.path.samestat(observed, before):
            raise ValueError(f"File changed before hashing: {path.name!r}")
        while chunk := handle.read(BLOCK_SIZE):
            total += len(chunk)
            digest.update(chunk)
        after = os.fstat(handle.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or total != after.st_size:
        raise ValueError(f"File changed while hashing: {path.name!r}")
    return {"bytes": total, "sha256": digest.hexdigest()}


def scan(root: Path) -> dict:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Backup root must be a directory")
    output = {}
    for directory, subdirectories, files in os.walk(root, onerror=scan_error, followlinks=False):
        location = Path(directory)
        for name in subdirectories:
            path = location / name
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise ValueError(f"Symbolic link or unsupported directory: {path.relative_to(root).as_posix()!r}")
        for name in files:
            path = location / name
            rel = path.relative_to(root).as_posix()
            safe_relative(rel)
            observed = path.lstat()
            if not stat.S_ISREG(observed.st_mode):
                raise ValueError(f"Symbolic link or unsupported file: {rel!r}")
            if len(output) >= MAX_ENTRIES:
                raise ValueError("Tree exceeds 20,000 files")
            output[rel] = hash_file(path, observed)
    return output


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in manifest")
        result[key] = value
    return result


def load_manifest(manifest: Path) -> dict:
    with manifest.open("rb") as handle:
        raw = handle.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise ValueError("Manifest exceeds 8 MiB")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {"format", "files"}
            or data["format"] != FORMAT or not isinstance(data["files"], dict)
            or len(data["files"]) > MAX_ENTRIES):
        raise ValueError("Unsupported manifest schema or file count")
    for name, item in data["files"].items():
        safe_relative(name)
        if (not isinstance(item, dict) or set(item) != {"bytes", "sha256"}
                or type(item["bytes"]) is not int or item["bytes"] < 0
                or not isinstance(item["sha256"], str) or not DIGEST.fullmatch(item["sha256"])):
            raise ValueError("Invalid checksum record")
    return data["files"]


def require_manifest_outside(root: Path, manifest: Path):
    real_root = root.resolve(strict=True)
    if manifest.resolve().is_relative_to(real_root) or manifest.parent.resolve().is_relative_to(real_root):
        raise ValueError("Keep the manifest outside the audited backup tree")


def snapshot(root: Path, manifest: Path):
    require_manifest_outside(root, manifest)
    files = scan(root)
    payload = (json.dumps({"format": FORMAT, "files": files}, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_MANIFEST:
        raise ValueError("Manifest exceeds 8 MiB")
    with manifest.open("xb") as handle:
        try:
            handle.write(payload)
            handle.flush()
        except BaseException:
            handle.close()
            manifest.unlink(missing_ok=True)
            raise
    return {"manifest": str(manifest), "files": len(files), "bytes": sum(item["bytes"] for item in files.values())}


def verify(root: Path, manifest: Path):
    require_manifest_outside(root, manifest)
    expected, actual = load_manifest(manifest), scan(root)
    changed = sorted(name for name in expected.keys() & actual.keys() if expected[name] != actual[name])
    missing, unexpected = sorted(expected.keys() - actual.keys()), sorted(actual.keys() - expected.keys())
    return {"ok": not (changed or missing or unexpected), "changed": changed, "missing": missing,
            "unexpected": unexpected, "expected_count": len(expected), "actual_count": len(actual)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    for name in ("snapshot", "verify"):
        tool = sub.add_parser(name)
        tool.add_argument("root", type=Path)
        tool.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)
    try:
        report = (snapshot if args.operation == "snapshot" else verify)(args.root, args.manifest)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"backup-integrity: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
