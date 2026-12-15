import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from audit import load_manifest, snapshot, verify

APP = Path(__file__).resolve().parent / "audit.py"


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "backup"
        self.root.mkdir()
        (self.root / "sub").mkdir()
        (self.root / "sub" / "one.txt").write_bytes(b"abcd")
        (self.root / "two.txt").write_bytes(b"okay")
        self.manifest = self.base / "checksums.json"

    def cli(self, action):
        return subprocess.run([sys.executable, str(APP), action, str(self.root), str(self.manifest)],
                              text=True, capture_output=True, timeout=10)

    def test_cli_detects_real_added_missing_and_same_size_change(self):
        result = self.cli("snapshot")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["files"], 2)
        clean = self.cli("verify")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        before = (self.root / "sub" / "one.txt").stat()
        path = self.root / "sub" / "one.txt"
        path.write_bytes(b"ABCD")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        (self.root / "two.txt").unlink()
        (self.root / "extra.txt").touch()
        dirty = self.cli("verify")
        self.assertEqual(dirty.returncode, 1, dirty.stderr)
        report = json.loads(dirty.stdout)
        self.assertEqual((report["changed"], report["missing"], report["unexpected"]),
                         (["sub/one.txt"], ["two.txt"], ["extra.txt"]))

    def test_snapshot_never_overwrites_manifest(self):
        self.manifest.write_bytes(b"preserve this")
        with self.assertRaises(FileExistsError):
            snapshot(self.root, self.manifest)
        self.assertEqual(self.manifest.read_bytes(), b"preserve this")

    def test_manifest_cannot_be_inside_tree(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            snapshot(self.root, self.root / "audit.json")

    def test_symlink_is_explicit_error_not_silently_skipped(self):
        try:
            (self.root / "alias").symlink_to(self.root / "two.txt")
        except OSError as exc:
            self.skipTest(str(exc))
        with self.assertRaisesRegex(ValueError, "Symbolic"):
            snapshot(self.root, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_rejects_invalid_relative_path_record(self):
        self.manifest.write_text(json.dumps({"format":"backup-integrity-v1",
            "files":{"../other":{"bytes":0,"sha256":"0"*64}}}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "relative"):
            load_manifest(self.manifest)

    def test_verification_is_read_only(self):
        snapshot(self.root, self.manifest)
        before = self.manifest.read_bytes()
        self.assertTrue(verify(self.root, self.manifest)["ok"])
        self.assertEqual(self.manifest.read_bytes(), before)
