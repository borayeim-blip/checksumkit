import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from checksumkit.cli import main, Invalid, portable_path, read_manifest


class ChecksumKitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "checksums.json"
        self.file = self.root / "hello.txt"
        self.file.write_bytes(b"hello\x00\xff")

    def run_cli(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def generate(self, *paths, algorithm="sha256"):
        return self.run_cli("generate", "--root", str(self.root),
                            "--output", str(self.manifest), "--algorithm", algorithm, *paths)

    def verify(self):
        return self.run_cli("verify", "--root", str(self.root), "--manifest", str(self.manifest))

    def write_manifest(self, files, algorithm="sha256", version=1):
        self.manifest.write_text(json.dumps({"version": version, "algorithm": algorithm, "files": files}), encoding="utf-8")

    def test_sha256(self):
        self.assertEqual(self.generate("hello.txt")[0], 0)
        algo, entries = read_manifest(self.manifest)
        self.assertEqual(algo, "sha256")
        self.assertEqual(entries["hello.txt"], hashlib.sha256(self.file.read_bytes()).hexdigest())
        self.assertEqual(self.verify()[0], 0)

    def test_sha512_nested_spaces(self):
        (self.root / "sub").mkdir()
        (self.root / "sub" / "release notes.txt").write_bytes(b"example")
        self.assertEqual(self.generate("sub/release notes.txt", "hello.txt", algorithm="sha512")[0], 0)
        algo, entries = read_manifest(self.manifest)
        self.assertEqual(algo, "sha512")
        self.assertEqual(entries["hello.txt"], hashlib.sha512(self.file.read_bytes()).hexdigest())
        self.assertEqual(self.verify()[0], 0)

    def test_mismatch(self):
        self.generate("hello.txt")
        self.file.write_bytes(b"changed")
        code, out, _ = self.verify()
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH hello.txt", out)

    def test_missing(self):
        self.generate("hello.txt")
        self.file.unlink()
        code, out, _ = self.verify()
        self.assertEqual(code, 1)
        self.assertIn("UNREADABLE hello.txt", out)

    def test_no_overwrite(self):
        self.manifest.write_text("existing safe content")
        self.assertEqual(self.generate("hello.txt")[0], 2)
        self.assertEqual(self.manifest.read_text(), "existing safe content")

    def test_reject_paths(self):
        for path in ("/etc/passwd", "../secret", "a/../secret", "a//b", "C:/file", "C:relative", "a\\b", "x/.", "NUL.txt", "CON .txt", "hello ", "hello.", "a\nother"):
            with self.subTest(path=path), self.assertRaises(Invalid):
                portable_path(path)

    def test_reject_duplicate_generation(self):
        self.assertEqual(self.generate("hello.txt", "HELLO.TXT")[0], 2)
        self.assertFalse(self.manifest.exists())

    def test_reject_duplicate_manifest(self):
        self.write_manifest([{"path": "hello.txt", "digest": "a"*64}, {"path":"HELLO.TXT","digest":"a"*64}])
        self.assertEqual(self.verify()[0], 2)

    def test_reject_invalid_schema(self):
        for algorithm, version, digest in [("md5",1,"a"*64), ("sha256", True, "a"*64), ("sha256", 1, "x"*64), ("sha512",1,"a"*64)]:
            with self.subTest(algorithm=algorithm, version=version):
                self.write_manifest([{"path":"hello.txt", "digest":digest}], algorithm, version)
                self.assertEqual(self.verify()[0], 2)

    def test_reject_duplicate_json_fields(self):
        self.manifest.write_text('{"version":1,"version":1,"algorithm":"sha256","files":[]}')
        self.assertEqual(self.verify()[0], 2)

    def test_reject_traversal_manifest(self):
        self.write_manifest([{"path":"../hello.txt","digest":"a"*64}])
        self.assertEqual(self.verify()[0], 2)

    def test_reject_directory(self):
        (self.root / "dir").mkdir()
        self.assertEqual(self.generate("dir")[0], 2)
        self.assertFalse(self.manifest.exists())

    def test_reject_leaf_symlink(self):
        link = self.root / "linked.txt"
        try:
            link.symlink_to(self.file)
        except OSError:
            self.skipTest("OS does not permit symlink creation")
        self.assertEqual(self.generate("linked.txt")[0], 2)

    def test_reject_parent_symlink(self):
        nested = self.root / "subdir"
        nested.mkdir()
        (nested / "hello.txt").write_bytes(b"example")
        link = self.root / "linked"
        try:
            link.symlink_to(nested, target_is_directory=True)
        except OSError:
            self.skipTest("OS does not permit directory symlink creation")
        self.assertEqual(self.generate("linked/hello.txt")[0], 2)

    def test_reject_symlink_during_verify(self):
        self.generate("hello.txt")
        self.file.rename(self.root / "replacement.txt")
        try:
            self.file.symlink_to(self.root / "replacement.txt")
        except OSError:
            self.skipTest("OS does not permit symlink creation")
        self.assertEqual(self.verify()[0], 1)

    def test_manifest_size_limit(self):
        self.manifest.write_bytes(b" " * (4*1024*1024+1))
        self.assertEqual(self.verify()[0], 2)


if __name__ == "__main__":
    unittest.main()
