"""Explicit-file integrity checking. Never modify input files."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from . import __version__

MAX_MANIFEST = 4 * 1024 * 1024
MAX_FILES = 10_000
MAX_PATH = 1024
BLOCK = 1024 * 1024
DIGEST_LENGTH = {"sha256": 64, "sha512": 128}
PART = re.compile(r"[A-Za-z0-9_. -]+")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1,10))}


class Invalid(ValueError):
    pass


def portable_path(path: object) -> str:
    if not isinstance(path, str) or not path or len(path) > MAX_PATH:
        raise Invalid("invalid relative path")
    for part in path.split("/"):
        if (not PART.fullmatch(part) or part in {".", ".."}
                or part.endswith((".", " ")) or part.startswith(" ")
                or part.split(".")[0].rstrip(" ").upper() in RESERVED or len(part) > 255):
            raise Invalid("unsafe or nonportable relative path")
    return path


def no_duplicate(paths: list[str]) -> None:
    if not 1 <= len(paths) <= MAX_FILES:
        raise Invalid("manifest must contain 1 to 10000 entries")
    if len({p.casefold() for p in paths}) != len(paths):
        raise Invalid("duplicate file paths")


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def root_dir(root: Path) -> Path:
    info = root.lstat()
    if is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise Invalid("root must be a real directory, not a symlink")
    return root.resolve(strict=True)


def regular_under(root: Path, relative: str) -> Path:
    path = root
    parts = portable_path(relative).split("/")
    for i, part in enumerate(parts):
        path = path / part
        info = path.lstat()
        if is_link(info):
            raise Invalid("symlinks and reparse points are not supported")
        if i == len(parts)-1:
            if not stat.S_ISREG(info.st_mode):
                raise Invalid("input must be a regular file")
        elif not stat.S_ISDIR(info.st_mode):
            raise Invalid("parent must be a real directory")
    return path


def open_regular(path: Path):
    before = path.lstat()
    if is_link(before) or not stat.S_ISREG(before.st_mode):
        raise Invalid("input must be a regular file, not a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        after = os.fstat(fd)
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise Invalid("file changed during open")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def hash_file(root: Path, relative: str, algorithm: str) -> str:
    path = regular_under(root, relative)
    digest = hashlib.new(algorithm)
    with open_regular(path) as stream:
        before = os.fstat(stream.fileno())
        while chunk := stream.read(BLOCK):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise Invalid("file changed while hashing")
    return digest.hexdigest()


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("duplicate JSON fields")
        result[key] = value
    return result


def read_manifest(path: Path) -> tuple[str, dict[str, str]]:
    with open_regular(path) as stream:
        data = stream.read(MAX_MANIFEST + 1)
    if len(data) > MAX_MANIFEST:
        raise Invalid("manifest exceeds 4 MiB")
    try:
        obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Invalid("invalid UTF-8 JSON manifest") from exc
    if (not isinstance(obj, dict) or set(obj) != {"version", "algorithm", "files"}
            or type(obj["version"]) is not int or obj["version"] != 1
            or not isinstance(obj["algorithm"], str) or obj["algorithm"] not in DIGEST_LENGTH
            or not isinstance(obj["files"], list)):
        raise Invalid("unsupported manifest schema")
    algorithm = obj["algorithm"]
    paths = []
    entries = {}
    if not 1 <= len(obj["files"]) <= MAX_FILES:
        raise Invalid("manifest must contain 1 to 10000 entries")
    for entry in obj["files"]:
        if not isinstance(entry, dict) or set(entry) != {"path", "digest"}:
            raise Invalid("invalid file entry")
        name = portable_path(entry["path"])
        digest = entry["digest"]
        if not isinstance(digest, str) or len(digest) != DIGEST_LENGTH[algorithm] or not re.fullmatch(r"[0-9a-f]+", digest):
            raise Invalid("invalid digest")
        paths.append(name)
        entries[name] = digest
    no_duplicate(paths)
    return algorithm, entries


def generate(root: Path, output: Path, algorithm: str, paths: list[str]) -> None:
    paths = [portable_path(p) for p in paths]
    no_duplicate(paths)
    files = [{"path": p, "digest": hash_file(root, p, algorithm)} for p in sorted(paths)]
    payload = (json.dumps({"version": 1, "algorithm": algorithm, "files": files}, indent=2) + "\n").encode("utf-8")
    if len(payload) > MAX_MANIFEST:
        raise Invalid("manifest exceeds 4 MiB")
    # Exclusive creation: no overwrite, including a dangling symlink.
    with output.open("xb") as stream:
        stream.write(payload)
    print(f"Created manifest for {len(files)} files ({algorithm}).")


def verify(root: Path, manifest: Path) -> int:
    algorithm, entries = read_manifest(manifest)
    failed = 0
    for name, expected in entries.items():
        try:
            actual = hash_file(root, name, algorithm)
        except (OSError, Invalid):
            print(f"UNREADABLE {name}")
            failed += 1
            continue
        if actual != expected:
            print(f"MISMATCH {name}")
            failed += 1
        else:
            print(f"OK {name}")
    print(f"{len(entries)-failed}/{len(entries)} verified.")
    return int(bool(failed))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="checksumkit", description="Generate and verify portable file integrity manifests")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("generate", help="Hash explicitly named files")
    create.add_argument("--root", type=Path, default=Path("."))
    create.add_argument("--output", type=Path, default=Path("checksums.json"))
    create.add_argument("--algorithm", choices=sorted(DIGEST_LENGTH), default="sha256")
    create.add_argument("files", nargs="+", help="Slash-delimited relative file paths beneath root")
    check = sub.add_parser("verify", help="Check the files in a manifest")
    check.add_argument("--root", type=Path, default=Path("."))
    check.add_argument("--manifest", type=Path, default=Path("checksums.json"))
    args = parser.parse_args(argv)
    try:
        root = root_dir(args.root)
        if args.command == "generate":
            generate(root, args.output, args.algorithm, args.files)
        else:
            return verify(root, args.manifest)
    except Invalid as exc:
        print(f"ChecksumKit: {exc}", file=sys.stderr)
        return 2
    except FileExistsError:
        print("ChecksumKit: output already exists; no overwrite.", file=sys.stderr)
        return 2
    except OSError:
        print("ChecksumKit: unable to read an input or create the output.", file=sys.stderr)
        return 2
    return 0
