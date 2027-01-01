# ChecksumKit

**Portable file integrity manifests.** Generate and verify SHA-256 or SHA-512
hashes for files you explicitly select. Python 3.10+; no runtime dependencies.

## Install

```sh
python -m pip install git+https://github.com/borayeim-blip/checksumkit.git
checksumkit --version
```

From a local checkout: `python -m pip install .`.

## Quick start

```sh
checksumkit generate --root examples --output checksums.json hello.txt "release notes.txt"
checksumkit verify --root examples --manifest checksums.json
```

For SHA-512, add `--algorithm sha512` while generating, and choose a new output
filename. The verifier reads the algorithm from the manifest. Manifests are JSON,
version 1, containing an algorithm and a sorted list of file paths and lowercase
hex digests. The verification command prints each checked path and status.

## Operational safety

- Explicit files only, no directory recursion. Paths are relative to the root
  using forward slashes, even on Windows. Absolute paths, traversal components,
  backslashes, symlinks, Windows reparse points, nonregular files and duplicate
  paths (also case-insensitive) are rejected.
- Portable path subset: ASCII letters, digits, dot, hyphen, underscore and internal
  spaces; no trailing dots/spaces or Windows device names. Maximum 255
  characters per component, 1024 per path.
- 1–10,000 entries, maximum 4 MiB manifest. File contents are streamed in
  1 MiB chunks. Output is a new file only; existing outputs cannot be overwritten.
- Input and manifest contents are not printed or transmitted. Manifest names and
  hashes can themselves reveal sensitive file information; share only intentionally.
  An interrupted write can leave an incomplete new manifest; use a fresh output
  filename after a failure.
- Use a trusted, stable working directory. Symlink checks, file identity and
  file-stat checks reduce accidental races, but portable path checks are **not**
  an OS-level sandbox or atomic snapshot: concurrent changes to directory
  components can race checks, and hard links or other filesystem aliases can
  refer to the same content. Do not use on attacker-controlled, concurrently
  changing trees. Verify only with a trusted manifest.
- Hashes detect changes relative to that manifest; they do not establish
  authorship/authenticity or prove a file is safe. Obtain trusted manifests over
  authenticated channels, or sign them separately.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Manifest created or all files verified |
| 1 | One or more manifest entries missing, unreadable, unsafe or mismatched |
| 2 | Invalid arguments/schema/root, manifest inaccessible or output failure |

The verifier does not repair, delete or download files.

## Development

```sh
python -m pip install .
python -m unittest discover -s tests -v
```

MIT © YEIM BORA.
