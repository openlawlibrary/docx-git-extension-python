#!/usr/bin/env python3
"""
zippy_checkout.py - `git zippy checkout [PATH...]`: replace pointer files in
the working tree with the documents they describe.

Files hold pointer text instead of documents when a rebuild failed (smudge
writes the pointer and reports it; see smudge_filter.py), or in a clone made
before zippy was installed (git wrote the blobs as they are). `git checkout
-- .` does not fix that: the files' stat data still matches the index, so git
doesn't look at them again. Like `git lfs checkout`, this command:

- picks the files with filter=zippy whose content is exactly the pointer the
  index holds (`git hash-object --no-filters` equals the index's blob), so a
  document you edited, or a pointer you changed by hand, is never touched;
- deletes them and checks them out again, which runs smudge on each.

Staged and unstaged changes to other files are kept. `git zippy install`
lists such files when it finds them in the repository it runs in.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import List, Sequence

MAGIC = b"ZIPPY-POINTER"


def _git(cwd, *args, input=None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, input=input, capture_output=True, check=True)


def _split(out: bytes) -> List[str]:
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def pointer_files(top, pathspecs: Sequence[str] = (), cwd=None) -> List[str]:
    """Paths (relative to the top folder) of zippy-filtered files whose working
    copy is the index's pointer, byte for byte. `pathspecs` are relative to
    `cwd` (default: the top folder), as on git's command line."""
    top = Path(top)
    staged = {}                                       # path -> index blob oid (stage 0)
    out = _git(cwd or top, "ls-files", "-s", "-z", "--full-name", "--", *pathspecs).stdout
    for record in _split(out):
        info, path = record.split("\t", 1)
        mode, oid, stage = info.split()
        if stage == "0" and mode in ("100644", "100755"):
            staged[path] = oid
    if not staged:
        return []
    attrs = _split(_git(top, "check-attr", "-z", "--stdin", "filter",
                        input=b"\0".join(p.encode("utf-8", "surrogateescape") for p in staged)
                        + b"\0").stdout)
    zippy = [attrs[i] for i in range(0, len(attrs), 3) if attrs[i + 2] == "zippy"]
    candidates = []
    for path in zippy:
        try:
            with open(top / path, "rb") as f:
                if f.read(len(MAGIC)) == MAGIC:
                    candidates.append(path)
        except OSError:                               # deleted, a folder now, unreadable
            continue
    if not candidates:
        return []
    oids = _git(top, "hash-object", "--no-filters", "--stdin-paths",
                input="".join(p + "\n" for p in candidates).encode("utf-8", "surrogateescape")
                ).stdout.decode().split()
    return [p for p, oid in zip(candidates, oids) if staged[p] == oid]


def checkout(top, paths: Sequence[str]) -> int:
    """Delete `paths` and check them out again from the index (smudge runs).
    Returns git's exit status; git prints any failure itself."""
    top = Path(top)
    for path in paths:
        (top / path).unlink()
    return subprocess.run(
        ["git", "checkout", "--pathspec-from-file=-", "--pathspec-file-nul"], cwd=top,
        input=b"".join(p.encode("utf-8", "surrogateescape") + b"\0" for p in paths)).returncode


def report(paths: Sequence[str], limit: int = 10) -> List[str]:
    """What `git zippy install` prints when it finds pointer files."""
    lines = [f"{len(paths)} file(s) here still hold pointer text instead of the document "
             f"(a rebuild failed, or checked out before zippy was installed):"]
    lines += [f"    {p}" for p in paths[:limit]]
    if len(paths) > limit:
        lines.append(f"    ... and {len(paths) - limit} more")
    lines.append("  Restore them (only these files; your other changes are kept): git zippy checkout")
    return lines
