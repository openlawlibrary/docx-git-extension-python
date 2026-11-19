"""
A git repository driven only through the git command line.

The suite never imports the extension: everything it does to a repository is a
`git ...` or `git zippy ...` command, and everything it checks is read back the
same way. So the same tests run against the Python extension and, later, the
Rust binary (`--zippy DIR`).

The one thing read directly is the pointer (`git cat-file blob REV:PATH`). Its
format is a published spec (VERSION 1.0) that both implementations keep.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

POINTER_PREFIX = b"ZIPPY-POINTER"


class GitCommandError(AssertionError):
    """A git command failed; the message carries its output."""

    def __init__(self, cmd, proc):
        out = proc.stdout if isinstance(proc.stdout, str) else proc.stdout.decode("utf-8", "replace")
        err = proc.stderr if isinstance(proc.stderr, str) else proc.stderr.decode("utf-8", "replace")
        super().__init__(f"{' '.join(map(str, cmd))} -> exit {proc.returncode}\n"
                         f"--- stdout\n{out.strip()}\n--- stderr\n{err.strip()}")
        self.proc = proc


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class GitRepo:
    def __init__(self, path, name: Optional[str] = None):
        self.path = Path(path)
        self.name = name or self.path.name

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name} at {self.path}>"

    # --- running git -----------------------------------------------------

    def run(self, *args, check: bool = True, input=None, binary: bool = False,
            env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
        import os
        cmd = ["git", *map(str, args)]
        proc = subprocess.run(cmd, cwd=self.path, capture_output=True, input=input,
                              text=not binary, env={**os.environ, **env} if env else None)
        if check and proc.returncode != 0:
            raise GitCommandError(cmd, proc)
        return proc

    def git(self, *args, **kwargs) -> str:
        """Run git and return its stripped stdout."""
        return self.run(*args, **kwargs).stdout.strip()

    def ok(self, *args) -> bool:
        return self.run(*args, check=False).returncode == 0

    # --- refs and objects ------------------------------------------------

    def rev_parse(self, rev: str) -> Optional[str]:
        out = self.run("rev-parse", "-q", "--verify", f"{rev}^{{object}}", check=False)
        return out.stdout.strip() if out.returncode == 0 else None

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    def current_branch(self) -> str:
        return self.git("symbolic-ref", "--short", "HEAD")

    def branches(self, pattern: str = "refs/heads/") -> List[str]:
        return self.git("for-each-ref", "--format=%(refname:short)", pattern).split()

    def has_object(self, oid: str) -> bool:
        return self.ok("cat-file", "-e", oid)

    def commits(self, *revs: str) -> List[str]:
        """Every commit reachable from revs, oldest first."""
        if not revs:
            return []
        return self.git("rev-list", "--reverse", "--topo-order", *revs).split()

    # --- documents and pointers ------------------------------------------

    def documents(self, rev: str = "HEAD") -> List[str]:
        """Paths whose blob at rev is a zippy pointer."""
        out = self.run("grep", "-l", "-z", "--full-name", "-e", f"^{POINTER_PREFIX.decode()}",
                       rev, "--", check=False, binary=True)
        if out.returncode not in (0, 1):
            raise GitCommandError(["git", "grep", rev], out)
        prefix = f"{rev}:".encode()
        return sorted(p[len(prefix):].decode("utf-8") for p in out.stdout.split(b"\0") if p)

    def pointer_text(self, rev: str, path: str) -> bytes:
        return self.run("cat-file", "blob", f"{rev}:{path}", binary=True).stdout

    def pointer(self, rev: str, path: str) -> Dict[str, str]:
        """The first value of each line keyword: TREE, HASH, PROFILE, ..."""
        text = self.pointer_text(rev, path)
        assert text.startswith(POINTER_PREFIX), f"{rev}:{path} is not a pointer: {text[:60]!r}"
        fields: Dict[str, str] = {}
        for line in text.decode("utf-8").splitlines()[1:]:
            key, _, value = line.partition(" ")
            fields.setdefault(key, value)
        return fields

    def checkout_bytes(self, rev: str, path: str) -> bytes:
        """The document as checkout writes it (the smudge filter runs), without
        touching the working tree."""
        return self.run("cat-file", "--filters", f"{rev}:{path}", binary=True).stdout

    def index_blob(self, path: str) -> bytes:
        return self.run("cat-file", "blob", f":{path}", binary=True).stdout

    # --- working tree ----------------------------------------------------

    def write(self, path: str, data: bytes) -> None:
        target = self.path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def read(self, path: str) -> bytes:
        return (self.path / path).read_bytes()

    def status(self) -> str:
        return self.git("status", "--porcelain=v1", "--untracked-files=all")
