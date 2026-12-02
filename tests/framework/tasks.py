"""
Tasks: what a user does, as git commands. Each takes the client as `repo`
(SetupManager passes it) and can be called directly as well.

Every document a task writes is registered with the scenario, so the checks
know the exact bytes that went in.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from .documents import Document, document_for
from .git_repo import GitCommandError, GitRepo, sha256

DEFAULT_PATTERNS = ("*.docx", "*.odt", "*.epub")


# --- setup ---------------------------------------------------------------

def track(repo, patterns: Sequence[str] = DEFAULT_PATTERNS, lfs=True,
          message: Optional[str] = "track documents") -> None:
    """`git zippy track`; lfs: True (default image types), False, or "png,jpg"."""
    args = list(patterns)
    if lfs is True:
        args.append("--lfs")
    elif lfs:
        args.append(f"--lfs={lfs}")
    repo.run("zippy", "track", *args)
    repo.run("add", ".gitattributes", ".gitignore")   # as docs/how-to/track-documents.md
    if message:
        commit(repo, message)


# --- documents -----------------------------------------------------------

def add_documents(repo, documents: Dict[str, object], message: Optional[str] = "add documents",
                  seed: int = 0) -> None:
    """documents: {path: Document | bytes | preset name | make_document kwargs}."""
    for n, (path, spec) in enumerate(documents.items()):
        repo.write(path, repo.scenario.register(document_for(path, spec, seed + n)))
    repo.run("add", "--", *documents)
    if message:
        commit(repo, message)


def stage(repo, path: str, data: bytes) -> None:
    """`git add` a document just rewritten in place, and make sure the index
    holds its pointer.

    A one-character edit often keeps the file's size (and inode); written in
    the same second as the stat data git cached, `git add` can then take the
    file as unchanged and keep the old pointer (seen once in three full runs
    under `-n auto` on WSL2, 2026-11-19; not reproduced in isolation). Clean
    reads only stdin and is deterministic, so this is git's stat cache: the retry
    re-cleans with --renormalize, which ignores the stat data, and the warning
    keeps it visible in the run summary."""
    import warnings
    repo.run("add", "--", path)
    if _index_hash(repo, path) == sha256(data):
        return
    warnings.warn(f"{repo.name}:{path}: git add kept the previous pointer (stale stat data); "
                  f"re-cleaned with --renormalize")
    repo.run("add", "--renormalize", "--", path)
    got = _index_hash(repo, path)
    assert got == sha256(data), f"{repo.name}:{path}: the index pointer's HASH is {got}, " \
                                f"not the {sha256(data)} just written"


def _index_hash(repo, path: str) -> Optional[str]:
    for line in repo.index_blob(path).decode("utf-8", "replace").splitlines()[:6]:
        if line.startswith("HASH "):
            return line[5:].strip()
    return None


def _next_edit(repo) -> int:
    s = repo.scenario
    s.edit_counter = getattr(s, "edit_counter", 0) + 1
    return s.edit_counter


def edit_document(repo, path: str, message: Optional[str] = None, n: Optional[int] = None) -> Document:
    """A one-character edit of the document in the working tree; every call in
    a scenario flips a different letter, so no two versions are equal."""
    doc = repo.document(path)
    assert isinstance(doc, Document), f"{path}: not a document this test wrote"
    new = doc.edit_text(_next_edit(repo) if n is None else n)
    data = repo.scenario.register(new)
    repo.write(path, data)
    stage(repo, path, data)
    if message:
        commit(repo, message)
    return new


def add_paragraph(repo, path: str, message: Optional[str] = None) -> Document:
    doc = repo.document(path)
    new = doc.add_paragraph(seed=10_000 + _next_edit(repo))
    data = repo.scenario.register(new)
    repo.write(path, data)
    stage(repo, path, data)
    if message:
        commit(repo, message)
    return new


def add_image(repo, path: str, size: int = 50_000, message: Optional[str] = None) -> Document:
    doc = repo.document(path)
    new = doc.add_image(seed=20_000 + _next_edit(repo), size=size)
    data = repo.scenario.register(new)
    repo.write(path, data)
    stage(repo, path, data)
    if message:
        commit(repo, message)
    return new


def delete_document(repo, path: str, message: Optional[str] = None) -> None:
    repo.run("rm", "-q", "--", path)
    if message:
        commit(repo, message)


def rename_document(repo, old: str, new: str, message: Optional[str] = None) -> None:
    (repo.path / new).parent.mkdir(parents=True, exist_ok=True)
    repo.run("mv", "--", old, new)
    if message:
        commit(repo, message)


def touch_documents(repo) -> None:
    """Change every document's mtime, so git re-runs clean on `git status`."""
    import os
    import time
    t = time.time() + 5
    for path in repo.documents("HEAD"):
        os.utime(repo.path / path, (t, t))


# --- commits and branches ------------------------------------------------

def commit(repo, message: str = "commit", all: bool = False) -> str:
    repo.run("commit", "-q", *(["-a"] if all else []), "-m", message)
    return repo.head()


def amend(repo, path: Optional[str] = None) -> str:
    """Amend the last commit, with a new version of `path` if given."""
    if path:
        edit_document(repo, path)
    repo.run("commit", "-q", "--amend", "--no-edit")
    return repo.head()


def create_branch(repo, name: str, start: Optional[str] = None) -> None:
    repo.run("checkout", "-q", "-b", name, *([start] if start else []))


def checkout(repo, rev: str) -> None:
    repo.run("checkout", "-q", rev)


def reset_hard(repo, rev: str) -> None:
    repo.run("reset", "-q", "--hard", rev)


def conflicts(repo) -> List[str]:
    return repo.git("diff", "--name-only", "--diff-filter=U").splitlines()


def resolve(repo, side: str = "theirs", message: Optional[str] = None) -> List[str]:
    """Take one side of every conflicted document, then commit."""
    paths = conflicts(repo)
    stage = {"ours": "2", "theirs": "3"}[side]
    for p in paths:
        stages = {line.split()[2] for line in repo.git("ls-files", "-u", "--", p).splitlines()}
        if stage in stages:
            repo.run("checkout", f"--{side}", "--", p)
            repo.run("add", "--", p)
        else:                                   # that side deleted (or renamed) it
            repo.run("rm", "-q", "--", p)
    repo.run("commit", "-q", "--no-edit", *(["-m", message] if message else []))
    return paths


def merge(repo, branch: str, resolve_with: Optional[str] = None) -> bool:
    """Merge; on a conflict take `resolve_with` (ours/theirs) or raise.
    Returns whether there was a conflict."""
    proc = repo.run("merge", "-q", "--no-edit", branch, check=False)
    if proc.returncode == 0:
        return False
    if not resolve_with or not conflicts(repo):
        raise GitCommandError(["git", "merge", branch], proc)
    resolve(repo, resolve_with)
    return True


def rebase(repo, onto: str) -> None:
    repo.run("rebase", "-q", onto)


def cherry_pick(repo, rev: str) -> str:
    repo.run("cherry-pick", rev)
    return repo.head()


# --- remote --------------------------------------------------------------

@dataclass
class PushResult:
    ok: bool
    bytes: int            # sent to the origin by this push, container push included
    stderr: str


def push(repo, branch: Optional[str] = None, expect: str = "ok",
         args: Iterable[str] = ()) -> PushResult:
    """expect: "ok", "rejected" or "any"."""
    before = repo.scenario.pushed_bytes()
    proc = repo.run("push", "-q", *args, "origin", branch or repo.current_branch(), check=False)
    result = PushResult(proc.returncode == 0, repo.scenario.pushed_bytes() - before, proc.stderr)
    if expect == "ok" and not result.ok:
        raise GitCommandError(["git", "push"], proc)
    if expect == "rejected" and result.ok:
        raise AssertionError(f"push of {branch or repo.current_branch()} was expected to fail")
    repo.scenario.last_push = result
    return result


def fetch(repo) -> int:
    """`git fetch origin`; returns the bytes the origin sent."""
    before = repo.scenario.fetched_bytes()
    repo.run("fetch", "-q", "origin")
    return repo.scenario.fetched_bytes() - before


def pull(repo, resolve_with: Optional[str] = None) -> bool:
    """`git pull` (merge). Returns whether there was a conflict."""
    fetch(repo)
    branch = repo.current_branch()
    if not repo.rev_parse(f"origin/{branch}"):
        return False
    return merge(repo, f"origin/{branch}", resolve_with)


# --- maintenance ---------------------------------------------------------

def stash(repo) -> None:
    repo.run("stash", "-q")


def stash_pop(repo) -> None:
    repo.run("stash", "pop", "-q")


def sync(repo) -> None:
    """`git zippy sync origin`: merge the container with the origin's and push it."""
    repo.run("zippy", "sync", "origin")


def gc_prune(repo) -> None:
    """Drop everything unreachable right now: reflogs expired, gc --prune=now."""
    repo.run("reflog", "expire", "--expire=now", "--all")
    repo.run("gc", "-q", "--prune=now")


def set_origin_url(repo, url: str) -> None:
    repo.run("remote", "set-url", "origin", url)


def install_origin_hook(origin: GitRepo, name: str, script: str) -> None:
    """A server-side hook in the bare origin (e.g. pre-receive rejecting a ref)."""
    hook = origin.path / "hooks" / name
    hook.write_text("#!/bin/sh\n" + script)
    hook.chmod(0o755)
