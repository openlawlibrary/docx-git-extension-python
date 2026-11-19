"""
Checks: what must hold, read back through git. A check raises AssertionError
with enough context to see what went wrong.

The invariants (checked by scenarios after their steps):
  - a document in the working tree is the exact bytes that went in, and git
    sees no change (`git status` clean: clean is deterministic);
  - every version of every document reachable from a branch checks out
    byte-identical, also in a fresh clone of the origin;
  - `git zippy verify` passes for every pushed branch;
  - gc never loses a committed version.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Dict, Iterable, Optional, Set, Tuple

from .git_repo import GitRepo, sha256


def _expected(scenario, digest: str, where: str) -> Optional[bytes]:
    if scenario is None:
        return None
    assert digest in scenario.known, f"{where}: HASH {digest} is no version this test wrote"
    doc = scenario.known[digest]
    return doc if isinstance(doc, bytes) else doc.to_bytes()


# Known gap (CLAUDE.md §2): the filters log into the working tree. Ignored by
# check_status_clean so it does not mask everything else; test_known_gaps.py
# fails on it on its own. Remove once the logs move to .git/zippy/.
KNOWN_UNTRACKED = ("?? zippy_clean.log", "?? zippy_smudge.log")


def check_status_clean(repo: GitRepo, strict: bool = False) -> None:
    lines = repo.status().splitlines()
    if not strict:
        lines = [l for l in lines if l not in KNOWN_UNTRACKED]
    assert not lines, f"{repo.name}: git status is not clean:\n" + "\n".join(lines)


def check_worktree(repo, scenario=None) -> int:
    """Every document at HEAD is in the working tree as written. Returns the count."""
    scenario = scenario or getattr(repo, "scenario", None)
    paths = repo.documents("HEAD")
    for path in paths:
        ptr = repo.pointer("HEAD", path)
        data = repo.read(path)
        where = f"{repo.name}:{path}"
        assert sha256(data) == ptr["HASH"], f"{where}: working tree differs from the pointer's HASH"
        expected = _expected(scenario, ptr["HASH"], where)
        assert expected is None or data == expected, f"{where}: differs from the bytes written"
    check_status_clean(repo)
    return len(paths)


def check_verify(repo, *revs: str) -> None:
    for rev in revs or ("HEAD",):
        proc = repo.run("zippy", "verify", rev, check=False)
        assert proc.returncode == 0, f"{repo.name}: git zippy verify {rev} failed:\n{proc.stdout}{proc.stderr}"


def check_all_versions(repo, *revs: str, scenario=None) -> int:
    """Every version of every document reachable from revs checks out
    byte-identical (the smudge filter runs, the working tree is untouched).
    Returns the number of distinct versions checked."""
    scenario = scenario or getattr(repo, "scenario", None)
    seen: Set[Tuple[str, str]] = set()
    for commit in repo.commits(*revs):
        for path in repo.documents(commit):
            blob = repo.git("rev-parse", f"{commit}:{path}")
            key = (blob, path.rsplit(".", 1)[-1])
            if key in seen:
                continue
            seen.add(key)
            ptr = repo.pointer(commit, path)
            where = f"{repo.name}:{commit[:10]}:{path}"
            data = repo.checkout_bytes(commit, path)
            assert sha256(data) == ptr["HASH"], f"{where}: checkout is not byte-identical"
            expected = _expected(scenario, ptr["HASH"], where)
            assert expected is None or data == expected, f"{where}: differs from the bytes written"
    return len(seen)


def remote_branches(repo) -> list:
    return [b for b in repo.branches("refs/remotes/origin/") if not b.endswith("/HEAD") and b != "origin"]


def check_fresh_clone(scenario, *args: str):
    """Clone the origin anew; the checkout, every pushed branch's verify and
    every version on every pushed branch must be right. Returns the clone."""
    fresh = scenario.fresh_clone("fresh", *args)
    if fresh.rev_parse("HEAD"):
        check_worktree(fresh)
    branches = remote_branches(fresh)
    if branches:
        check_verify(fresh, *branches)
        check_all_versions(fresh, *branches)
    return fresh


@contextmanager
def offline(repo):
    """The origin is unreachable inside the block: nothing can be fetched."""
    url = repo.git("remote", "get-url", "origin")
    repo.run("remote", "set-url", "origin", str(repo.path / "no-such-remote.git"))
    try:
        yield
    finally:
        repo.run("remote", "set-url", "origin", url)


def check_survives_gc(repo, *revs: str) -> int:
    """After dropping everything unreachable, every version reachable from
    revs (default: all local branches) still checks out - with no origin to
    fetch from."""
    from .tasks import gc_prune
    gc_prune(repo)
    with offline(repo):
        return check_all_versions(repo, *(revs or repo.branches()))


def check_pushed_at_most(result, max_bytes: int) -> None:
    assert result.bytes <= max_bytes, f"push sent {result.bytes} bytes, budget {max_bytes}"


def check_on_origin(scenario, branch: str, commit: Optional[str] = None) -> None:
    at = scenario.origin.rev_parse(f"refs/heads/{branch}")
    assert at is not None, f"{branch} is not on the origin"
    assert commit is None or at == commit, f"origin {branch} is at {at}, expected {commit}"


def check_not_on_origin(scenario, branch: str) -> None:
    at = scenario.origin.rev_parse(f"refs/heads/{branch}")
    assert at is None, f"{branch} reached the origin ({at})"


def check_origin_lacks(scenario, oids: Iterable[str], what: str = "object") -> None:
    present = [o for o in oids if scenario.origin.has_object(o)]
    assert not present, f"the origin has {what}(s) it should not: {present}"


def trees_at(repo, rev: str) -> Dict[str, str]:
    """{path: TREE} for every document at rev."""
    return {p: repo.pointer(rev, p)["TREE"] for p in repo.documents(rev)}


def git_blob_oid(data: bytes) -> str:
    import hashlib
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def check_lfs_on_origin(scenario, content: bytes, in_lfs: bool = True) -> None:
    """A part's bytes are in the origin's LFS store and not a git blob there
    (in_lfs), or the other way round."""
    oid = sha256(content)
    lfs_file = scenario.origin.path / "lfs" / "objects" / oid[:2] / oid[2:4] / oid
    blob = scenario.origin.has_object(git_blob_oid(content))
    if in_lfs:
        assert lfs_file.is_file(), f"LFS object {oid} is not on the origin"
        assert not blob, "the part is in LFS but also a git blob on the origin"
    else:
        assert blob, "the part is not a git blob on the origin"
        assert not lfs_file.exists(), f"the part went to LFS ({oid})"


def check_hooks_installed(repo) -> None:
    hooks = repo.path / repo.git("rev-parse", "--git-path", "hooks")
    missing = [h for h in ("post-commit", "pre-push") if not (hooks / h).is_file()]
    assert not missing, f"{repo.name}: hooks missing: {missing}"
