"""
Partial clones (CLAUDE.md §8.12).

CI that only validates history - e.g. taf checking a commit chain - needs the
commits, not the documents: `--filter=tree:0 --no-checkout` downloads commits
only, and with no checkout smudge never runs, so zippy's lack of lazy fetching
does not matter.
"""

import pytest

from tests.framework.git_repo import GitRepo

CONTAINER = "refs/zippy/parts"
TRACKING = "refs/zippy-remotes/origin/parts"


def _object_types(repo) -> dict:
    out = repo.git("cat-file", "--batch-all-objects", "--batch-check=%(objecttype)")
    types = {}
    for t in out.split():
        types[t] = types.get(t, 0) + 1
    return types


def _check_commit_chain(repo, tip: str) -> int:
    """What a validator does with commits alone: every commit's content
    hashes to its oid, and its parents are in the chain. Reads no tree."""
    seen = 0
    for line in repo.git("rev-list", "--parents", tip).splitlines():
        oid, *parents = line.split()
        body = repo.run("cat-file", "commit", oid, binary=True).stdout
        hashed = repo.run("hash-object", "-t", "commit", "--stdin", input=body, binary=True)
        assert hashed.stdout.decode().strip() == oid
        header = body.split(b"\n\n", 1)[0].decode().splitlines()
        assert [l.split()[1] for l in header if l.startswith("parent ")] == parents
        seen += 1
    return seen


@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "with_image"}, "versions": 3}],
                         indirect=True)
def test_ci_clone_commits_only(pushed_repo):
    """`clone --filter=tree:0 --no-checkout` plus the container fetched with
    the same filter: branch and container chains validate, no tree or blob of
    any document is downloaded, and nothing fetches lazily on the way."""
    pushed_repo.origin.run("config", "uploadpack.allowFilter", "true")
    origin_main = pushed_repo.origin.rev_parse("main")
    origin_parts = pushed_repo.origin.rev_parse(CONTAINER)
    ci = pushed_repo.clone("ci", "--filter=tree:0", "--no-checkout")
    ci.run("fetch", "--filter=tree:0", "origin", f"+{CONTAINER}:{TRACKING}")
    assert ci.rev_parse(TRACKING) == origin_parts

    # Commits only, except main's root tree (no subtrees, no blobs): clone
    # fetches that one lazily even with --no-checkout.
    before = _object_types(ci)
    assert "blob" not in before and before.get("tree", 0) <= 1, before
    trees = ci.git("cat-file", "--batch-all-objects", "--batch-check=%(objecttype) %(objectname)")
    assert {l.split()[1] for l in trees.splitlines() if l.startswith("tree ")} <= \
        {ci.git("rev-parse", "origin/main^{tree}")}
    assert _check_commit_chain(ci, "origin/main") == len(pushed_repo.origin.commits("main"))
    assert _check_commit_chain(ci, TRACKING) == len(pushed_repo.origin.commits(CONTAINER))
    assert _object_types(ci) == before, "validating fetched objects lazily"
    assert ci.rev_parse("origin/main") == origin_main
    assert not (ci.path / "a.docx").exists()
