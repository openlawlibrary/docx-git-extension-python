"""
refs/zippy/local and refs/zippy/staged (CLAUDE.md §8.13): clean records every
new version in staged, post-commit keeps the parts trees of new commits in
local, never pushed; pre-push publishes only the trees of the commits
it pushes and drops them from local. So versions never pushed (other branches,
amended or squashed commits) stay on this machine.
"""

from tests.framework import checks, tasks

LOCAL = "refs/zippy/local"
PARTS = "refs/zippy/parts"
STAGED = "refs/zippy/staged"


def holds(repo, ref: str, tree: str) -> bool:
    # not repo.rev_parse: its ^{object} would become part of the path
    return repo.ok("rev-parse", "-q", "--verify", f"{ref}:{tree[:2]}/{tree[2:4]}/{tree}")


def test_unpushed_versions_stay_local(pushed_repo):
    """Amended-away versions and an unpushed branch's versions are not sent
    with a push of main; they stay in refs/zippy/local and check out locally."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "draft")
    amended_away = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.amend(p, "a.docx")
    pushed = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.create_branch(p, "draft")
    tasks.edit_document(p, "a.docx", "never pushed")
    unpushed_branch = checks.trees_at(p, "HEAD")["a.docx"]
    checks.check_verify(p)                               # local versions are fine locally
    tasks.checkout(p, "main")
    tasks.push(p, "main")
    checks.check_origin_lacks(pushed_repo, [amended_away, unpushed_branch], "parts tree")
    assert holds(p, PARTS, pushed) and not holds(p, LOCAL, pushed)
    assert holds(p, LOCAL, unpushed_branch) and holds(p, LOCAL, amended_away)
    assert not pushed_repo.origin.rev_parse(LOCAL), "refs/zippy/local must never be pushed"
    checks.check_all_versions(p, "main", "draft")
    checks.check_fresh_clone(pushed_repo)


def test_branches_publish_one_at_a_time(pushed_repo):
    """Commit on A, switch, commit on B: local holds both; pushing A publishes
    A's tree only, pushing B the rest, and local ends empty."""
    p = pushed_repo.publisher
    tasks.create_branch(p, "a")
    tasks.edit_document(p, "a.docx", "on a")
    t_a = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.create_branch(p, "b", "main")
    tasks.edit_document(p, "a.docx", "on b")
    t_b = checks.trees_at(p, "HEAD")["a.docx"]
    assert holds(p, LOCAL, t_a) and holds(p, LOCAL, t_b)

    tasks.push(p, "a")
    assert holds(p, PARTS, t_a) and not holds(p, PARTS, t_b)
    assert not holds(p, LOCAL, t_a) and holds(p, LOCAL, t_b)
    checks.check_origin_lacks(pushed_repo, [t_b], "parts tree")

    tasks.push(p, "b")
    assert holds(p, PARTS, t_b)
    assert p.rev_parse(LOCAL) is None, "everything is published"
    checks.check_fresh_clone(pushed_repo)


def test_prune_keeps_what_the_reflog_names(pushed_repo):
    """`git zippy prune` keeps a deleted branch's trees while a reflog entry
    names its commit (so `git reflog` recovery still checks out), and drops
    them once the reflog has expired."""
    p = pushed_repo.publisher
    tasks.create_branch(p, "gone")
    tasks.edit_document(p, "a.docx", "on a branch that will be deleted")
    gone = p.head()
    t = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.checkout(p, "main")
    p.run("branch", "-q", "-D", "gone")

    assert "0 parts tree(s) dropped" in p.git("zippy", "prune")
    assert holds(p, LOCAL, t)
    p.run("branch", "recovered", gone)
    assert p.checkout_bytes("recovered", "a.docx")
    p.run("branch", "-q", "-D", "recovered")

    p.run("reflog", "expire", "--expire=now", "--expire-unreachable=now", "--all")
    assert "1 parts tree(s) dropped" in p.git("zippy", "prune")
    assert p.rev_parse(LOCAL) is None
    checks.check_verify(p, "main")


def _staged_tree(repo, path):
    ptr = repo.git("cat-file", "-p", f":{path}")
    return [l.split()[1] for l in ptr.splitlines() if l.startswith("TREE ")][0]


def in_staged(repo, path: str) -> bool:
    """refs/zippy/staged holds the index's pointer for `path` (keyed by the
    pointer's blob oid, pointing at its parts tree)."""
    ptr = repo.git("rev-parse", f":{path}")
    got = repo.run("rev-parse", "-q", "--verify", f"{STAGED}:{ptr[:2]}/{ptr[2:4]}/{ptr}", check=False)
    return got.returncode == 0 and got.stdout.strip() == _staged_tree(repo, path)


def test_clean_protects_versions_before_any_commit(pushed_repo):
    """Clean records a version in refs/zippy/staged as soon as it is staged; a
    commit made without hooks stays protected and verifies; the push
    publishes it, and the next commit with hooks empties the staged ref."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx")
    t = _staged_tree(p, "a.docx")
    assert in_staged(p, "a.docx") and not holds(p, LOCAL, t)
    p.run("-c", "core.hooksPath=/nonexistent", "commit", "-q", "-m", "no hooks")
    checks.check_verify(p)
    tasks.push(p)
    assert holds(p, PARTS, t)
    tasks.edit_document(p, "a.docx", "with hooks")
    assert p.rev_parse(STAGED) is None, "everything committed: nothing left staged"


def test_stashed_version_survives_gc(pushed_repo):
    """A version only a stash names (the working file is reset) stays in
    refs/zippy/staged across commits, survives gc, and `git stash pop` brings
    it back."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx")
    edited = p.read("a.docx")
    t = _staged_tree(p, "a.docx")
    tasks.stash(p)
    p.write("notes.txt", b"another commit while the stash waits\n")
    p.run("add", "notes.txt")
    tasks.commit(p, "unrelated")                     # post-commit tidies staged
    assert t in p.git("ls-tree", "-r", "-d", STAGED)
    p.run("gc", "-q", "--prune=now")
    tasks.stash_pop(p)
    assert p.read("a.docx") == edited


def test_replaced_staged_version_is_dropped_at_commit(pushed_repo):
    """Two versions staged in a row, then a commit: the first (nothing names it
    any more) leaves refs/zippy/staged, the second is in refs/zippy/local."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx")
    first = _staged_tree(p, "a.docx")
    tasks.edit_document(p, "a.docx")
    second = _staged_tree(p, "a.docx")
    staged = p.git("ls-tree", "-r", "-d", STAGED)
    assert first in staged and second in staged
    tasks.commit(p, "second version")
    assert p.rev_parse(STAGED) is None and holds(p, LOCAL, second) and not holds(p, LOCAL, first)
