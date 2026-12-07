"""
refs/zippy/local (CLAUDE.md §8.13): post-commit keeps the parts trees of new
commits there, never pushed; pre-push publishes only the trees of the commits
it pushes and drops them from local. So versions never pushed (other branches,
amended or squashed commits) stay on this machine.
"""

from tests.framework import checks, tasks

LOCAL = "refs/zippy/local"
PARTS = "refs/zippy/parts"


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


def test_rebase_records_commits_post_commit_missed(pushed_repo):
    """A commit made without hooks is not in refs/zippy/local; rebasing it
    (post-rewrite) records it, so gc cannot prune its parts before a push."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx")
    p.run("-c", "core.hooksPath=/nonexistent", "commit", "-q", "-m", "no hooks")
    t = checks.trees_at(p, "HEAD")["a.docx"]
    assert not holds(p, LOCAL, t)
    p.run("rebase", "-q", "--force-rebase", "HEAD~1")
    assert holds(p, LOCAL, t)
    tasks.push(p)
    assert holds(p, PARTS, t) and p.rev_parse(LOCAL) is None
    checks.check_fresh_clone(pushed_repo)
