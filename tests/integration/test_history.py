"""
History operations: amend, rebase, cherry-pick, merge, rename, delete, reset,
gc. Each must leave every committed version able to check out.
"""

import pytest

from tests.framework import checks, tasks

TWO_DOCS = {"documents": {"a.docx": "with_image", "b.odt": "text"}}


def test_amend_before_push(pushed_repo):
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "edit")
    tasks.amend(p, "a.docx")
    tasks.amend(p, "a.docx")
    tasks.push(p)
    checks.check_worktree(p)
    checks.check_fresh_clone(pushed_repo)


def test_amend_after_push_force(pushed_repo):
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "edit")
    tasks.push(p)
    tasks.amend(p, "a.docx")
    tasks.push(p, args=["--force"])
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_rebase_onto_updated_main(pushed_repo):
    alice = pushed_repo.publisher
    bob = pushed_repo.clone("bob")
    tasks.create_branch(bob, "feature")
    tasks.edit_document(bob, "b.odt", "bob 1")
    tasks.edit_document(bob, "b.odt", "bob 2")
    tasks.edit_document(alice, "a.docx", "alice")
    tasks.push(alice)

    tasks.fetch(bob)
    tasks.rebase(bob, "origin/main")
    checks.check_worktree(bob)
    tasks.push(bob, "feature")
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_cherry_pick(pushed_repo):
    p = pushed_repo.publisher
    tasks.create_branch(p, "side")
    tasks.edit_document(p, "b.odt", "on side")
    picked = p.head()
    tasks.checkout(p, "main")
    tasks.cherry_pick(p, picked)
    checks.check_worktree(p)
    tasks.push(p, "main")
    checks.check_fresh_clone(pushed_repo)


def test_merge_branch_with_new_document(pushed_repo):
    p = pushed_repo.publisher
    tasks.create_branch(p, "feature")
    tasks.add_documents(p, {"new/c.epub": "with_image"}, "add c", seed=3)
    tasks.checkout(p, "main")
    tasks.edit_document(p, "a.docx", "edit a on main")
    tasks.merge(p, "feature")
    checks.check_worktree(p)
    tasks.push(p, "main")
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_rename_and_delete(pushed_repo):
    p = pushed_repo.publisher
    tasks.rename_document(p, "a.docx", "moved/renamed a.docx", "rename")
    tasks.delete_document(p, "b.odt", "delete")
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    assert fresh.documents() == ["moved/renamed a.docx"]


def test_reset_and_redo(pushed_repo):
    p = pushed_repo.publisher
    start = p.head()
    tasks.edit_document(p, "a.docx", "will be dropped")
    tasks.reset_hard(p, start)
    checks.check_worktree(p)
    tasks.edit_document(p, "a.docx", "kept")
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_gc_keeps_every_committed_version(pushed_repo):
    """A parts tree is named only inside a pointer's text, so no branch keeps
    it alive; the container must - before and after a push."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "pushed")
    tasks.push(p)
    tasks.create_branch(p, "local-only")
    tasks.edit_document(p, "b.odt", "never pushed")
    tasks.amend(p, "b.odt")
    checks.check_survives_gc(p)


def test_gc_in_a_fresh_clone(pushed_repo):
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "edit")
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    checks.check_survives_gc(fresh, *checks.remote_branches(fresh))


def test_multi_version_history_after_gc(pushed_repo):
    """Cases 9 and 10: v1, v2, v3; gc --prune=now; `git checkout` each revision
    and every document's HASH matches the bytes written at that revision."""
    p = pushed_repo.publisher
    written = {p.head(): p.read("a.docx")}
    for v in (2, 3):
        tasks.edit_document(p, "a.docx", f"v{v}")
        written[p.head()] = p.read("a.docx")
    assert len(set(written.values())) == 3
    tasks.gc_prune(p)
    with checks.offline(p):
        for rev, data in written.items():
            tasks.checkout(p, rev)
            checks.check_worktree(p)
            assert p.read("a.docx") == data
            assert p.pointer(rev, "a.docx")["HASH"] == checks.sha256(data)
    tasks.checkout(p, "main")
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    for rev, data in written.items():
        tasks.checkout(fresh, rev)
        assert fresh.read("a.docx") == data


def test_commit_without_push(pushed_repo):
    """Case 13 (second): a commit stays local - nothing reaches the origin until
    a push, and the local clone checks it out."""
    p = pushed_repo.publisher
    pushed = p.head()
    tasks.edit_document(p, "a.docx", "not pushed")
    tree = p.pointer("HEAD", "a.docx")["TREE"]
    checks.check_worktree(p)
    checks.check_verify(p)
    checks.check_on_origin(pushed_repo, "main", pushed)
    checks.check_origin_lacks(pushed_repo, [p.head(), tree])
    fresh = checks.check_fresh_clone(pushed_repo)
    assert fresh.head() == pushed


def test_overriding_a_branch(pushed_repo):
    """Case 5: a branch moved to other commits (reset + force-push, branch -f)
    still checks out everywhere, old versions included."""
    p = pushed_repo.publisher
    base = p.head()
    tasks.edit_document(p, "a.docx", "v2")
    tasks.push(p)
    tasks.reset_hard(p, base)
    tasks.edit_document(p, "a.docx", "v2 rewritten")
    tasks.push(p, args=["--force"])
    p.run("branch", "-f", "release", "HEAD~1")
    tasks.push(p, "release")
    fresh = checks.check_fresh_clone(pushed_repo)
    tasks.pull(fresh)
    checks.check_worktree(fresh)
    assert fresh.read("a.docx") == p.read("a.docx")


def test_stash(pushed_repo):
    """An uncommitted edit stashed and popped: the stash keeps the pointer, the
    working tree gets the document back each way."""
    p = pushed_repo.publisher
    original = p.read("a.docx")
    edited = p.document("a.docx").edit_text(50)
    p.write("a.docx", p.scenario.register(edited))
    tasks.stash(p)
    assert p.read("a.docx") == original
    checks.check_worktree(p)
    tasks.stash_pop(p)
    assert p.read("a.docx") == edited.to_bytes()
    tasks.stage(p, "a.docx", edited.to_bytes())
    tasks.commit(p, "stashed edit")
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)


def test_reset_mixed_and_soft(pushed_repo):
    """reset --soft keeps the new pointer staged; --mixed unstages it and leaves
    the document modified on disk; restoring checks the old version out."""
    p = pushed_repo.publisher
    start = p.head()
    original = p.read("a.docx")
    tasks.edit_document(p, "a.docx", "v2")
    v2 = p.read("a.docx")
    p.run("reset", "-q", "--soft", start)
    assert tasks.conflicts(p) == [] and p.git("diff", "--cached", "--name-only") == "a.docx"
    p.run("reset", "-q", "--mixed", start)
    assert p.read("a.docx") == v2
    assert p.git("status", "--porcelain", "--untracked-files=no") == "M a.docx"
    p.run("checkout", "--", "a.docx")
    assert p.read("a.docx") == original
    checks.check_worktree(p)
