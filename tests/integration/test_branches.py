"""
Branches and the working tree: switching between branches that hold different
documents or different versions of the same ones, deleting, re-adding and
renaming documents. After every switch the working tree must hold exactly
that branch's documents, byte-identical, with `git status` clean.
"""

import pytest

from tests.framework import checks, tasks
from tests.framework.documents import make_document

TWO_DOCS = {"documents": {"a.docx": "with_image", "b.odt": "text"}}


def _switch(repo, branch, expected_documents):
    tasks.checkout(repo, branch)
    assert repo.documents("HEAD") == sorted(expected_documents)
    on_disk = sorted(p for p in expected_documents if (repo.path / p).exists())
    assert on_disk == sorted(expected_documents), f"{branch}: missing in the working tree"
    checks.check_worktree(repo)


def test_switch_branches_with_different_documents(pushed_repo):
    """Case 7."""
    p = pushed_repo.publisher
    tasks.create_branch(p, "other")
    tasks.delete_document(p, "a.docx")
    tasks.add_documents(p, {"c.docx": "text", "d.epub": "small"}, "other documents", seed=5)
    for _ in range(2):
        _switch(p, "main", ["a.docx"])
        assert not (p.path / "c.docx").exists() and not (p.path / "d.epub").exists()
        _switch(p, "other", ["c.docx", "d.epub"])
        assert not (p.path / "a.docx").exists()
    tasks.push(p, "other")
    fresh = checks.check_fresh_clone(pushed_repo)
    _switch(fresh, "other", ["c.docx", "d.epub"])


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_switch_branches_with_same_documents_modified(pushed_repo):
    """Case 8."""
    p = pushed_repo.publisher
    tasks.create_branch(p, "edited")
    tasks.edit_document(p, "a.docx")
    tasks.add_image(p, "b.odt", message="edit both")
    edited = {d: p.read(d) for d in ("a.docx", "b.odt")}
    _switch(p, "main", ["a.docx", "b.odt"])
    original = {d: p.read(d) for d in ("a.docx", "b.odt")}
    assert all(edited[d] != original[d] for d in edited)
    _switch(p, "edited", ["a.docx", "b.odt"])
    assert {d: p.read(d) for d in edited} == edited
    tasks.push(p, "edited")
    fresh = checks.check_fresh_clone(pushed_repo)
    _switch(fresh, "edited", ["a.docx", "b.odt"])
    assert {d: fresh.read(d) for d in edited} == edited


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_delete_document(pushed_repo):
    """Case 6: gone from the tip, still in history."""
    p = pushed_repo.publisher
    before = p.head()
    tasks.delete_document(p, "a.docx", "delete a")
    assert not (p.path / "a.docx").exists()
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    assert fresh.documents() == ["b.odt"]
    assert "a.docx" in fresh.documents(before)


def test_delete_and_add_again(pushed_repo):
    """Case 15: the same bytes again give the same pointer (and parts tree);
    different bytes at the same path are a new version."""
    p = pushed_repo.publisher
    original = p.read("a.docx")
    first = p.pointer_text("HEAD", "a.docx")
    tasks.delete_document(p, "a.docx", "delete")
    tasks.add_documents(p, {"a.docx": original}, "add the same again")
    assert p.pointer_text("HEAD", "a.docx") == first
    tasks.delete_document(p, "a.docx", "delete again")
    tasks.add_documents(p, {"a.docx": make_document(seed=99)}, "add a different one")
    assert p.pointer("HEAD", "a.docx")["TREE"] != p.pointer("HEAD~2", "a.docx")["TREE"]
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    assert checks.check_all_versions(fresh, "origin/main") == 2


def test_rename_keeps_content_and_history(pushed_repo):
    """Case 13."""
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "edit")
    pointer = p.pointer_text("HEAD", "a.docx")
    tasks.rename_document(p, "a.docx", "renamed/new name.docx", "rename")
    assert p.pointer_text("HEAD", "renamed/new name.docx") == pointer
    checks.check_worktree(p)
    tasks.push(p)
    fresh = checks.check_fresh_clone(pushed_repo)
    log = fresh.git("log", "--follow", "--format=%s", "--", "renamed/new name.docx").splitlines()
    assert log == ["rename", "edit", "add documents"]
