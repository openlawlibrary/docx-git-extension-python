"""
Known gaps, written as the behaviour we want. Each is a strict xfail: it must
fail today, and the day a change fixes it the suite reports XPASS - then drop
the marker (and the workaround it names).
"""

import pytest

from tests.framework import checks, tasks
from tests.framework.documents import with_duplicate_names


@pytest.mark.xfail(strict=True, reason="CLAUDE.md §2: the filters log into the working tree")
def test_no_logs_in_working_tree(pushed_repo):
    checks.check_status_clean(pushed_repo.publisher, strict=True)


@pytest.mark.xfail(strict=True, reason="CLAUDE.md §8.13: post-commit adds every commit's parts "
                                       "trees to the container and pre-push pushes all of it")
def test_unpushed_versions_stay_local(pushed_repo):
    p = pushed_repo.publisher
    tasks.edit_document(p, "a.docx", "draft")
    amended_away = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.amend(p, "a.docx")
    tasks.create_branch(p, "draft")
    tasks.edit_document(p, "a.docx", "never pushed")
    unpushed_branch = checks.trees_at(p, "HEAD")["a.docx"]
    tasks.checkout(p, "main")
    tasks.push(p, "main")
    checks.check_origin_lacks(pushed_repo, [amended_away, unpushed_branch], "parts tree")


@pytest.mark.xfail(strict=True, reason="CLAUDE.md §8.10: a clone from a local path does not "
                                       "bring refs/zippy/parts until the next fetch")
def test_local_path_clone_verifies(pushed_repo):
    local = pushed_repo.clone("local", url=str(pushed_repo.origin.path))
    checks.check_verify(local, "origin/main")


@pytest.mark.xfail(strict=True, reason="the pointer notice says \"run 'git zippy install', then "
                                       "'git checkout -- .'\", but that checkout re-cleans the "
                                       "pointer text on disk and clean refuses it")
def test_pointer_notice_instructions_work(pushed_repo):
    from tests.integration.test_collaboration import clone_without_zippy
    late = clone_without_zippy(pushed_repo, "late")
    late.run("zippy", "install")
    late.run("checkout", "--", ".")
    checks.check_worktree(late)


@pytest.mark.xfail(strict=True, reason="clean_filter.plan_document: unpack() keys parts by name, so "
                                       "a second entry with the same name overwrites the first in "
                                       "the parts tree; _check_container checks each entry's own "
                                       "bytes, not what is stored, and the pointer cannot be "
                                       "rebuilt (CLAUDE.md §4 says duplicates are stored whole)")
@pytest.mark.parametrize("pushed_repo", [{"documents": {"dup.docx": with_duplicate_names()}}],
                         indirect=True)
def test_duplicate_part_names_check_out(pushed_repo):
    assert pushed_repo.publisher.pointer("HEAD", "dup.docx")["PROFILE"] == "original"
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.xfail(strict=True, reason="CLAUDE.md §4: a git server with default config walks "
                                       "sparsely and sends every unchanged part of the edited "
                                       "document again; the client cannot change that (set "
                                       "pack.useSparse=false or keep bitmaps on the server)")
@pytest.mark.parametrize("pushed_repo", [{"documents": {"big.docx": "large"}, "lfs": False}],
                         indirect=True)
def test_fetch_size_default_server(pushed_repo):
    from tests.integration.test_collaboration import one_char_edit_fetch
    sent = one_char_edit_fetch(pushed_repo)
    assert sent <= 12_000, f"fetch brought {sent} bytes, budget 12000"
