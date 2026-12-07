"""
Known gaps, written as the behaviour we want. Each is a strict xfail: it must
fail today, and the day a change fixes it the suite reports XPASS - then drop
the marker (and the workaround it names).
"""

import pytest

from tests.framework import checks, tasks


@pytest.mark.xfail(strict=True, reason="accepted: a clone from a local path does not bring "
                                       "refs/zippy/parts until the next fetch")
def test_local_path_clone_verifies(pushed_repo):
    local = pushed_repo.clone("local", url=str(pushed_repo.origin.path))
    checks.check_verify(local, "origin/main")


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
