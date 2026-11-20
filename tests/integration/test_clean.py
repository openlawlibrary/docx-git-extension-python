"""
The clean filter on documents that did not change (CLAUDE.md §4, "Clean fast
path"): when the bytes are the ones the index's pointer describes, clean
returns that pointer unchanged instead of unpacking the document again - as
long as the pointer would still be stored the same way (LFS split).
ZIPPY_FULL_CLEAN=1 forces the full clean.
"""

import pytest

from tests.framework import checks, tasks
from tests.framework.documents import make_document
from tests.framework.git_repo import sha256

LFS_SPEC = b"version https://git-lfs.github.com/spec/v1"


def stage_original_pointer(repo, path: str, data: bytes) -> str:
    """Stage `data` at `path` with a pointer that stores it whole (PROFILE
    original), built by hand from the pointer spec. A full clean would
    describe this document with a profile instead. Returns the pointer."""
    repo.write(path, data)
    blob = repo.git("hash-object", "-w", "--no-filters", "--", path)
    inner = repo.git("mktree", input=f"100644 blob {blob}\toriginal\n")
    tree = repo.git("mktree", input=f"040000 tree {inner}\t.zippy\n")
    first = repo.index_blob(repo.documents("HEAD")[0]).decode().splitlines()[0]   # the notice line
    text = "\n".join([first, "VERSION 1.0", f"TREE {tree}", f"HASH {sha256(data)}",
                      "PROFILE original"]) + "\n"
    oid = repo.run("hash-object", "-w", "--stdin", "--no-filters", input=text).stdout.strip()
    repo.run("update-index", "--add", "--cacheinfo", f"100644,{oid},{path}")
    return text


@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "text"}, "lfs": False}],
                         indirect=True)
def test_unchanged_document_keeps_its_pointer(pushed_repo):
    p = pushed_repo.publisher
    data = p.scenario.register(make_document(seed=41))
    text = stage_original_pointer(p, "b.docx", data)
    tasks.commit(p, "b.docx with a hand-made pointer")

    # the index has no stat data for b.docx, so status re-cleans it
    checks.check_status_clean(p)
    p.run("add", "--renormalize", "--", "b.docx")
    assert p.index_blob("b.docx").decode() == text
    tasks.touch_documents(p)
    checks.check_status_clean(p)
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)

    p.run("add", "--renormalize", "--", "b.docx", env={"ZIPPY_FULL_CLEAN": "1"})
    assert p.pointer(":0", "b.docx")["PROFILE"] != "original"
    tasks.commit(p, "full clean")
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"a.docx": "with_image"}, "lfs": False}, id="git-to-lfs"),
    pytest.param({"documents": {"a.docx": "with_image"}, "lfs": True}, id="lfs-to-git"),
], indirect=True)
def test_lfs_change_still_resplits_the_parts(pushed_repo):
    """Changing zippy-lfs and re-adding moves the image in or out of LFS: the
    old pointer describes the same bytes but no longer the right split."""
    p = pushed_repo.publisher
    to_lfs = not pushed_repo.config["lfs"]
    before = p.pointer("HEAD", "a.docx")["TREE"]
    tasks.track(p, ["*.docx"], lfs=to_lfs, message=None)
    p.run("add", "--renormalize", ".")
    tasks.commit(p, "change zippy-lfs")
    after = p.pointer("HEAD", "a.docx")["TREE"]
    assert after != before
    image = p.run("cat-file", "blob", f"{after}:word/media/image1.png", binary=True).stdout
    assert image.startswith(LFS_SPEC) == to_lfs
    checks.check_status_clean(p)
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)
