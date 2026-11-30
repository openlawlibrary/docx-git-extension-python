"""
The three ways git can run zippy's filters (CLAUDE.md §10, "Long-running
filter"), each through the operations that run them for many documents:

    process   filter.zippy.process as installed (no delayed checkout)
    delayed   delayed checkout (opt-in: ZIPPY_JOBS=4) for every document
              (ZIPPY_DELAY_MIN=0)
    spill     the same, every delayed document spilled to a temporary file
              instead of held in memory (ZIPPY_DELAY_MEMORY=0)
    processes every document delayed, rebuilt in a pool of processes
              (experimental: ZIPPY_POOL=process)
    single    one process per document: a global config without
              filter.zippy.process, so git uses filter.zippy.clean/smudge
"""

import shutil
import subprocess

import pytest

from tests.framework import checks, tasks
from tests.integration.test_roundtrip import MANY

MODES = ("process", "delayed", "spill", "processes", "single")
DELAYED = ("delayed", "spill", "processes")


@pytest.fixture(params=MODES)
def filter_mode(request, monkeypatch, zippy_env, tmp_path):
    mode = request.param
    if mode in DELAYED:
        monkeypatch.setenv("ZIPPY_JOBS", "4")
        monkeypatch.setenv("ZIPPY_DELAY_MIN", "0")
    if mode == "spill":
        monkeypatch.setenv("ZIPPY_DELAY_MEMORY", "0")
    elif mode == "processes":
        monkeypatch.setenv("ZIPPY_POOL", "process")
    elif mode == "single":
        config = tmp_path / "gitconfig-single"
        config.write_bytes((zippy_env["home"] / ".gitconfig").read_bytes())
        subprocess.run(["git", "config", "--file", str(config), "--unset", "filter.zippy.process"],
                       check=True)
        monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    return mode


@pytest.mark.parametrize("pushed_repo", [{"documents": MANY}], indirect=True)
def test_many_documents(pushed_repo, filter_mode):
    """1. Edit, branch switch, reset --hard, checkout of deleted files, status
    after a touch and a fresh clone are right in every filter mode."""
    p = pushed_repo.publisher
    main = p.git("rev-parse", "--abbrev-ref", "HEAD")
    tasks.create_branch(p, "edited")
    for path in MANY:
        tasks.edit_document(p, path)
    tasks.commit(p, "edit all")
    edited = {path: p.read(path) for path in MANY}

    tasks.checkout(p, main)
    checks.check_worktree(p)
    tasks.reset_hard(p, "edited")
    checks.check_worktree(p)
    assert all(p.read(path) == data for path, data in edited.items())

    for path in MANY:
        (p.path / path).unlink()
    p.run("checkout", "--", ".")
    checks.check_worktree(p)

    tasks.touch_documents(p)
    checks.check_status_clean(p)
    tasks.push(p, "edited")
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "with_image", "b.docx": "text"},
                                          "lfs": True}], indirect=True)
def test_failed_document_is_not_written(pushed_repo, filter_mode):
    """2. A document that cannot be rebuilt (its image is in neither the local
    LFS store nor a reachable origin) gets no file at all, and git exits
    non-zero naming the path. Whether git goes on to the other document is
    git's choice: with delayed checkout it does; without, git stops at the
    first failed file on git 2.34 (a.docx sorts first), so b.docx need only
    be right if it is there."""
    p = pushed_repo.publisher
    shutil.rmtree(p.path / ".git" / "lfs" / "objects")
    expected_b = p.read("b.docx")
    (p.path / "a.docx").unlink()
    (p.path / "b.docx").unlink()
    with checks.offline(p):
        proc = p.run("checkout", "--", ".", check=False)
    assert proc.returncode != 0
    assert "a.docx" in proc.stderr, proc.stderr
    assert not (p.path / "a.docx").exists()
    if filter_mode in DELAYED:
        assert p.read("b.docx") == expected_b
    elif (p.path / "b.docx").exists():
        assert p.read("b.docx") == expected_b


@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "with_image"}}], indirect=True)
def test_logs_only_on_request(pushed_repo, monkeypatch):
    """3. A normal add and checkout write no log file (warnings only, and the
    file is created on the first one); ZIPPY_LOG=debug brings the detail back."""
    p = pushed_repo.publisher
    for name in ("zippy_clean.log", "zippy_smudge.log"):
        (p.path / name).unlink(missing_ok=True)
    tasks.edit_document(p, "a.docx", "edit")
    (p.path / "a.docx").unlink()
    p.run("checkout", "--", "a.docx")
    assert not (p.path / "zippy_clean.log").exists()
    assert not (p.path / "zippy_smudge.log").exists()

    monkeypatch.setenv("ZIPPY_LOG", "debug")
    tasks.edit_document(p, "a.docx", "edit again")
    (p.path / "a.docx").unlink()
    p.run("checkout", "--", "a.docx")
    assert "Cleaning a.docx" in (p.path / "zippy_clean.log").read_text()
    assert "Smudging document: a.docx" in (p.path / "zippy_smudge.log").read_text()
    checks.check_worktree(p)
