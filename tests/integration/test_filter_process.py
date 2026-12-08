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


FAILING = {"a.docx": "with_image", "b.docx": "text", "c.docx": "with_image", "d.docx": "text"}


@pytest.mark.parametrize("pushed_repo", [{"documents": FAILING, "lfs": True}], indirect=True)
def test_failed_documents_do_not_stop_the_others(pushed_repo, filter_mode):
    """2. Documents that cannot be rebuilt (their images are in neither the
    local LFS store nor a reachable origin) hold their pointer text; every
    other document is written, the git command finishes (HEAD and index
    updated, status clean), the failures are reported together, and `git
    zippy checkout` rebuilds them once the cause is fixed."""
    p = pushed_repo.publisher
    main = p.current_branch()
    tasks.create_branch(p, "edited")
    for path in FAILING:
        tasks.edit_document(p, path)
    edited = tasks.commit(p, "edit all")
    expected = {path: p.read(path) for path in FAILING}
    tasks.checkout(p, main)
    shutil.rmtree(p.path / ".git" / "lfs" / "objects")
    with checks.offline(p):
        proc = p.run("switch", "-q", "edited", check=False)
    assert proc.returncode == 0, proc.stderr
    assert p.head() == edited and p.current_branch() == "edited"
    for path in ("b.docx", "d.docx"):
        assert p.read(path) == expected[path], path
    for path in ("a.docx", "c.docx"):
        assert p.read(path) == p.pointer_text("HEAD", path), path
        assert path in proc.stderr, proc.stderr
    assert "git zippy checkout" in proc.stderr, proc.stderr
    if filter_mode != "single":                 # one process per document there
        assert "2 document(s) could not be rebuilt" in proc.stderr, proc.stderr
    checks.check_status_clean(p)
    report = p.run("zippy", "verify", check=False)
    assert report.returncode != 0 and "POINTER TEXT  a.docx" in report.stdout, report.stdout

    p.run("zippy", "checkout")                  # online again: LFS fetches the images
    assert {path: p.read(path) for path in FAILING} == expected
    checks.check_status_clean(p)
    p.run("zippy", "verify")                    # no REV: the working tree too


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
