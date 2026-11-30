"""
Fixtures for the git-zippy test suite (see tests/README.md).

Modelled on taf's tests (taf/tests/conftest.py, test_updater/conftest.py) and
platform's integration tests: origin and client directories per test, an
indirect-parametrized repository fixture (`pushed_repo`, like taf's
`origin_auth_repo`), and SetupManager tasks for what happens next.

Everything runs in an isolated HOME with GIT_CONFIG_NOSYSTEM=1: the user's own
git configuration and repositories are never touched. The extension is
installed into that HOME with `git zippy install`, from --zippy DIR.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.framework.git_repo import GitRepo
from tests.framework.scenario import Scenario
from tests.framework import tasks

TESTS_DIR = Path(__file__).resolve().parent
EXTENSION_DIR = TESTS_DIR.parent
DOCUMENT_SUFFIXES = (".docx", ".odt", ".epub")


def pytest_addoption(parser):
    g = parser.getgroup("zippy")
    g.addoption("--zippy", default=str(EXTENSION_DIR),
                help="directory with the git-zippy launcher or binary (default: this checkout)")
    g.addoption("--zippy-install", default=f"--python {shlex.quote(sys.executable)}",
                help="extra arguments for `git zippy install` (default: --python <this python>)")
    g.addoption("--corpus", default=os.environ.get("ZIPPY_CORPUS"),
                help="directory of real documents for the corpus tests ($ZIPPY_CORPUS)")
    g.addoption("--autocrlf", default="false", choices=("false", "true", "input"),
                help="core.autocrlf for every repository")
    g.addoption("--seeds", type=int, default=3, help="random scenarios to run")
    g.addoption("--steps", type=int, default=15, help="steps per random scenario")


def pytest_configure(config):
    for marker in ("lfs: uses Git LFS",
                   "slow: long-running (random scenarios, large documents)",
                   "corpus: real documents from --corpus"):
        config.addinivalue_line("markers", marker)


def pytest_generate_tests(metafunc):
    if "corpus_document" in metafunc.fixturenames:
        corpus = metafunc.config.getoption("corpus")
        files = sorted(p for p in Path(corpus).rglob("*")
                       if p.suffix.lower() in DOCUMENT_SUFFIXES) if corpus else []
        if files:
            metafunc.parametrize("corpus_document", files, ids=[p.name for p in files])
        else:
            metafunc.parametrize("corpus_document", [pytest.param(None, marks=pytest.mark.skip(
                reason="no --corpus DIR / $ZIPPY_CORPUS"))])
    if "seed" in metafunc.fixturenames:
        metafunc.parametrize("seed", range(metafunc.config.getoption("seeds")))


# --- session: an isolated git environment with the extension installed ---

def _launcher_dir(zippy: Path, bin_dir: Path) -> Path:
    """A PATH directory where `git zippy` finds the extension. The Python
    launcher is an sh script (not necessarily executable); a native binary is
    linked as it is."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    exe = zippy / ("git-zippy.exe" if os.name == "nt" else "git-zippy")
    target = bin_dir / exe.name
    if exe.read_bytes()[:2] == b"#!":
        target.write_text(f"#!/bin/sh\nexec sh {shlex.quote(exe.as_posix())} \"$@\"\n")
        target.chmod(0o755)
    elif os.name == "nt":
        shutil.copy2(exe, target)               # symlinks need privileges on Windows
    else:
        target.symlink_to(exe)
    return bin_dir


def _repo_state(path: Path):
    """What zippy could leave in a repository: its hooks, local config and
    zippy refs. None when `path` is not in a git repository."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def git(*args):
        return subprocess.run(["git", "-C", str(path), *args], capture_output=True,
                              text=True, env=env)

    git_dir = git("rev-parse", "--absolute-git-dir")
    if git_dir.returncode != 0:
        return None
    hooks = Path(git_dir.stdout.strip()) / "hooks"
    return {
        "git dir": git_dir.stdout.strip(),
        "hooks": {p.name: p.read_bytes() for p in sorted(hooks.glob("*"))
                  if p.is_file() and not p.name.endswith(".sample")} if hooks.is_dir() else {},
        "config": git("config", "--local", "--list").stdout,
        "refs": git("for-each-ref", "refs/zippy/", "refs/zippy-remotes/").stdout,
    }


@pytest.fixture(scope="session", autouse=True)
def outside_repositories_untouched(request):
    """Fails the run if it changed a repository outside the test directories:
    the extension's own checkout (--zippy) or the one pytest was started in.
    Each test works in its own temporary repositories; anything that sets up
    or writes to the repository of the current directory instead (an install,
    a filter or hook run with the wrong cwd or GIT_DIR) shows up here."""
    watched = {}
    for path in (Path(request.config.getoption("zippy")).resolve(), Path.cwd(),
                 request.config.rootpath):
        state = _repo_state(path)
        if state is not None:
            watched.setdefault(state["git dir"], (path, state))
    yield
    changed = []
    for git_dir, (path, before) in watched.items():
        after = _repo_state(path)
        diff = [k for k in ("hooks", "config", "refs") if after is None or after[k] != before[k]]
        if diff:
            changed.append(f"{git_dir}: {', '.join(diff)} changed")
    if changed:
        pytest.fail("the test run changed a repository outside its temporary directories:\n  "
                    + "\n  ".join(changed), pytrace=False)


@pytest.fixture(scope="session", autouse=True)
def zippy_env(request, tmp_path_factory, outside_repositories_untouched):
    opt = request.config.getoption
    home = tmp_path_factory.mktemp("home")
    bin_dir = _launcher_dir(Path(opt("zippy")).resolve(), home / "bin")
    mp = pytest.MonkeyPatch()
    for var in [v for v in os.environ if v.startswith("GIT_")]:
        mp.delenv(var)
    env = {
        "HOME": str(home), "USERPROFILE": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
    }
    for k, v in env.items():
        mp.setenv(k, v)
    g = GitRepo(home)
    for key, value in (("init.defaultBranch", "main"), ("pull.rebase", "false"),
                       ("advice.detachedHead", "false"), ("core.autocrlf", opt("autocrlf")),
                       ("protocol.file.allow", "always"), ("gc.autoDetach", "false"),
                       ("user.name", "Test"), ("user.email", "test@example.invalid")):
        g.run("config", "--global", key, value)
    g.run("lfs", "install", "--skip-repo")
    install = g.run("zippy", "install", *shlex.split(opt("zippy_install")))
    yield {"home": home, "install": install.stdout}
    mp.undo()


# --- per test: directories and repositories --------------------------------

@pytest.fixture
def scenario(tmp_path) -> Scenario:
    """An empty bare origin; clients come from scenario.clone(name)."""
    return Scenario(tmp_path)


@pytest.fixture
def origin_dir(scenario) -> Path:
    return scenario.origin_dir


@pytest.fixture
def client_dir(scenario) -> Path:
    return scenario.client_dir


@pytest.fixture
def pushed_repo(request, scenario) -> Scenario:
    """
    An origin with documents already pushed by a first user, `publisher`.
    Indirect-parametrized, like taf's origin_auth_repo:

        @pytest.mark.parametrize("pushed_repo", [{
            "documents": {"a.docx": "with_image", "dir/b.odt": {"paragraphs": 5}},
            "lfs": True,                 # True | False | "png,jpg"
            "patterns": ["*.docx", "*.odt", "*.epub"],
            "versions": 2,               # extra one-char edits, each committed
            "branches": ["feature"],     # also pushed, at main
        }], indirect=True)

    Document specs: a preset name (documents.PRESETS), make_document kwargs, a
    Document, or raw bytes.
    """
    cfg = getattr(request, "param", None) or {}
    documents = cfg.get("documents", {"a.docx": "with_image"})
    scenario.config = cfg
    publisher = scenario.clone("publisher")
    scenario.publisher = publisher
    tasks.track(publisher, cfg.get("patterns", tasks.DEFAULT_PATTERNS), cfg.get("lfs", True))
    tasks.add_documents(publisher, documents, "add documents")
    for v in range(cfg.get("versions", 0)):
        for path in documents:
            if not isinstance(publisher.document(path), bytes):
                tasks.edit_document(publisher, path)
        tasks.commit(publisher, f"version {v + 2}")
    tasks.push(publisher, "main")
    for branch in cfg.get("branches", ()):
        publisher.run("branch", branch)
        tasks.push(publisher, branch)
    return scenario


@pytest.fixture
def clone_client(scenario):
    """clone_client("alice") -> a new clone of the origin."""
    return scenario.clone
