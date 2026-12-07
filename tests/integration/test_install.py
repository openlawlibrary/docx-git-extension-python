"""
`git zippy install` and the repository it is run in.

The global install configures the filter in ~/.gitconfig. It must set up the
repository of the current directory (hooks, container fetch refspec) only
when that repository uses zippy; any other repository is left exactly as it
was. A global install run from the extension's own checkout once gave it
zippy's hooks and a refspec for refs/zippy/parts, and a plain
`git fetch origin` there then failed with "couldn't find remote ref".
"""

from __future__ import annotations

from tests.framework import checks, tasks


def _plain_clone(scenario, name):
    """A repository without zippy, with an origin that has one commit."""
    repo = scenario.clone(name)
    (repo.path / "README").write_text("no documents here\n")
    repo.run("add", "README")
    repo.run("commit", "-qm", "plain")
    repo.run("push", "-q", "origin", "HEAD:main")
    return repo


def _state(repo):
    hooks = repo.path / repo.git("rev-parse", "--git-path", "hooks")
    return {
        "hooks": sorted(p.name for p in hooks.glob("*") if not p.name.endswith(".sample")),
        "config": repo.git("config", "--local", "--list"),
        "refs": repo.git("for-each-ref"),
    }


def test_global_install_leaves_unrelated_repository_alone(scenario):
    """Case 18: `git zippy install` run inside a repository that does not use
    zippy changes nothing in it, and `git fetch origin` still works there."""
    plain = _plain_clone(scenario, "plain")
    before = _state(plain)
    plain.run("zippy", "install")
    assert _state(plain) == before
    plain.run("fetch", "origin")


def test_global_install_sets_up_zippy_repository(scenario):
    """Case 19: `git zippy install` run inside a repository that tracks
    documents with zippy installs its hooks and container fetch refspec."""
    repo = _plain_clone(scenario, "tracked")
    tasks.track(repo, ["*.docx"])
    plain_hooks = _state(repo)["hooks"]
    assert "pre-push" not in plain_hooks
    repo.run("zippy", "install")
    checks.check_hooks_installed(repo)
    assert any("refs/zippy/" in s for s in repo.git("config", "--get-all",
                                                     "remote.origin.fetch").splitlines())


def test_install_with_a_missing_python(scenario):
    """`--python` naming no executable: a one-line error, no traceback, and the
    global configuration is not touched."""
    repo = _plain_clone(scenario, "plain")
    before = repo.git("config", "--global", "--list")
    proc = repo.run("zippy", "install", "--python", str(scenario.root / "no-such-python"),
                    check=False)
    assert proc.returncode == 1, proc.stderr
    assert "Traceback" not in proc.stderr and "is not an executable file" in proc.stderr, proc.stderr
    assert repo.git("config", "--global", "--list") == before
