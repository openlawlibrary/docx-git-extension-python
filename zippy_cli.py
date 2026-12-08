#!/usr/bin/env python3
"""
git zippy - store zip-based documents (.docx, .odt, .epub) unpacked in git.

`git zippy <command>` runs this through the `git-zippy` launcher next to it
(put that launcher on your PATH). Modelled on git-lfs:

    git zippy install [--local] [--python PATH] [--force]
        Configure the zippy filter: in ~/.gitconfig (default, once per machine)
        or in this repository only (--local). Inside a repository it also sets
        that repository up right away. Other repositories set themselves up
        the first time the filter runs in them - a plain `git clone` is enough.
    git zippy uninstall [--local]
        Remove the filter configuration (and, inside a repository, our hooks
        and the container fetch refspecs). Documents and refs are kept.
    git zippy track [PATTERN...] [--lfs | --lfs=EXT,EXT]
        Add or update the .gitattributes line for each pattern (see
        zippy_track.py); without patterns, list what is tracked.
    git zippy untrack PATTERN...
    git zippy checkout [PATH...]
        Replace files that still hold pointer text (a rebuild that failed,
        or a clone made before zippy was installed) with their documents. Only files whose content
        is exactly the index's pointer are touched.
    git zippy env           What is configured, found and missing.
    git zippy version
    git zippy verify [REV]  Every pointer at REV (HEAD) has its parts tree; without
                            REV, no document in the working tree holds pointer text.
    git zippy sync [REMOTE] Publish the parts trees of commits already on REMOTE
                            (a push that skipped the hooks), merge with and push
                            the remote parts container.
    git zippy prune         Drop from refs/zippy/local (versions not pushed yet)
                            those no branch, tag or reflog entry names any more.
    git zippy hook post-commit | pre-push REMOTE URL   (called by the hooks)

Documents opt in through .gitattributes, best written by `git zippy track`:

    *.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.0"
EXT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(EXT_DIR))


def _git(*args, cwd=None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def _repo_dir():
    out = _git("rev-parse", "--show-toplevel")
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else None


def _uses_zippy(repo) -> bool:
    import zippy_track
    return bool(zippy_track.zippy_lines(repo))


def _filter_cmd(python: str, script: str, arg: str = " %f") -> str:
    # Quoted inside the value: git runs it through sh, and a path with a space
    # in it (C:\Users\Test user\...) would otherwise split into two arguments.
    return f'"{python}" "{EXT_DIR / script}"{arg}'


def install(args) -> int:
    local = "--local" in args
    force = "--force" in args
    if "--python" in args and args.index("--python") + 1 >= len(args):
        print("git zippy install --python: give the path of a Python interpreter", file=sys.stderr)
        return 1
    python = args[args.index("--python") + 1] if "--python" in args else sys.executable
    if not shutil.which(python):
        print(f"git zippy install --python: {python} is not an executable file", file=sys.stderr)
        return 1
    repo = _repo_dir()
    if local and not repo:
        print("git zippy install --local: not inside a git repository", file=sys.stderr)
        return 1
    for module, package in (("pygit2", "pygit2"), ("zlib_ng", "zlib-ng")):
        check = subprocess.run([python, "-c", f"import {module}"], capture_output=True)
        if check.returncode != 0:
            print(f"{python} cannot import {module}; pip install {package} there, or pass --python",
                  file=sys.stderr)
            return 1
    scope = "--local" if local else "--global"
    for key, value in (("filter.zippy.clean", _filter_cmd(python, "clean_filter.py")),
                       ("filter.zippy.smudge", _filter_cmd(python, "smudge_filter.py")),
                       # One process per git command instead of one per document;
                       # git uses it in preference to clean/smudge (git 2.11+).
                       ("filter.zippy.process", _filter_cmd(python, "filter_process.py", "")),
                       ("filter.zippy.required", "true"),
                       ("zippy.python", python)):
        _git("config", scope, key, value)
    print(f"git zippy {VERSION}: filter configured ({'this repository' if local else '~/.gitconfig'}), "
          f"python {python}")
    # Set up the repository we are in only when it is asked for (--local) or
    # the repository uses zippy. A global install run from an unrelated
    # checkout (a script's cwd, the extension's own source) must not give it
    # hooks and a refspec for a refs/zippy/parts its remote does not have:
    # `git fetch` then fails. Other repositories set themselves up on their
    # first filter run (zippy_setup.ensure_repo).
    if repo and (local or _uses_zippy(repo)):
        import zippy_setup
        report = zippy_setup.setup_repo(repo, force)
        for k, v in report.items():
            print(f"  {k}: {v}")
    if repo and _uses_zippy(repo):
        import zippy_checkout
        found = zippy_checkout.pointer_files(repo)
        for line in zippy_checkout.report(found) if found else ():
            print(f"  {line}")
    _warn_missing()
    return 0


def checkout(args) -> int:
    import zippy_checkout
    repo = _repo_dir()
    if not repo:
        print("git zippy checkout: not inside a git repository", file=sys.stderr)
        return 2
    if not _git("config", "filter.zippy.process").stdout.strip() and \
            not _git("config", "filter.zippy.smudge").stdout.strip():
        print("git zippy checkout: the zippy filter is not configured; run 'git zippy install'",
              file=sys.stderr)
        return 1
    found = zippy_checkout.pointer_files(repo, args, cwd=Path.cwd())
    if not found:
        print("no pointer files to restore")
        return 0
    status = zippy_checkout.checkout(repo, found)
    left = set(zippy_checkout.pointer_files(repo, found))
    print(f"restored {len(found) - len(left)} of {len(found)} document(s)")
    return status or (1 if left else 0)


def worktree_pointers() -> int:
    """`verify` without REV also checks the working tree: documents that hold
    their pointer text (a rebuild failed, or a clone made before install)."""
    import zippy_checkout
    repo = _repo_dir()
    if not repo:
        return 0
    found = zippy_checkout.pointer_files(repo)
    for path in found:
        print(f"POINTER TEXT  {path}")
    if found:
        print(f"{len(found)} document(s) in the working tree hold pointer text; "
              f"restore them with: git zippy checkout")
    return 1 if found else 0


def uninstall(args) -> int:
    local = "--local" in args
    scope = "--local" if local else "--global"
    _git("config", scope, "--remove-section", "filter.zippy")
    _git("config", scope, "--unset", "zippy.python")
    print(f"filter configuration removed ({'this repository' if local else '~/.gitconfig'})")
    repo = _repo_dir()
    if repo:
        import zippy_setup
        for k, v in zippy_setup.remove_repo(repo).items():
            print(f"  {k}: {v}")
    print("documents, pointers and refs/zippy/parts are kept")
    return 0


def _warn_missing():
    import preflate_fallback
    if not preflate_fallback.is_available():
        print(f"  note: no zippy-preflate helper; parts nothing else reproduces "
              f"get a residual (larger). Build it: {preflate_fallback.BUILD_HINT}")
    if not shutil.which("git-lfs"):
        print("  note: git-lfs not found; zippy-lfs images cannot be uploaded or downloaded")


def env(_args) -> int:
    import preflate_fallback
    print(f"git-zippy {VERSION}   extension {EXT_DIR}")
    print(f"python      {sys.executable}")
    try:
        import pygit2
        print(f"pygit2      {pygit2.__version__} (libgit2 {pygit2.LIBGIT2_VERSION})")
    except ImportError:
        print("pygit2      MISSING")
    try:
        from zlib_ng import zlib_ng
        print(f"zlib-ng     {zlib_ng.ZLIBNG_VERSION}")
    except ImportError:
        print("zlib-ng     MISSING (pip install zlib-ng): Word for the web parts would go to the fallback")
    try:
        print(f"fallback    {preflate_fallback.version()} at {preflate_fallback.helper_path()}")
    except preflate_fallback.PreflateUnavailable as e:
        print(f"fallback    MISSING ({e})")
    lfs = _git("lfs", "version")
    print(f"git-lfs     {lfs.stdout.strip() or 'MISSING'}")
    for scope in ("--global", "--local"):
        out = _git("config", scope, "--get-regexp", r"^(filter\.zippy\.|zippy\.)").stdout.strip()
        if out:
            print(f"config {scope[2:]}:")
            for line in out.splitlines():
                print(f"  {line}")
    repo = _repo_dir()
    if not repo:
        print("(not inside a repository)")
        return 0
    import zippy_setup, parts_container, zippy_track
    lines = zippy_track.zippy_lines(repo)
    if not lines:
        print("attributes  no filter=zippy pattern in .gitattributes (git zippy track \"*.docx\")")
    for pattern, line in lines:
        bad = zippy_track.problems(line)
        print(f"attributes  {pattern}: " + ("ok" if not bad else
              f"missing {' '.join(bad)} - fix with: git zippy track \"{pattern}\""))
    hdir = zippy_setup.hooks_dir(repo)
    for name in zippy_setup.HOOK_NAMES:
        state = zippy_setup.classify_hook(hdir / name) if hdir else "core.hooksPath is set"
        print(f"hook {name:<12} {state}")
    for remote in _git("remote", cwd=repo).stdout.split():
        specs = _git("config", "--get-all", f"remote.{remote}.fetch", cwd=repo).stdout.split()
        has = any(parts_container.REF in s for s in specs)
        print(f"fetch {remote:<10} {'container refspec present' if has else 'container refspec MISSING'}")
    for ref in (parts_container.REF, parts_container.LOCAL, parts_container.STAGED) + tuple(
            r for r in _git("for-each-ref", "--format=%(refname)", "refs/zippy-remotes/", cwd=repo).stdout.split()):
        n = _git("ls-tree", "-r", "-d", "--name-only", ref, cwd=repo)
        count = sum(1 for l in n.stdout.splitlines() if l.count("/") == 2) if n.returncode == 0 else None
        print(f"{ref:<36} {'absent' if count is None else f'{count} parts tree(s)'}")
    return 0


def track(args) -> int:
    import zippy_track
    repo = _repo_dir()
    if not repo:
        print("git zippy track: not inside a git repository", file=sys.stderr)
        return 1
    try:
        patterns, lfs = zippy_track.parse_args(args)
    except ValueError as e:
        print(f"git zippy track: {e}", file=sys.stderr)
        return 2
    if not patterns:
        lines = zippy_track.zippy_lines(repo)
        print("Tracked by git zippy:" if lines else "Nothing is tracked by git zippy (.gitattributes)")
        for pattern, line in lines:
            bad = zippy_track.problems(line)
            print(f"    {line.strip()}" + (f"    <- missing {' '.join(bad)}" if bad else ""))
        return 0
    for line in zippy_track.track(repo, patterns, lfs):
        print(line)
    return 0


def untrack(args) -> int:
    import zippy_track
    repo = _repo_dir()
    if not repo or not args:
        print("usage: git zippy untrack PATTERN...", file=sys.stderr)
        return 2
    for line in zippy_track.untrack(repo, args):
        print(line)
    return 0


def main(argv) -> int:
    cmd, args = (argv[1], argv[2:]) if len(argv) > 1 else ("", [])
    if cmd == "install":
        return install(args)
    if cmd == "uninstall":
        return uninstall(args)
    if cmd == "env":
        return env(args)
    if cmd == "track":
        return track(args)
    if cmd == "untrack":
        return untrack(args)
    if cmd == "checkout":
        return checkout(args)
    if cmd in ("version", "--version"):
        print(f"git-zippy {VERSION}")
        return 0
    import parts_container
    try:
        if cmd == "verify":
            status = parts_container.verify(parts_container.repo_from_cwd(), args[0] if args else "HEAD")
            return worktree_pointers() or status if not args else status
        if cmd == "sync":
            parts_container.sync_command(parts_container.repo_from_cwd(), args[0] if args else "origin")
            return 0
        if cmd == "prune":
            kept, dropped = parts_container.prune(parts_container.repo_from_cwd())
            print(f"{parts_container.LOCAL}: {dropped} parts tree(s) dropped, {kept} kept")
            return 0
        if cmd == "hook" and args[:1] == ["post-commit"]:
            parts_container.post_commit()
            return 0
        if cmd == "hook" and args[:1] == ["pre-push"]:
            parts_container.pre_push(args[1] if len(args) > 1 else "origin", sys.stdin.read().splitlines())
            return 0
    except Exception as e:
        parts_container.log(f"error: {e}")
        return 1
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
