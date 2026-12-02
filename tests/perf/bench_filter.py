#!/usr/bin/env python3
"""
Single-file filters (filter.zippy.clean/smudge: one process per document)
against the long-running filter (filter.zippy.process: one process per git
command), on the operations that run the filter for every document:

    add       git add -A of every document (full clean)
    status    git status after every document's mtime changed (clean fast path)
    checkout  git checkout -- . after deleting every document (smudge)

Modes:
    single    a global config without filter.zippy.process (git then uses
              clean/smudge; an empty process= would not fall back)
    process   filter.zippy.process as installed (ZIPPY_JOBS=1: no delayed checkout)
    delayed   filter.zippy.process with delayed checkout (opt-in), ZIPPY_JOBS=<jobs>

Black-box like the suite: only git and `git zippy`, in an isolated HOME.

    python tests/perf/bench_filter.py [--corpus DIR] [--small N] [--repeat 3] [--jobs 8]

Prints a table of median wall-clock seconds; --json FILE also writes the raw
timings.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from framework.documents import make_document      # noqa: E402

EXT = HERE.parent.parent
KINDS = (".docx", ".odt", ".epub")


def run(cmd, cwd, env, check=True):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True)
    if check and p.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))} failed in {cwd}:\n"
                         f"{p.stderr.decode('utf-8', 'replace')}")
    return p


def timed(cmd, cwd, env) -> float:
    t = time.perf_counter()
    run(cmd, cwd, env)
    return time.perf_counter() - t


def environment(root: Path, python: str) -> dict:
    home = root / "home"
    (home / "bin").mkdir(parents=True)
    launcher = home / "bin" / "git-zippy"
    launcher.write_text(f"#!/bin/sh\nexec sh {shlex.quote((EXT / 'git-zippy').as_posix())} \"$@\"\n")
    launcher.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "ZIPPY_"))}
    env.update({"HOME": str(home), "USERPROFILE": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                "PATH": f"{home / 'bin'}{os.pathsep}{os.environ['PATH']}"})
    for k, v in (("init.defaultBranch", "main"), ("user.name", "Bench"),
                 ("user.email", "bench@example.invalid"), ("advice.detachedHead", "false")):
        run(["git", "config", "--global", k, v], home, env)
    run(["git", "lfs", "install", "--skip-repo"], home, env)
    run(["git", "zippy", "install", "--python", python], home, env)
    single = home / "gitconfig-single"
    shutil.copyfile(home / ".gitconfig", single)
    run(["git", "config", "--file", str(single), "--unset", "filter.zippy.process"], home, env)
    return env


MODES = ("single", "process", "delayed")


def mode_cmd(mode: str, args):
    return ["git", *args]


def mode_env(mode: str, env: dict, jobs: int) -> dict:
    e = dict(env)
    if mode == "single":
        e["GIT_CONFIG_GLOBAL"] = str(Path(env["HOME"]) / "gitconfig-single")
    elif mode == "process":
        e["ZIPPY_JOBS"] = "1"
    elif mode == "delayed":
        e["ZIPPY_JOBS"] = str(jobs)
    return e


def new_repo(path: Path, docs: dict, env: dict) -> None:
    run(["git", "init", "-q", str(path)], path.parent, env)
    run(["git", "zippy", "track", *(f"*{k}" for k in KINDS), "--lfs"], path, env)
    run(["git", "add", ".gitattributes", ".gitignore"], path, env)
    run(["git", "commit", "-qm", "attributes"], path, env)
    for name, src in docs.items():
        shutil.copyfile(src, path / name)


def bench(name: str, docs: dict, root: Path, env: dict, repeat: int, jobs: int) -> dict:
    total = sum(Path(p).stat().st_size for p in docs.values())
    print(f"\n{name}: {len(docs)} documents, {total / 1e6:.1f} MB", flush=True)
    res = {m: {"add": [], "status": [], "checkout": []} for m in MODES}
    expected = {n: Path(p).read_bytes() for n, p in docs.items()}
    for r in range(repeat):
        for mode in MODES:
            menv = mode_env(mode, env, jobs)
            repo = root / f"{name}-{mode}-{r}"
            new_repo(repo, docs, env)
            res[mode]["add"].append(timed(mode_cmd(mode, ["add", "-A"]), repo, menv))
            run(["git", "commit", "-qm", "documents"], repo, env)

            now = time.time() + 5
            for n in docs:
                os.utime(repo / n, (now, now))
            res[mode]["status"].append(timed(mode_cmd(mode, ["status", "--porcelain"]), repo, menv))

            for n in docs:
                (repo / n).unlink()
            res[mode]["checkout"].append(timed(mode_cmd(mode, ["checkout", "--", "."]), repo, menv))
            for n, data in expected.items():
                if (repo / n).read_bytes() != data:
                    raise SystemExit(f"{mode}: {n} did not check out byte-identical")
            status = run(["git", "status", "--porcelain"], repo, env).stdout.decode()
            dirty = [l for l in status.splitlines() if not l.endswith(".log")]
            if dirty:
                raise SystemExit(f"{mode}: not clean after checkout: {dirty}")
            shutil.rmtree(repo)
        print(f"  round {r + 1}/{repeat} done", flush=True)
    return {"documents": len(docs), "bytes": total, "times": res}


def table(name: str, result: dict) -> str:
    n = result["documents"]
    lines = [f"{name} ({n} documents, {result['bytes'] / 1e6:.1f} MB) - median seconds",
             f"{'':10}" + "".join(f"{m:>12}" for m in MODES) + f"{'single/proc':>13}{'single/dly':>12}"]
    for op in ("add", "status", "checkout"):
        med = {m: statistics.median(result["times"][m][op]) for m in MODES}
        lines.append(f"{op:10}" + "".join(f"{med[m]:12.2f}" for m in MODES)
                     + f"{med['single'] / med['process']:12.1f}x"
                     + f"{med['single'] / med['delayed']:11.1f}x")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--corpus", help="folder of real documents (never commit them)")
    ap.add_argument("--small", type=int, default=200, help="generated small documents (0: none)")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 8))
    ap.add_argument("--python", default=sys.executable, help="Python with pygit2 and zlib-ng")
    ap.add_argument("--json", help="write the raw timings here")
    a = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="zippy-bench-") as tmp:
        root = Path(tmp)
        env = environment(root, a.python)
        results = {}
        if a.small:
            src = root / "small"
            src.mkdir()
            docs = {}
            for i in range(a.small):
                p = src / f"doc {i:04d}.docx"
                p.write_bytes(make_document("docx", paragraphs=20, seed=i).to_bytes())
                docs[p.name] = p
            results["small"] = bench("small", docs, root, env, a.repeat, a.jobs)
        if a.corpus:
            docs = {p.name: p for p in sorted(Path(a.corpus).iterdir())
                    if p.is_file() and p.suffix.lower() in KINDS}
            results["corpus"] = bench("corpus", docs, root, env, a.repeat, a.jobs)
    git = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip()
    print(f"\n{git}, {os.cpu_count()} CPUs, --jobs {a.jobs}, {a.repeat} rounds")
    for name, result in results.items():
        print("\n" + table(name, result))
    if a.json:
        Path(a.json).write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
