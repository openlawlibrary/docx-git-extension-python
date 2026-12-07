#!/usr/bin/env python3
"""
What the parts container costs as it grows: local storage under git's
automatic gc, and the size of a container push (CLAUDE.md §4 Parts container,
"Storage and gc" and "The container push runs with pack.useSparse=false").

Not black-box: to reach tens of thousands of versions in seconds it writes
refs/zippy/parts directly (git fast-import, then pygit2) in the container's
layout, ab/cd/<parts tree oid>/<part path>, the way post-commit and pre-push
would. If that layout changes, change build() and edit() too.

    python tests/perf/bench_container.py [--parts-trees 30000] [--edits 1200]
        [--gc-auto 6700,100,0] [--document PATH] [--work DIR]

1. build: a container with --parts-trees synthetic small documents (6 shared
   blobs, 4 unique ones each, 1000 per container commit), plus the parts of one
   real-shaped document: --document PATH (a .docx of your own; it stays in
   --work, nothing is committed here), else a generated one (~2 MB, 3 images).
2. for every gc.auto value: a copy of it, --edits one-letter edits of that
   document's word/document.xml, each a new parts tree in a new container
   commit, written loose, followed by `git gc --auto` as `git commit` runs it.
   Reports the time in edits and in gc, the growth of .git/objects, and the
   loose objects and packs left.
3. the push of one more edit (the remote has everything but the last
   container commit), for pack.useSparse x pack.useBitmaps; then a full gc.

The 2026-11-17 numbers in CLAUDE.md §4 came from 10-A909 (a real document,
--document) and --parts-trees 30000 --edits 1200.
"""
from __future__ import annotations

import argparse
import io
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import pygit2

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from framework.documents import make_document      # noqa: E402

REF = "refs/zippy/parts"
TRACK = "refs/zippy-remotes/origin/parts"
LATEST = "refs/perf/document"                     # the newest parts tree of the edited document
DOC_PATH = "00/00/" + "0000d0c0" + "0" * 32       # where build() puts that document's parts
WORDS = ("the of and to in district neighborhood housing plan policy land use "
         "section shall may public").encode().split()
SHARED = ("[Content_Types].xml", "_rels/.rels", "word/styles.xml",
          "word/theme/theme1.xml", "word/fontTable.xml", "word/settings.xml")


def git(repo: Path, *args, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, **kw)


def document_parts(path) -> dict:
    data = Path(path).read_bytes() if path else \
        make_document(paragraphs=8000, images=3, image_size=260_000, seed=7).to_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        parts = {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}
    if "word/document.xml" not in parts:
        raise SystemExit("--document must be a .docx (the edits change word/document.xml)")
    return parts


def build(repo: Path, n: int, parts: dict) -> None:
    rnd = random.Random(42)
    git(repo.parent, "init", "-q", repo.name)
    fi = subprocess.Popen(["git", "-C", str(repo), "fast-import", "--quiet", "--depth=50"],
                          stdin=subprocess.PIPE)
    w = fi.stdin.write

    def inline(path: str, data: bytes) -> None:
        w(b"M 100644 inline %s\ndata %d\n" % (path.encode(), len(data)) + data + b"\n")

    def text(nbytes: int) -> bytes:
        out = bytearray()
        while len(out) < nbytes:
            out += rnd.choice(WORDS) + b" "
        return bytes(out)

    for mark, name in enumerate(SHARED, 1):
        data = b"<shared %s/>" % name.encode() * 200
        w(b"blob\nmark :%d\ndata %d\n" % (mark, len(data)) + data + b"\n")
    done = commit = 0
    while done < n or commit == 0:
        commit += 1
        msg = b"zippy parts: batch %d" % commit
        w(b"commit %s\ncommitter z <z@x> %d +0000\ndata %d\n%s\n"
          % (REF.encode(), 1700000000 + commit, len(msg), msg))
        for _ in range(min(1000, n - done)):
            oid = "%040x" % rnd.getrandbits(160)
            p = f"{oid[:2]}/{oid[2:4]}/{oid}/"
            for mark, name in enumerate(SHARED, 1):
                w(b"M 100644 :%d %s\n" % (mark, (p + name).encode()))
            inline(p + "word/document.xml", b"<w:document>" + text(2000) + b"</w:document>")
            inline(p + "word/_rels/document.xml.rels", b"<rels>" + text(200) + b"</rels>")
            inline(p + "docProps/core.xml", b"<core>" + text(150) + b"</core>")
            inline(p + "docProps/app.xml", b"<app>" + text(100) + b"</app>")
            done += 1
        if done >= n:
            for name, data in sorted(parts.items()):
                inline(f"{DOC_PATH}/{name}", data)
        w(b"\n")
    fi.stdin.close()
    if fi.wait():
        raise SystemExit("git fast-import failed")


def edit(repo_path: Path, k: int) -> tuple:
    """k one-letter edits, each a new container commit; `gc --auto` after each.
    Returns (seconds writing, seconds in gc, longest gc run)."""
    repo = pygit2.Repository(str(repo_path))
    sig = pygit2.Signature("z", "z@x")
    first = repo[repo.references[REF].peel(pygit2.Commit).tree[DOC_PATH].id]
    doc = repo[repo[first["word"].id]["document.xml"].id].data
    # every ASCII letter inside a <w:t> node; edit i flips letter i, so no two
    # versions are equal and the length never changes
    letters = [m.start(1) + j for m in re.finditer(rb"<w:t(?:\s[^>]*)?>([^<]*)</w:t>", doc)
               for j, c in enumerate(m.group(1)) if chr(c).isascii() and chr(c).isalpha()]
    t_edit = t_gc = gc_max = 0.0
    for i in range(k):
        t0 = time.perf_counter()
        head = repo.references[REF].peel(pygit2.Commit)
        parts = repo[repo.references[LATEST].target] if LATEST in repo.references else first
        word = repo[parts["word"].id]
        data = bytearray(repo[word["document.xml"].id].data)
        data[letters[i % len(letters)]] ^= 0x20
        wb = repo.TreeBuilder(word)
        wb.insert("document.xml", repo.create_blob(bytes(data)), pygit2.GIT_FILEMODE_BLOB)
        pb = repo.TreeBuilder(parts)
        pb.insert("word", wb.write(), pygit2.GIT_FILEMODE_TREE)
        new = pb.write()
        oid = str(new)
        root = head.tree
        ab = repo[root[oid[:2]].id] if oid[:2] in root else None
        cd = repo[ab[oid[2:4]].id] if ab is not None and oid[2:4] in ab else None
        cdb = repo.TreeBuilder(cd) if cd is not None else repo.TreeBuilder()
        cdb.insert(oid, new, pygit2.GIT_FILEMODE_TREE)
        abb = repo.TreeBuilder(ab) if ab is not None else repo.TreeBuilder()
        abb.insert(oid[2:4], cdb.write(), pygit2.GIT_FILEMODE_TREE)
        rb = repo.TreeBuilder(root)
        rb.insert(oid[:2], abb.write(), pygit2.GIT_FILEMODE_TREE)
        c = repo.create_commit(None, sig, sig, f"edit {i}\n", rb.write(), [head.id])
        repo.references.create(REF, c, force=True)
        repo.references.create(LATEST, new, force=True)
        t_edit += time.perf_counter() - t0
        t0 = time.perf_counter()
        git(repo_path, "gc", "--auto", "--quiet")
        dt = time.perf_counter() - t0
        t_gc, gc_max = t_gc + dt, max(gc_max, dt)
        repo = pygit2.Repository(str(repo_path))      # gc may have repacked
    return t_edit, t_gc, gc_max


def objects_kb(repo: Path) -> int:
    return sum(f.stat().st_size for f in (repo / ".git" / "objects").rglob("*") if f.is_file()) // 1024


def loose_and_packs(repo: Path) -> str:
    stats = dict(l.split(": ") for l in git(repo, "count-objects", "-v", text=True).stdout.splitlines())
    return f"{stats['count']} loose objects, {stats['packs']} packs"


def push_sizes(repo: Path) -> None:
    """What a container push sends: REF minus what the remote has (TRACK)."""
    for bitmaps in ("false", "true"):
        for sparse in ("true", "false"):
            t0 = time.perf_counter()
            out = subprocess.run(
                ["git", "-C", str(repo), "-c", f"pack.useSparse={sparse}",
                 "-c", f"pack.useBitmaps={bitmaps}", "pack-objects", "--revs", "--stdout",
                 "--thin", "--delta-base-offset"],
                input=f"{REF}\n^{TRACK}\n".encode(), capture_output=True, check=True).stdout
            print(f"    bitmaps={bitmaps:<5} sparse={sparse:<5} {len(out):>12,} bytes"
                  f"  {time.perf_counter() - t0:6.2f}s")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--parts-trees", type=int, default=30_000)
    ap.add_argument("--edits", type=int, default=1200)
    ap.add_argument("--gc-auto", default="6700,100,0",
                    help="gc.auto values to compare (6700: git's default, 0: never)")
    ap.add_argument("--document", help="a .docx to edit (default: a generated one)")
    ap.add_argument("--work", help="keep the repositories here (default: a temporary folder)")
    args = ap.parse_args()

    work = Path(args.work) if args.work else Path(tempfile.mkdtemp(prefix="zippy-container-"))
    work.mkdir(parents=True, exist_ok=True)
    base = work / "base"
    shutil.rmtree(base, ignore_errors=True)
    t0 = time.perf_counter()
    build(base, args.parts_trees, document_parts(args.document))
    print(f"container: {args.parts_trees} parts trees + the edited document, "
          f"{objects_kb(base):,} KB, built in {time.perf_counter() - t0:.1f}s ({base})")

    for auto in args.gc_auto.split(","):
        repo = work / f"gc-auto-{auto}"
        shutil.rmtree(repo, ignore_errors=True)
        shutil.copytree(base, repo, symlinks=True)
        git(repo, "config", "gc.auto", auto)
        git(repo, "config", "gc.autoDetach", "false")   # in the foreground, so it is timed
        git(repo, "update-ref", TRACK, REF)              # the remote has the container as built
        before = objects_kb(repo)
        t_edit, t_gc, gc_max = edit(repo, args.edits)
        after = objects_kb(repo)
        print(f"\ngc.auto={auto}: {args.edits} edits, {t_edit:.2f}s writing, {t_gc:.2f}s in "
              f"gc --auto (longest run {gc_max:.2f}s)")
        print(f"  .git/objects {before:,} KB -> {after:,} KB (+{after - before:,} KB, "
              f"{(after - before) / max(args.edits, 1):.1f} KB per edit); {loose_and_packs(repo)}")
        print("  push of one more edit (the remote has all but the last):")
        git(repo, "update-ref", TRACK, f"{REF}~1")
        push_sizes(repo)
        t0 = time.perf_counter()
        git(repo, "gc", "-q")
        print(f"  full git gc: {time.perf_counter() - t0:.1f}s, .git/objects {objects_kb(repo):,} KB")
    if not args.work:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
