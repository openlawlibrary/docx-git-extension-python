#!/usr/bin/env python3
"""
What versions of a document cost in the repository when its producer is not
one of the named compression profiles.

One .docx (a large document.xml plus styles) from an "unknown producer" is
committed, then edited one paragraph at a time and committed again, VERSIONS
times. After `git gc` the bench reports the size of everything zippy and git
keep (.git/objects plus .git/lfs/objects), the parts that went to each tier
(from the last pointer), and the mean `git add` time per version.

Producers (every part compressed the same way):
    zlib-2-3-12     zlib level 2, memLevel 3, 4 KB window          -> deduced
    dotnet-tail     zlib level 1, memLevel 7, partial + sync flush  -> deduced
                    before finishing (SharePoint, Office for the web)
    flush-4k        zlib level 4, a full flush every 4 KB           -> deduced
    odd-padding     stored blocks with non-zero padding bits        -> residual
    zip64           Python zipfile, zip64 records forced             -> layout patch
    sfx-prefix      bytes before the archive (a self-extractor stub) -> layout patch
    lzma, bzip2     Python zipfile with that method                  -> codec=
(the last four were stored whole before the layout patch and codecs)

Each runs with the preflate helper (`helper`) and without it (`no-helper`:
ZIPPY_PREFLATE points nowhere), since without the helper the old extension
keeps parts as their compressed bytes.

Black-box like the suite. Compare two extensions:

    python tests/perf/bench_versions.py --zippy . --zippy /tmp/old-checkout [--versions 20]
"""
from __future__ import annotations

import argparse
import io
import json
import os
import shlex
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from framework.documents import make_document, _raw_zip      # noqa: E402

PRODUCERS = ("zlib-2-3-12", "dotnet-tail", "flush-4k", "odd-padding",
             "zip64", "sfx-prefix", "lzma", "bzip2")
WHOLE = ("zip64", "sfx-prefix", "lzma", "bzip2")


def _stored_odd(data: bytes) -> bytes:
    """Stored blocks of at most 16 KB with the 5 padding bits after each
    header set: valid deflate no compressor writes."""
    out, n = bytearray(), len(data)
    for i in range(0, max(n, 1), 16384):
        chunk = data[i:i + 16384]
        final = 1 if i + 16384 >= n else 0
        out.append(final | 0xF8)                   # BFINAL, BTYPE=00, padding 11111
        out += struct.pack("<HH", len(chunk), 0xFFFF ^ len(chunk)) + chunk
    return bytes(out)


def compress(producer: str, data: bytes) -> bytes:
    if producer == "odd-padding":
        return _stored_odd(data)
    if producer == "zlib-2-3-12":
        c = zlib.compressobj(2, zlib.DEFLATED, -12, 3)
        return c.compress(data) + c.flush()
    if producer == "dotnet-tail":
        c = zlib.compressobj(1, zlib.DEFLATED, -15, 7)
        return (c.compress(data) + c.flush(zlib.Z_PARTIAL_FLUSH) + c.flush(zlib.Z_SYNC_FLUSH)
                + c.flush())
    if producer == "flush-4k":
        c = zlib.compressobj(4, zlib.DEFLATED, -15, 8)
        out = b""
        for i in range(0, len(data), 4096):
            out += c.compress(data[i:i + 4096])
            if i + 4096 < len(data):
                out += c.flush(zlib.Z_FULL_FLUSH)
        return out + c.flush()
    raise ValueError(producer)


def _zipfile(parts, method=zipfile.ZIP_DEFLATED, zip64=False) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n, d in parts:
            info = zipfile.ZipInfo(n, (2024, 1, 1, 0, 0, 0))
            info.compress_type = method
            with z.open(info, "w", force_zip64=zip64) as f:
                f.write(d)
    return out.getvalue()


def document(producer: str, version: int) -> bytes:
    doc = make_document("docx", paragraphs=600, seed=7)
    doc = replace(doc, styles_size=60_000)
    for v in range(version):
        doc = doc.edit_text((v * 37) % 600)
    parts = [(n, d) for n, d, _ in doc._docx()]
    if producer == "zip64":
        return _zipfile(parts, zip64=True)
    if producer == "sfx-prefix":
        return b"MZ" + bytes(range(256)) * 16 + _zipfile(parts)
    if producer == "lzma":
        return _zipfile(parts, zipfile.ZIP_LZMA)
    if producer == "bzip2":
        return _zipfile(parts, zipfile.ZIP_BZIP2)
    return _raw_zip([(n, 0, 8, compress(producer, d), d) for n, d in parts])


def run(cmd, cwd, env, check=True):
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True)
    if check and p.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))} failed in {cwd}:\n"
                         f"{p.stderr.decode('utf-8', 'replace')}")
    return p


def environment(root: Path, ext: Path, python: str) -> dict:
    home = root / "home"
    (home / "bin").mkdir(parents=True)
    launcher = home / "bin" / "git-zippy"
    launcher.write_text(f"#!/bin/sh\nexec sh {shlex.quote((ext / 'git-zippy').as_posix())} \"$@\"\n")
    launcher.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "ZIPPY_"))}
    env.update({"HOME": str(home), "USERPROFILE": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
                "PATH": f"{home / 'bin'}{os.pathsep}{os.environ['PATH']}"})
    for k, v in (("init.defaultBranch", "main"), ("user.name", "Bench"),
                 ("user.email", "bench@example.invalid")):
        run(["git", "config", "--global", k, v], home, env)
    run(["git", "lfs", "install", "--skip-repo"], home, env)
    run(["git", "zippy", "install", "--python", python], home, env)
    return env


def du(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) if path.exists() else 0


def bench(root: Path, env: dict, producer: str, versions: int) -> dict:
    repo = root / "repo"
    run(["git", "init", "-q", str(repo)], root, env)
    run(["git", "zippy", "track", "*.docx"], repo, env)
    run(["git", "add", ".gitattributes"], repo, env)
    run(["git", "commit", "-qm", "attributes"], repo, env)
    doc = repo / "a.docx"
    adds = []
    for v in range(versions + 1):
        doc.write_bytes(document(producer, v))
        t = time.perf_counter()
        run(["git", "add", "a.docx"], repo, env)
        adds.append(time.perf_counter() - t)
        run(["git", "commit", "-qm", f"v{v}"], repo, env)
    pointer = run(["git", "show", "HEAD:a.docx"], repo, env).stdout.decode()
    run(["git", "gc", "-q", "--prune=now"], repo, env)
    # Every version must still check out byte-identical.
    for v in range(versions + 1):
        run(["git", "checkout", "-q", f"HEAD~{versions - v}", "--", "a.docx"], repo, env)
        if doc.read_bytes() != document(producer, v):
            raise SystemExit(f"{producer}: version {v} does not check out byte-identical")
    return {
        "bytes": du(repo / ".git" / "objects") + du(repo / ".git" / "lfs" / "objects"),
        "add_s": sum(adds[1:]) / versions,
        "first_add_s": adds[0],
        "deduced": pointer.count(" deflate=") - pointer.count(" residual=1"),
        "residual": pointer.count(" residual=1"),
        "preflate": pointer.count(" preflate="),
        "raw": pointer.count(" raw=1"),
        "whole": int("PROFILE original" in pointer),
        "layout": int("layout=1" in pointer),
        "codec": pointer.count(" codec="),
        "pointer_bytes": len(pointer),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zippy", action="append", default=[], help="extension checkout (repeat)")
    ap.add_argument("--versions", type=int, default=20)
    ap.add_argument("--producer", action="append", choices=PRODUCERS)
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--helper", action="append", choices=("helper", "no-helper"))
    ap.add_argument("--json")
    a = ap.parse_args()
    exts = [Path(p).resolve() for p in (a.zippy or [HERE.parent.parent])]
    plain = {p: len(document(p, 0)) for p in PRODUCERS}
    rows = []
    for producer in a.producer or PRODUCERS:
        for helper in a.helper or ("helper", "no-helper"):
            for ext in exts:
                with tempfile.TemporaryDirectory(prefix="zippy-versions-") as tmp:
                    root = Path(tmp)
                    env = environment(root, ext, a.python)
                    if helper == "no-helper":
                        env["ZIPPY_PREFLATE"] = str(root / "no-such-helper")
                    r = bench(root, env, producer, a.versions)
                r.update(producer=producer, helper=helper, ext=str(ext), doc_bytes=plain[producer])
                rows.append(r)
                print(f"{producer:12} {helper:9} {ext.name:28} repo {r['bytes']/1024:8.1f} KiB  "
                      f"add {r['add_s']*1000:6.0f} ms/version  parts: deduced {r['deduced']} "
                      f"residual {r['residual']} preflate {r['preflate']} raw {r['raw']} "
                      f"codec {r['codec']} layout {r['layout']} whole {r['whole']}  "
                      f"(document {r['doc_bytes']/1024:.0f} KiB)", flush=True)
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
