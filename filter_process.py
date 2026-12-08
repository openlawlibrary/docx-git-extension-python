#!/usr/bin/env python3
"""
Long-running filter: `filter.zippy.process`.

With `filter.zippy.clean` / `filter.zippy.smudge` git starts one process per
document, and each one imports Python and pygit2 and opens the repository
again (~0.1 s, most of a small document's time). With `filter.zippy.process`
git starts this process once per git command and sends it every document over
the long-running filter protocol (gitattributes(5), "Long Running Filter
Process"): pkt-lines on stdin/stdout, a handshake, then one request per file.
The work per file is the same code as the single-file filters
(clean_filter.clean_bytes, smudge_filter.smudge_bytes).

Delayed checkout (capability=delay, git 2.15+): when git offers can-delay=1
for a smudge (checkout, clone, reset --hard, switch), documents are
rebuilt in parallel by a pool of threads (or, with ZIPPY_POOL=process, of
processes), and git collects them later.
It is opt-in: ZIPPY_JOBS=N (N > 1) sets the pool size; the default, 1, does
not offer delay to git at all (see _jobs for why). ZIPPY_DELAY_MIN (bytes of
parts, default 64 KiB) and ZIPPY_DELAY_MEMORY (bytes, default 256 MiB) are
for tests and measurements. Only documents whose parts tree is already here
are delayed, and only if they are large enough (see Filter._worth_delaying).

Errors are per file, and one file never stops the others:
- a clean that fails answers status=error; git fails that path (and, with
  filter.zippy.required, the command), as a single-file filter exiting 1.
  Nothing is staged then, which is the safe outcome for `git add`.
- a smudge that fails answers success with the pointer text itself. git
  would die at the first failed file and leave the command half done (files
  written, HEAD and index not updated), so instead every other document is
  written and git finishes. The failed paths are reported together when git
  closes the filter (smudge_filter.failure_report); `git zippy checkout`
  rebuilds them once the cause is fixed.
A reply's content is built completely before the first byte of it is sent, so
git never receives half a document or pointer.

stdout carries the protocol. fd 1 is moved to a private descriptor at start-up
and fd 1 itself then points at stderr, so a stray print() or a subprocess that
inherits stdout cannot corrupt the stream.
"""
from __future__ import annotations
import concurrent.futures
import logging
import multiprocessing
import os
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional

MAX_PKT_DATA = 65516                       # 65520 minus the 4-byte length

from utils.utils import log_handler, log_level, repo_from_cwd

_handlers: Dict[str, logging.Handler] = {}


def _log_to(command: str) -> None:
    """Send the root logger to zippy_clean.log or zippy_smudge.log, the files
    the single-file filters write (created on the first message; warnings only
    unless ZIPPY_LOG is set: utils.configure_logging)."""
    root = logging.getLogger()
    h = _handlers.get(command)
    if h is None:
        h = _handlers[command] = log_handler(command)
    root.handlers[:] = [h]
    root.setLevel(log_level())


# Before the filter modules are imported: their configure_logging() then
# leaves this handler alone.
_log_to("smudge")

import pygit2                  # noqa: E402
import clean_filter            # noqa: E402
import parts_container         # noqa: E402
import smudge_filter           # noqa: E402
import zippy_setup             # noqa: E402


# --- pkt-line -----------------------------------------------------------------

class ProtocolError(Exception):
    pass


class PktReader:
    def __init__(self, f: BinaryIO):
        self.f = f

    def packet(self) -> Optional[bytes]:
        """One packet's data; None for a flush packet. EOFError at the end."""
        head = self.f.read(4)
        if not head:
            raise EOFError
        if len(head) < 4:
            raise ProtocolError("truncated pkt-line header")
        n = int(head, 16)
        if n == 0:
            return None
        if n < 4:
            raise ProtocolError(f"bad pkt-line length {n}")
        data = self.f.read(n - 4)
        if len(data) != n - 4:
            raise ProtocolError("truncated pkt-line")
        return data

    def text_list(self) -> List[str]:
        """Text packets up to the next flush."""
        out = []
        while (p := self.packet()) is not None:
            out.append(p.decode("utf-8").rstrip("\n"))
        return out

    def content(self) -> bytes:
        """Binary packets up to the next flush, joined."""
        chunks = []
        while (p := self.packet()) is not None:
            chunks.append(p)
        return b"".join(chunks)


class PktWriter:
    def __init__(self, f: BinaryIO):
        self.f = f

    def text(self, *lines: str) -> None:
        for line in lines:
            data = (line + "\n").encode("utf-8")
            self.f.write(b"%04x" % (len(data) + 4) + data)

    def flush_pkt(self) -> None:
        self.f.write(b"0000")

    def content(self, data: bytes) -> None:
        for i in range(0, len(data), MAX_PKT_DATA):
            chunk = data[i:i + MAX_PKT_DATA]
            self.f.write(b"%04x" % (len(chunk) + 4) + chunk)
        self.flush_pkt()

    def done(self) -> None:
        self.f.flush()


def _keys(lines: List[str]) -> Dict[str, str]:
    out = {}
    for line in lines:
        k, sep, v = line.partition("=")
        if sep:
            out[k] = v
    return out


# --- delayed smudge in threads ----------------------------------------------
#
# Threads, not processes: the heavy parts of a rebuild (zlib-ng, the msword
# zlib through ctypes, sha256, the preflate and git-lfs subprocesses) release
# the GIL. Measured on the 36-document corpus: as fast as a pool of spawned
# processes, without their ~0.25 s start-up. Each thread opens its own
# repository handle (libgit2 handles are not shared between threads).

_local = threading.local()

# Git sends every smudge request of a checkout before it collects any delayed
# document, so finished documents wait here until the end. Up to this many
# bytes wait in memory; past it they wait in a temporary file in the git dir.
# ZIPPY_DELAY_MEMORY (bytes) overrides it; the tests set 0 to spill everything.
MEMORY_BUDGET = 256 << 20


def _budget() -> int:
    return _env_int("ZIPPY_DELAY_MEMORY", MEMORY_BUDGET)


class Results:
    """Finished rebuilds waiting for git: in memory within the budget,
    otherwise spilled to files in a temporary folder of the git dir."""

    def __init__(self, git_dir: str):
        self.git_dir, self.budget = git_dir, _budget()
        self.in_memory = 0
        self.lock = threading.Lock()
        self.spill_dir: Optional[str] = None
        self.n = 0

    def keep(self, data: bytes):
        with self.lock:
            if self.in_memory + len(data) <= self.budget:
                self.in_memory += len(data)
                return data
            if self.spill_dir is None:
                self.spill_dir = tempfile.mkdtemp(prefix="zippy-delayed-", dir=self.git_dir)
            self.n += 1
            name = os.path.join(self.spill_dir, str(self.n))
        with open(name, "wb") as f:
            f.write(data)
        return name

    def take(self, kept) -> bytes:
        if isinstance(kept, bytes):
            with self.lock:
                self.in_memory -= len(kept)
            return kept
        with open(kept, "rb") as f:
            data = f.read()
        os.unlink(kept)
        return data

    def close(self) -> None:
        if self.spill_dir is not None:
            shutil.rmtree(self.spill_dir, ignore_errors=True)


# --- the experimental process pool (ZIPPY_POOL=process) -----------------------
#
# Each worker is a spawned Python process (spawn, as on Windows: no fork of a
# process holding libgit2 handles) with its own repository handle, so no GIL
# is shared. Workers start on the first delayed document (~0.3 s, in
# parallel) and receive the pointer, returning the rebuilt document by pickle.
# fd 1 already points at stderr when they start (main), and multiprocessing
# gives them /dev/null as stdin, so they cannot touch the protocol.

_proc_repo = None


def _pool_kind() -> str:
    return "process" if os.environ.get("ZIPPY_POOL") == "process" else "thread"


def _proc_init() -> None:
    global _proc_repo
    _proc_repo = repo_from_cwd()


def _proc_smudge(path: str, data: bytes) -> bytes:
    return smudge_filter.smudge_bytes(_proc_repo, path, data)


def _kept_when_done(inner: concurrent.futures.Future, results: Results) -> concurrent.futures.Future:
    """A future for results.keep(inner's document), set in the pool's
    result thread: finished documents go through the same memory budget."""
    outer: concurrent.futures.Future = concurrent.futures.Future()

    def done(f):
        try:
            outer.set_result(results.keep(f.result()))
        except BaseException as e:
            outer.set_exception(e)
    inner.add_done_callback(done)
    return outer


def _thread_smudge(results: Results, path: str, data: bytes):
    repo = getattr(_local, "repo", None)
    if repo is None:
        repo = _local.repo = repo_from_cwd()
    return results.keep(smudge_filter.smudge_bytes(repo, path, data))


# Parts smaller in total are rebuilt at once. Measured (checkout, 12 cores):
# 300 small documents (~11 KB of parts each) 0.51 s with every one delayed,
# 0.37 s with none; the 36-document corpus 2.26 s serial, 1.25 s at 64 KiB,
# 1.92 s at 256 KiB (LFS images count only as their pointers).
DELAY_MIN_BYTES = 64 << 10


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


def _parts_size(repo, tree, limit: int) -> int:
    """Total size of the blobs in a parts tree, from object headers; stops
    counting at `limit`. (A part in LFS counts as its pointer: it is copied,
    not recompressed.)"""
    total = 0
    for entry in tree:
        if entry.filemode == pygit2.GIT_FILEMODE_TREE:
            total += _parts_size(repo, repo[entry.id], limit - total)
        else:
            total += repo.odb.read_header(entry.id)[1]
        if total >= limit:
            break
    return total


def _jobs() -> int:
    """Threads for delayed checkout; 1 (the default) = no delayed checkout.
    Off by default since the 20k-document check (2026-11-23): on real Word
    documents the threads made a full checkout 2.3x slower (387 s vs 168 s)
    and used 6x the memory: the parts are small (~10 KB), so each pygit2 read
    or deflate call is ~100-200 us of C work between Python steps and the
    threads mostly hand the GIL back and forth."""
    return max(1, _env_int("ZIPPY_JOBS", 1))


# --- the filter ---------------------------------------------------------------

class Filter:
    def __init__(self, reader: PktReader, writer: PktWriter):
        self.r, self.w = reader, writer
        self.repo = repo_from_cwd()
        zippy_setup.ensure_repo(self.repo.workdir or Path.cwd())   # once per repository
        self.jobs = _jobs()
        self.pool: Optional[concurrent.futures.Executor] = None
        self.pool_kind = _pool_kind()
        self.delayed: Dict[str, concurrent.futures.Future] = {}   # pathname -> rebuild
        self.ready: Dict[str, concurrent.futures.Future] = {}     # announced to git
        self.pointers: Dict[str, bytes] = {}       # delayed path -> its pointer, for a failure
        self.failures: List[tuple] = []            # (path, error) of smudges that failed
        self.can_delay = False
        self.delay_min = _env_int("ZIPPY_DELAY_MIN", DELAY_MIN_BYTES)
        self.results = Results(self.repo.path)

    # handshake ---------------------------------------------------------------
    def handshake(self) -> None:
        hello = self.r.text_list()
        if "git-filter-client" not in hello or "version=2" not in hello:
            raise ProtocolError(f"unexpected handshake {hello!r}")
        self.w.text("git-filter-server", "version=2")
        self.w.flush_pkt()
        self.w.done()
        offered = self.r.text_list()
        mine = ["capability=clean", "capability=smudge"]
        if self.jobs > 1:
            mine.append("capability=delay")
        caps = [c for c in mine if c in offered]
        self.can_delay = "capability=delay" in caps
        self.w.text(*caps)
        self.w.flush_pkt()
        self.w.done()

    # replies -------------------------------------------------------------------
    def _status(self, status: str) -> None:
        self.w.text(f"status={status}")
        self.w.flush_pkt()
        self.w.done()

    def _success(self, data: bytes) -> None:
        self.w.text("status=success")
        self.w.flush_pkt()
        self.w.content(data)
        self.w.flush_pkt()            # empty list: the status above stands
        self.w.done()

    def _error(self, command: str, path: str, e: BaseException) -> None:
        logging.error(f"{path}: {e}\n{traceback.format_exc()}")
        what = "clean" if command == "clean" else "recreate"
        sys.stderr.write(f"[zippy] failed to {what} {path}: {e}\n")
        self._status("error")

    # requests ------------------------------------------------------------------
    def run(self) -> None:
        self.handshake()
        try:
            while True:
                try:
                    keys = _keys(self.r.text_list())
                except EOFError:
                    return                        # git is done with us
                command = keys.get("command")
                if command == "list_available_blobs":
                    self.list_available()
                    continue
                path = keys.get("pathname", "<unknown>")
                data = self.r.content()
                if command == "clean":
                    _log_to("clean")
                    self.clean(path, data)
                elif command == "smudge":
                    _log_to("smudge")
                    self.smudge(path, data, keys.get("can-delay") == "1")
                else:
                    logging.error(f"unknown command {command!r}")
                    self._status("error")
        finally:
            if self.pool is not None:
                self.pool.shutdown(cancel_futures=True)
            self.results.close()
            clean_filter.record_new_trees(self.repo)     # once per git command
            if self.failures:
                sys.stderr.write(smudge_filter.failure_report(self.failures))

    def clean(self, path: str, data: bytes) -> None:
        try:
            self.repo.index.read(False)          # git may have rewritten it since
            out = clean_filter.clean_bytes(self.repo, path, data)
        except Exception as e:
            self._error("clean", path, e)
            return
        self._success(out)

    def smudge(self, path: str, data: bytes, can_delay: bool) -> None:
        if path in self.ready:                   # git collecting a delayed blob
            fut = self.ready.pop(path)
            pointer = self.pointers.pop(path)
            try:
                out = self.results.take(fut.result())
            except Exception as e:
                self._smudge_failed(path, pointer, e)
                return
            self._success(out)
            return
        if can_delay and self.can_delay and self._worth_delaying(data):
            if self.pool is None:
                if self.pool_kind == "process":
                    self.pool = concurrent.futures.ProcessPoolExecutor(
                        self.jobs, multiprocessing.get_context("spawn"), initializer=_proc_init)
                else:
                    self.pool = concurrent.futures.ThreadPoolExecutor(self.jobs, "zippy-smudge")
            if self.pool_kind == "process":
                self.delayed[path] = _kept_when_done(self.pool.submit(_proc_smudge, path, data),
                                                     self.results)
            else:
                self.delayed[path] = self.pool.submit(_thread_smudge, self.results, path, data)
            self.pointers[path] = data
            self._status("delayed")
            return
        try:
            out = smudge_filter.smudge_bytes(self.repo, path, data)
        except Exception as e:
            self._smudge_failed(path, data, e)
            return
        self._success(out)

    def _smudge_failed(self, path: str, pointer: bytes, e: BaseException) -> None:
        """Write the pointer text and go on; reported when git closes us."""
        logging.error(f"{path}: {e}\n{traceback.format_exc()}")
        self.failures.append((path, e))
        self._success(pointer)

    def _worth_delaying(self, data: bytes) -> bool:
        """Rebuild this document in a thread? Only a pointer whose parts tree
        is here, and whose parts add up to DELAY_MIN_BYTES or more.

        A missing tree is fetched by smudge, and that fetch must run here, one
        at a time: a small fetch unpacks into loose objects one by one, so a
        thread could find a tree whose subtrees another thread's fetch has not
        written yet.

        A small document rebuilds in about a millisecond, less than delaying
        costs (a thread hand-off and two more protocol round trips); see
        DELAY_MIN_BYTES."""
        tree_oid = parts_container.tree_of_pointer(data)
        try:
            tree = self.repo.get(tree_oid) if tree_oid else None
            if not isinstance(tree, pygit2.Tree):
                return False
            return _parts_size(self.repo, tree, self.delay_min) >= self.delay_min
        except (ValueError, KeyError, pygit2.GitError):
            return False

    def list_available(self) -> None:
        """Paths whose rebuild is finished: blocks until at least one is, and
        answers with an empty list once nothing is delayed any more. A failed
        rebuild is handed over like any other (as its pointer text)."""
        done: List[str] = []
        if self.delayed:
            concurrent.futures.wait(self.delayed.values(),
                                    return_when=concurrent.futures.FIRST_COMPLETED)
            done = [p for p, f in self.delayed.items() if f.done()]
            for p in done:
                self.ready[p] = self.delayed.pop(p)
        self.w.text(*(f"pathname={p}" for p in done))
        self.w.flush_pkt()
        self._status("success")


def main() -> None:
    # The protocol gets a private copy of stdout; fd 1 becomes stderr.
    proto_out = os.fdopen(os.dup(1), "wb", buffering=1 << 16)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    reader = PktReader(sys.stdin.buffer)
    writer = PktWriter(proto_out)
    try:
        Filter(reader, writer).run()
    except Exception as e:
        logging.exception(f"filter process failed: {e}")
        sys.stderr.write(f"[zippy] filter process failed: {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
