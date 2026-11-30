import hashlib
import logging
import os
import struct
import pygit2
from pathlib import Path

def read_u16(b: bytes, off: int) -> int:
    return struct.unpack_from('<H', b, off)[0]

def read_u32(b: bytes, off: int) -> int:
    return struct.unpack_from('<I', b, off)[0]

def repo_from_cwd() -> pygit2.Repository:
    return pygit2.Repository(pygit2.discover_repository(str(Path.cwd())))

def calculate_sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def common_prefix(a: bytes, b: bytes) -> int:
    """Length of the common prefix of `a` and `b` (binary search on slices:
    fast for large inputs)."""
    lo, hi = 0, min(len(a), len(b))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


# --- filter logs ---------------------------------------------------------------
#
# The filters log to zippy_clean.log / zippy_smudge.log in the working tree.
# Warnings and errors only, by default: at DEBUG every document added ~4 KB,
# and a 20k-document repository grew 166 MB of logs after one add and a few
# checkouts. ZIPPY_LOG=info or ZIPPY_LOG=debug brings the detail back. The file
# is created on the first message, so a quiet run leaves none.

LOG_ENV = "ZIPPY_LOG"
LOG_FORMAT = "%(asctime)s %(levelname)s: %(message)s"


def log_level() -> int:
    return {"debug": logging.DEBUG, "info": logging.INFO}.get(
        os.environ.get(LOG_ENV, "").strip().lower(), logging.WARNING)


def log_handler(command: str) -> logging.Handler:
    """A handler for zippy_<command>.log in the current directory."""
    h = logging.FileHandler(Path.cwd() / f"zippy_{command}.log", delay=True)
    h.setFormatter(logging.Formatter(LOG_FORMAT))
    return h


def configure_logging(command: str) -> None:
    """Root logger to zippy_<command>.log, unless something configured it already
    (the long-running filter does, before importing the filters)."""
    root = logging.getLogger()
    if not root.handlers:
        root.addHandler(log_handler(command))
        root.setLevel(log_level())
