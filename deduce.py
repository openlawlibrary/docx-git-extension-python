#!/usr/bin/env python3
"""
deduce.py - work out how a deflate stream was compressed, from the stream itself.

WHY

The named profiles (compression_profiles.py) cover the producers we have
samples of. A part from anything else used to go to preflate (corrections in
the pointer, tied to one helper version) or, failing that, was kept as its
original compressed bytes (`raw=1`). Compressed bytes are the worst thing to
keep across versions: one changed character re-encodes the rest of the stream,
so every version costs the whole part again and git cannot delta it.

Most producers are zlib or zlib-ng under the hood, driven with some
level / memLevel / windowBits / strategy and some pattern of flushes. All of
that is recoverable:

  * the parameters, by trying them: a wrong set usually differs within the
    first block, so a candidate costs about one block of compression;
  * the flushes, from the stream: every Z_SYNC_FLUSH / Z_FULL_FLUSH leaves an
    empty stored block, Z_PARTIAL_FLUSH an empty fixed block, and Z_BLOCK a
    block that ends where zlib would not have ended it. inflate() with Z_BLOCK
    reports each of those boundaries (block_breaks.scan_boundaries).

The result is a Model - engine, four integers and a list of events - which
rebuilds the stream from the plain part alone, with no helper and no stored
bytes. It is recorded on the ENTRY line:

    ENTRY word/document.xml deflate=zlib-1-7-15-0 events=6589PS

THE RESIDUAL

When no model reproduces a stream exactly, the closest one still explains
most of it. `make_patch` records only the bytes it gets wrong (a handful for
a stray padding bit or an odd tail), stored at .zippy/residual/<entry name>.
Only a stream no model comes near costs about its own size; that is the
information-theoretic floor, not a choice.

COST

Clean searches; smudge never does. A search tries up to ~3,000 parameter
sets per part (fewer for small parts, where windowBits stop mattering), each
stopped at the first differing block, then fits events for the closest few.
Typical small parts take tens of milliseconds, large ones seconds. It runs
only for parts no named profile reproduces.

DETERMINISM

The same part must give the same model on every machine. The search order is
fixed (CANONICAL_*), the first exact match wins, and models already found in
the same document are tried first - which depends only on the document.
"""

from __future__ import annotations

import logging
import zlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import block_breaks

try:
    from zlib_ng import zlib_ng
except ImportError:                                   # zlib-ng models unavailable
    zlib_ng = None

STREAM_CHUNK = block_breaks.STREAM_CHUNK

# Event letters: what the producer called deflate() with at that offset.
MODES = {'B': zlib.Z_BLOCK, 'P': zlib.Z_PARTIAL_FLUSH, 'S': zlib.Z_SYNC_FLUSH,
         'F': zlib.Z_FULL_FLUSH}
# Flushes that leave an empty block behind (all but Z_BLOCK).
EMPTY_MODES = 'SFP'

# Search order. Common producers first; the first exact match wins.
CANONICAL_ENGINES = ('zlib', 'ng')
CANONICAL_LEVELS = (6, 1, 9, 5, 4, 3, 2, 7, 8, 0)
CANONICAL_MEMLEVELS = (8, 9, 7, 6, 5, 4, 3, 2, 1)
CANONICAL_WBITS = (15, 14, 13, 12, 11, 10, 9)
CANONICAL_STRATEGIES = (0, 1, 4, 2, 3)        # default, filtered, fixed, huffman-only, rle

# How many of the closest parameter sets get an event fit, and how many
# deflate calls one search may spend on fitting before it gives up.
FIT_CANDIDATES = 6
MAX_TAIL = 3                                   # flushes tried before Z_FINISH


class DeduceUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Model:
    engine: str            # 'zlib' (Python's zlib) or 'ng' (zlib-ng 2.2)
    level: int
    memlevel: int
    wbits: int
    strategy: int
    events: Tuple[Tuple[int, str], ...] = field(default=())   # (uncompressed offset, modes)

    # --- pointer text ------------------------------------------------------------
    def params_text(self) -> str:
        return f"{self.engine}-{self.level}-{self.memlevel}-{self.wbits}-{self.strategy}"

    def events_text(self) -> str:
        out, prev = [], 0
        for off, modes in self.events:
            out.append(f"{off - prev}{modes}")
            prev = off
        return ",".join(out)

    def params(self) -> "Model":
        return Model(self.engine, self.level, self.memlevel, self.wbits, self.strategy)

    def with_events(self, events) -> "Model":
        return Model(self.engine, self.level, self.memlevel, self.wbits, self.strategy,
                     tuple(events))


def parse_model(params: str, events: str = "") -> Model:
    """The inverse of params_text / events_text; ValueError on anything odd."""
    bits = params.split("-")
    if len(bits) != 5 or bits[0] not in CANONICAL_ENGINES:
        raise ValueError(f"bad deflate model {params!r}")
    level, mem, wb, strat = (int(b) for b in bits[1:])
    if not (0 <= level <= 9 and 1 <= mem <= 9 and 9 <= wb <= 15 and 0 <= strat <= 4):
        raise ValueError(f"bad deflate model {params!r}")
    evs, off = [], 0
    if events:
        for n, item in enumerate(events.split(",")):
            i = 0
            while i < len(item) and item[i].isdigit():
                i += 1
            gap, modes = item[:i], item[i:]
            if (not gap or (len(gap) > 1 and gap[0] == "0") or not modes
                    or any(m not in MODES for m in modes) or (n and int(gap) == 0)):
                raise ValueError(f"bad events item {item!r}")
            off += int(gap)
            evs.append((off, modes))
    return Model(bits[0], level, mem, wb, strat, tuple(evs))


def _module(engine: str):
    if engine == 'zlib':
        return zlib
    if engine == 'ng':
        if zlib_ng is None:
            raise DeduceUnavailable("this model needs zlib-ng: pip install zlib-ng")
        return zlib_ng
    raise ValueError(f"unknown deflate engine {engine!r}")


def is_available(engine: str) -> bool:
    return engine == 'zlib' or (engine == 'ng' and zlib_ng is not None)


def _new(model: Model):
    mod = _module(model.engine)
    return mod, mod.compressobj(model.level, mod.DEFLATED, -model.wbits, model.memlevel,
                                model.strategy)


def _feed(co, data, start: int, end: int, chunk: int = STREAM_CHUNK):
    for i in range(start, end, chunk):
        out = co.compress(data[i:min(i + chunk, end)])
        if out:
            yield out


# Input piece size while scoring: a wrong candidate is dropped at its first
# differing block, and zlib writes a block out only once it has seen the input
# that ends it, so small pieces stop it sooner (the output is the same).
SCORE_CHUNK = 4096


def iter_compress(data: bytes, model: Model):
    """Raw deflate for `data` under `model`, yielded as it is produced. The one
    place a model becomes bytes: clean verifies with it, smudge rebuilds."""
    mod, co = _new(model)
    prev = 0
    for off, modes in model.events:
        if off < prev or off > len(data):
            raise ValueError(f"event at {off} out of order or past the end of the data")
        yield from _feed(co, data, prev, off)
        for m in modes:
            out = co.flush(MODES[m])
            if out:
                yield out
        prev = off
    yield from _feed(co, data, prev, len(data))
    yield co.flush(mod.Z_FINISH)


def compress(data: bytes, model: Model) -> bytes:
    return b"".join(iter_compress(data, model))


# --- the search -------------------------------------------------------------------

def _effective_wbits(usize: int) -> int:
    """Smallest windowBits whose window holds the whole part: every larger one
    gives the same stream (no match can reach further back than the data)."""
    for wb in range(9, 16):
        if usize + 262 <= (1 << wb):
            return wb
    return 15


def candidates(usize: int) -> List[Model]:
    """Every parameter set worth trying, in canonical order, without the ones
    that cannot differ from an earlier one."""
    eff = _effective_wbits(usize)
    # Every window of at least `eff` bits gives the same stream; 15 stands for them.
    wbits = [wb for wb in CANONICAL_WBITS if wb == 15 or wb < eff]
    out = []
    for engine in CANONICAL_ENGINES:
        if not is_available(engine):
            continue
        for strategy in CANONICAL_STRATEGIES:
            for level in CANONICAL_LEVELS:
                if strategy in (2, 3) and level != 6:
                    continue           # huffman-only and rle ignore the level
                if strategy == 1 and engine == 'zlib' and level < 4:
                    continue           # filtered only changes the lazy matcher (levels 4-9)
                if level == 0 and strategy != 0:
                    continue           # stored blocks ignore the strategy
                for mem in CANONICAL_MEMLEVELS:
                    for wb in wbits:
                        if strategy in (2, 3) and wb != 15:
                            continue   # no matches beyond distance 1: window irrelevant
                        out.append(Model(engine, level, mem, wb, strategy))
    return out


def _structure(target: bytes, usize: int):
    """(distinct block ends inside the part, {offset: empty blocks there},
    empty blocks at the very end) from one inflate pass."""
    ends = block_breaks.scan_boundaries(target, usize)
    count = Counter(ends)
    inner = sorted(o for o in count if 0 <= o < usize)
    empties = {o: count[o] - 1 for o in inner if count[o] > 1}
    # An empty block at offset 0 has no data block before it.
    if 0 in count:
        empties[0] = count[0]
    tail = max(count.get(usize, 1) - 1, 0)
    return [o for o in inner if o > 0 or 0 in empties], empties, tail


def _tails(n_empty: int):
    """Flush sequences to try before Z_FINISH, shortest first. Z_FINISH after
    a flush writes one more empty block itself, so a tail of k flushes can
    show up as k or k+1 empty blocks."""
    from itertools import product
    yield ''
    for k in range(1, MAX_TAIL + 1):
        if k > n_empty + 1:
            break
        for t in product('SPFB', repeat=k):
            yield ''.join(t)


def _flushes(mod, co, modes: str) -> bytes:
    return b"".join(co.flush(MODES[m]) for m in modes)


def fit(data: bytes, target: bytes, base: Model, lib=None) -> Optional[Model]:
    """
    The events that make `base`'s parameters reproduce `target`, or None.

    Generalises block_breaks.fit_breaks to every flush kind, zlib-ng and any
    windowBits. Each round resumes from the last confirmed event, compresses
    until the first byte that differs, finds the first block end of the
    original that this framing lacks (a decoder parked at the last confirmed
    event reads our framing), and forces it: Z_BLOCK where the original has no
    empty block, otherwise the flushes that leave the empty blocks it has. The
    flush kind that keeps matching further wins (S and F write the same bytes;
    only what follows tells them apart).
    """
    lib = lib or block_breaks.load_libz()
    if lib is None:
        return None
    usize = len(data)
    try:
        want, empties, tail_empty = _structure(target, usize)
    except Exception as e:
        logging.debug(f"deduce: cannot scan target: {e}")
        return None
    mod = _module(base.engine)
    tv = memoryview(target)
    n = usize
    events: List[Tuple[int, str]] = []

    _, snap = _new(base)
    snap_in = snap_len = 0
    parked = block_breaks._Inflater(lib, usize)
    try:
        for _ in range(len(want) + 2):
            co = snap.copy()
            new = bytearray()
            pos = snap_in
            diverged = False
            while pos < n and not diverged:
                c = co.compress(data[pos:pos + STREAM_CHUNK])
                pos = min(pos + STREAM_CHUNK, n)
                if c:
                    at = snap_len + len(new)
                    diverged = tv[at:at + len(c)] != c
                    new += c
            if not diverged:
                for tail in _tails(tail_empty):
                    c2 = co.copy()
                    t = new + _flushes(mod, c2, tail) + c2.flush(mod.Z_FINISH)
                    if snap_len + len(t) == len(target) and tv[snap_len:] == t:
                        return base.with_events(events + ([(n, tail)] if tail else []))
            finished = False
            if not diverged:
                new += co.flush(mod.Z_FINISH)
                finished = True

            W = [w for w in want if w > snap_in or (w == 0 and not events and snap_in == 0)]
            probe = parked.copy()
            try:
                seen, fed = set(), 0
                while True:
                    try:
                        seen.update(o for o in probe.feed(new[fed:]) if snap_in < o < usize)
                    except Exception:
                        return None
                    fed = len(new)
                    H = sorted(seen)
                    k = 0
                    while (k < len(W) and k < len(H) and W[k] == H[k]
                           and W[k] not in empties):
                        k += 1
                    if k < len(H) or finished:
                        break
                    if pos < n:
                        new += co.compress(data[pos:pos + STREAM_CHUNK])
                        pos = min(pos + STREAM_CHUNK, n)
                    else:
                        new += co.flush(mod.Z_FINISH)
                        finished = True
            finally:
                probe.close()

            if k >= len(W):
                return None              # our framing has a block end the original lacks
            nxt = W[k]
            if k < len(H) and H[k] < nxt:
                return None              # zlib ends a block sooner than the original
            if k < len(H) and H[k] == nxt and nxt not in empties:
                return None              # same framing, different bytes: wrong parameters

            if nxt in empties:
                from itertools import product
                e = empties[nxt]
                options = [''.join(t) for t in product(EMPTY_MODES, repeat=e)] if e <= 3 else []
            else:
                options = ['B']
            prev_modes = events[-1][1] if events else None
            if prev_modes in options:      # producers repeat themselves: try that first
                options.remove(prev_modes)
                options.insert(0, prev_modes)

            best = None
            for modes in options:
                c = snap.copy()
                piece = bytearray()
                for out in _feed(c, data, snap_in, nxt):
                    piece += out
                piece += _flushes(mod, c, modes)
                if tv[snap_len:snap_len + len(piece)] != piece:
                    continue
                if len(options) == 1:
                    best = (0, modes, c, piece)
                    break
                # Lookahead: how far does compression from here keep matching,
                # flushing where the original has its next empty blocks?
                reach = _lookahead(mod, c, data, nxt, target, snap_len + len(piece), empties)
                if best is None or reach > best[0]:
                    best = (reach, modes, c, piece)
            if best is None:
                return None
            _, modes, c, piece = best
            events.append((nxt, modes))
            parked.feed(bytes(piece))
            snap, snap_in, snap_len = c, nxt, snap_len + len(piece)
        return None
    finally:
        parked.close()


LOOKAHEAD_POINTS = 2


def _lookahead(mod, c, data: bytes, start: int, target: bytes, at: int, empties) -> int:
    """Bytes of target[at:] matched by continuing `c` from data offset `start`
    over the next LOOKAHEAD_POINTS flush points of the original (a sync flush
    stands in for whichever flush it was: same bytes up to that point)."""
    from utils.utils import common_prefix
    look = c.copy()
    out = bytearray()
    pos = start
    for o in [o for o in sorted(empties) if o > start][:LOOKAHEAD_POINTS]:
        for piece in _feed(look, data, pos, o):
            out += piece
        out += look.flush(mod.Z_SYNC_FLUSH) * 1
        pos = o
        if target[at:at + len(out)] != out:
            break
    else:
        if pos < len(data) or not out:
            for piece in _feed(look, data, pos, len(data)):
                out += piece
            out += look.flush(mod.Z_FINISH)
    return common_prefix(bytes(out), target[at:at + len(out)])


def _score(data: bytes, target: bytes, model: Model) -> int:
    """How many leading bytes of `target` the model's parameters reproduce,
    stopping at the first block that differs. The end is scored two ways:
    finished (Z_FINISH) and left open (Z_SYNC_FLUSH). A part that fits in one
    block otherwise scores 0 for every producer that flushes before finishing,
    since Z_FINISH sets the final-block bit in that block's very first byte."""
    from utils.utils import common_prefix
    mod, co = _new(model)
    pos = prev = 0

    def pieces():
        nonlocal prev
        for off, modes in model.events:
            if off >= len(data):
                break                      # the end is scored below
            yield from _feed(co, data, prev, off, SCORE_CHUNK)
            for m in modes:
                yield co.flush(MODES[m])
            prev = off
        yield from _feed(co, data, prev, len(data), SCORE_CHUNK)

    for out in pieces():
        if target[pos:pos + len(out)] != out:
            return pos + common_prefix(out, target[pos:pos + len(out)])
        pos += len(out)
    rest = target[pos:]
    other = co.copy()
    fin = co.flush(mod.Z_FINISH)
    if fin == rest:
        return len(target)
    return pos + max(common_prefix(fin, rest), common_prefix(other.flush(mod.Z_SYNC_FLUSH), rest))


@dataclass
class Result:
    model: Optional[Model]          # exact, or None
    closest: Optional[Model]        # best near miss by prefix, when not exact
    tried: int = 0
    nearest: List[Model] = field(default_factory=list)   # residual candidates, best first


# Besides the closest few by prefix, stored blocks: a stream no compressor
# model comes near is often stored data with odd framing.
RESIDUAL_CANDIDATES = 8
STORED_MODELS = (Model('zlib', 0, 8, 15, 0),)


def best_residual(data: bytes, target: bytes, nearest: Sequence[Model]) -> Tuple[Model, bytes]:
    """(model, patch) with the smallest patch; ties go to the earlier model."""
    best = None
    for m in list(nearest) + [m for m in STORED_MODELS if m not in nearest]:
        try:
            patch = make_patch(compress(data, m), target)
        except DeduceUnavailable:
            continue
        if best is None or len(patch) < len(best[1]):
            best = (m, patch)
    return best


# Two-stage search. Stage 1 scores every engine / strategy / level / memLevel
# with a full window (memLevel changes the hash, so a wrong one differs from
# the first block on, as a wrong level does); stage 2 tries the smaller
# windows for the COARSE_KEEP best families. A part whose best stage-1 score
# stays under GIVE_UP bytes was not written by anything here: no stage 2, no
# fits.
COARSE_KEEP = 4
GIVE_UP = 32


def deduce(data: bytes, target: bytes, hints: Sequence[Model] = (),
           fit_candidates: int = FIT_CANDIDATES, exhaustive: bool = False) -> Result:
    """
    The model that reproduces `target` (raw deflate of `data`), or the closest
    ones. Hints (models already found in this document, in the order found)
    go first, then the two-stage search (`exhaustive`: every candidate).
    Deterministic: the same part and hints give the same answer.
    """
    if not target:
        return Result(None, None, 0)
    lib = block_breaks.load_libz()
    # Score every candidate with the flushes the stream itself shows: without
    # them a stream that flushes every few KB differs from every candidate
    # within its first block. Sync and full flushes write the same bytes at
    # the flush; only what follows differs (a full flush forgets the window),
    # so both are scored.
    guesses: List[Tuple[Tuple[int, str], ...]] = [()]
    if lib is not None:
        try:
            _, empties, _ = _structure(target, len(data))
            pts = sorted((o, e) for o, e in empties.items() if e <= 3)
            if pts:
                guesses = [tuple((o, m * e) for o, e in pts) for m in 'SF']
        except Exception:
            pass

    grid = candidates(len(data))
    rank = {m: i for i, m in enumerate(grid)}
    scored: Dict[Model, Tuple] = {}
    tried = 0

    def score(m: Model, order: int):
        """Exact Result, or None after recording the score."""
        nonlocal tried
        bare = m.params()
        if bare in scored:
            return None
        tried += 1
        got, guess = -1, ()
        for g in guesses:
            try:
                sc = _score(data, target, bare.with_events(g))
            except Exception:
                continue
            if sc == len(target):
                return Result(bare.with_events(g), None, tried)
            if sc > got:
                got, guess = sc, g
        scored[bare] = (-got, order, bare, guess)
        return None

    # Hints: scored and fitted first (a producer uses one compressor per package).
    for n, h in enumerate(hints):
        r = score(h, -len(hints) + n)
        if r:
            return r
        if lib is not None:
            fitted = fit(data, target, h.params(), lib)
            if fitted is not None:
                return Result(fitted, None, tried)

    if exhaustive:
        stage1 = grid
    else:
        stage1 = [m for m in grid if m.wbits == 15]
    for m in stage1:
        r = score(m, rank[m])
        if r:
            return r
    best = max((-t[0] for t in scored.values()), default=0)
    if not exhaustive and best >= GIVE_UP:
        families = []
        for t in sorted(scored.values(), key=lambda t: t[:2]):
            fam = (t[2].engine, t[2].level, t[2].memlevel, t[2].strategy)
            if fam not in families:
                families.append(fam)
            if len(families) >= COARSE_KEEP:
                break
        for m in grid:
            if (m.engine, m.level, m.memlevel, m.strategy) in families:
                r = score(m, rank[m])
                if r:
                    return r

    ranked = sorted(scored.values(), key=lambda t: t[:2])
    closest = ranked[0][2].with_events(ranked[0][3]) if ranked else None
    # Many parameter sets compress a part identically (small parts above all):
    # one representative per distinct output, the first in order.
    distinct, outs = [], set()
    for t in ranked:
        if len(distinct) >= max(fit_candidates, RESIDUAL_CANDIDATES):
            break
        mm = t[2].with_events(t[3])
        h = hash(compress(data, mm))
        if h not in outs:
            outs.add(h)
            distinct.append((-t[0], t[2], mm))
    if lib is not None and (exhaustive or best >= GIVE_UP):
        for got, bare, _ in distinct[:fit_candidates]:
            if got == 0:
                break
            tried += 1
            fitted = fit(data, target, bare, lib)
            if fitted is not None:
                return Result(fitted, None, tried)
    return Result(None, closest, tried, [mm for _, _, mm in distinct[:RESIDUAL_CANDIDATES]])


# --- residual ------------------------------------------------------------------------
#
# A patch turns what a model produces into the original stream. Binary, small:
#   b"ZR1" then ops, each a varint tag:
#     tag = 2n     copy n bytes from the model's output
#     tag = 2n+1   then a varint m: skip n bytes of the model's output and insert
#                  the next m bytes of the patch

PATCH_MAGIC = b"ZR1"
_SAME_RUN = 8          # equal bytes shorter than this between two changes are folded in


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(buf: bytes, i: int) -> Tuple[int, int]:
    n = shift = 0
    while True:
        if i >= len(buf):
            raise ValueError("truncated residual")
        b = buf[i]
        i += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return n, i


def make_patch(have: bytes, want: bytes) -> bytes:
    """A patch from `have` (a model's output) to `want` (the original stream)."""
    from utils.utils import common_prefix
    p = common_prefix(have, want)
    s = 0
    lim = min(len(have), len(want)) - p
    while s < lim and have[-1 - s] == want[-1 - s]:
        s += 1
    ops = bytearray(PATCH_MAGIC)
    if p:
        ops += _varint(2 * p)
    mid_have, mid_want = have[p:len(have) - s], want[p:len(want) - s]
    if len(mid_have) == len(mid_want):
        # Same length: keep only the bytes that differ (padding bits, a flag...).
        i, n = 0, len(mid_want)
        while i < n:
            j = i
            while j < n and mid_have[j] == mid_want[j]:
                j += 1
            if j > i:
                ops += _varint(2 * (j - i))
            if j >= n:
                break
            k = j
            same = 0
            while k < n and same < _SAME_RUN:
                same = same + 1 if mid_have[k] == mid_want[k] else 0
                k += 1
            k -= same
            ops += _varint(2 * (k - j) + 1) + _varint(k - j) + mid_want[j:k]
            i = k
    elif mid_have or mid_want:
        ops += _varint(2 * len(mid_have) + 1) + _varint(len(mid_want)) + mid_want
    if s:
        ops += _varint(2 * s)
    return bytes(ops)


def apply_patch(have: bytes, patch: bytes) -> bytes:
    if not patch.startswith(PATCH_MAGIC):
        raise ValueError("not a zippy residual")
    out = bytearray()
    i, src = len(PATCH_MAGIC), 0
    while i < len(patch):
        tag, i = _read_varint(patch, i)
        n = tag >> 1
        if tag & 1:
            m, i = _read_varint(patch, i)
            if i + m > len(patch) or src + n > len(have):
                raise ValueError("residual runs past its data")
            out += patch[i:i + m]
            i += m
            src += n
        else:
            if src + n > len(have):
                raise ValueError("residual copies past the model's output")
            out += have[src:src + n]
            src += n
    if src != len(have):
        raise ValueError("residual does not use the whole model output")
    return bytes(out)


# Inputs up to this size are diffed with difflib (it finds insertions and
# moves); larger ones with make_patch (prefix, suffix, same-length runs).
DIFF_LIMIT = 1 << 18


def diff_patch(have: bytes, want: bytes) -> bytes:
    """A patch in make_patch's format, from a real diff when both are small:
    zip headers differ by inserted records and shifted offsets, which
    make_patch would turn into one big replacement."""
    if have == want:
        return PATCH_MAGIC + (_varint(2 * len(have)) if have else b"")
    if len(have) + len(want) > DIFF_LIMIT:
        return make_patch(have, want)
    import difflib
    sm = difflib.SequenceMatcher(None, have, want, autojunk=False)
    ops = bytearray(PATCH_MAGIC)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            ops += _varint(2 * (i2 - i1))
        else:
            ops += _varint(2 * (i2 - i1) + 1) + _varint(j2 - j1) + want[j1:j2]
    patch = bytes(ops)
    alt = make_patch(have, want)
    return alt if len(alt) < len(patch) else patch
