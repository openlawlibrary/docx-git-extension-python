#!/usr/bin/env python3
"""
zip_layout.py - the one place that lays out a zip archive from a pointer.

Smudge writes documents with it. Clean runs the same code on the original
document - with the original compressed bytes standing in for the ones smudge
will produce - and compares the result with the original byte for byte. That
check costs one pass over the bytes, no compression. Whatever the pointer's
fields cannot express - bytes before, between or after the entries, zip64
records, local and central headers that disagree, wrong sizes or CRCs - is
recorded as a LAYOUT PATCH (.zippy/layout, `ARCHIVE layout=1`): the bytes
outside the entries' data where the original differs from what this writer
lays out, as patches against the writer's own bytes. Smudge writes the
archive, then applies it.

Paths in the parts tree that are git-zippy's own, never a document's:

    .zippy/residual/<entry name>  the patch from an entry's deduced model to
                              its original stream (ENTRY residual=1)
    .zippy/raw/<entry name>   original compressed bytes (ENTRY raw=1; read,
                              no longer written)
    .zippy/part/<n>[.ext]     the plain part of entry n (archive order, from 0)
                              when its name cannot be a path in the tree:
                              unsafe, a duplicate, ours, or a folder of
                              another part (ENTRY part=<n>)
    .zippy/opaque/<n>         the stored bytes of entry n when they cannot be
                              unpacked at all: encrypted, an unknown method,
                              a damaged stream (ENTRY opaque=1)
    .zippy/layout             the layout patch (ARCHIVE layout=1)
    .zippy/original           the whole document, for PROFILE original
"""

from __future__ import annotations

import io
import struct
from typing import Callable, Dict, List, Tuple

SIG_LFH, SIG_CFH, SIG_EOCD, SIG_DD = 0x04034B50, 0x02014B50, 0x06054B50, 0x08074B50
METHOD_STORE, METHOD_DEFLATE = 0, 8

RESERVED = ".zippy"
RAW_DIR = ".zippy/raw"
RESIDUAL_DIR = ".zippy/residual"
PART_DIR = ".zippy/part"
OPAQUE_DIR = ".zippy/opaque"
LAYOUT = ".zippy/layout"


def part_path(n: int, name: str) -> str:
    """Where entry n's plain part is kept when its name cannot be used. The
    extension stays (when it is short and plain), so LFS and diff tools still
    know the type."""
    leaf = name.rstrip("/").rsplit("/", 1)[-1]
    ext = leaf.rsplit(".", 1)[-1] if "." in leaf else ""
    ok = ext and len(ext) <= 8 and ext.isascii() and ext.isalnum()
    return f"{PART_DIR}/{n}.{ext.lower()}" if ok else f"{PART_DIR}/{n}"


def entry_path(n: int, ent: Dict) -> str:
    """The parts-tree path of entry n's plain bytes."""
    return part_path(n, ent['name']) if ent['policy'].get('part') is not None else ent['name']


def residual_path(n: int, ent: Dict) -> str:
    if ent['policy'].get('part') is not None:
        return f"{RESIDUAL_DIR}/{PART_DIR}/{n}"
    return f"{RESIDUAL_DIR}/{ent['name']}"


def opaque_path(n: int) -> str:
    return f"{OPAQUE_DIR}/{n}"
ORIGINAL = ".zippy/original"

# What a directory entry holds: nothing when stored, the 2-byte empty deflate
# stream when "deflated". Anything else in a directory entry fails the check.
EMPTY_DEFLATE = b"\x03\x00"


def dir_data(method: int) -> bytes:
    return EMPTY_DEFLATE if method == METHOD_DEFLATE else b""


# part(entry) -> (compressed bytes as written, crc32 of the plain part, plain size)
PartFn = Callable[[Dict], Tuple[bytes, int, int]]


def write_archive(entries: List[Dict], part: PartFn, archive_comment: bytes = b"",
                  regions: list = None) -> bytes:
    """The archive. `regions`, when given, receives (offset, length) of each
    entry's data in the output, in entry order (for the layout patch)."""
    out = io.BytesIO()
    cd_records: List[bytes] = []
    for ent in entries:
        name_raw, lfh, cd, pol = ent['name_raw'], ent['lfh'], ent['cd'], ent['policy']
        lfh_off = out.tell()
        comp, crc32, usize = part(ent)
        csize = len(comp)
        if csize >= 0xFFFFFFFF or usize >= 0xFFFFFFFF or lfh_off >= 0xFFFFFFFF:
            raise ValueError('zip64 is not supported (an entry or offset exceeds 4 GiB)')
        use_dd = bool(pol.get('use_data_descriptor'))
        out.write(struct.pack('<IHHHHHIIIHH', SIG_LFH, lfh['version_needed'], lfh['flags'],
                              lfh['method'], lfh['dos_time'], lfh['dos_date'],
                              0 if use_dd else crc32, 0 if use_dd else csize,
                              0 if use_dd else usize, len(name_raw), len(lfh['extra_lfh'])))
        out.write(name_raw)
        out.write(lfh['extra_lfh'])
        if regions is not None:
            regions.append((out.tell(), len(comp)))
        out.write(comp)
        if use_dd:
            if pol.get('dd_has_signature'):
                out.write(struct.pack('<I', SIG_DD))
            out.write(struct.pack('<III', crc32, csize, usize))
        cd_records.append(struct.pack(
            '<IHHHHHHIIIHHHHHII', SIG_CFH, cd['version_made_by'], cd['version_needed'],
            lfh['flags'], lfh['method'], cd['dos_time'], cd['dos_date'], crc32, csize, usize,
            len(name_raw), len(cd['extra_cd']), len(cd['comment']), 0, cd['internal_attr'],
            cd['external_attr'], lfh_off) + name_raw + cd['extra_cd'] + cd['comment'])
    cd_start = out.tell()
    for rec in cd_records:
        out.write(rec)
    cd_size = out.tell() - cd_start
    if cd_start >= 0xFFFFFFFF or len(cd_records) >= 0xFFFF:
        raise ValueError('zip64 is not supported (too many entries or too large)')
    out.write(struct.pack('<IHHHHIIH', SIG_EOCD, 0, 0, len(cd_records), len(cd_records),
                          cd_size, cd_start, len(archive_comment)))
    out.write(archive_comment)
    return out.getvalue()


# Path components git's fsck rejects (or checks the content of), in any case,
# and with the spellings Windows and macOS treat as the same name. GitHub runs
# fsck on every push, so one such part name would stop the whole push.
GIT_NAMES = {".git", "git~1", ".gitmodules", "gitmo~1"}
# Characters HFS+ ignores in names (zero-width and direction marks).
_HFS_IGNORED = dict.fromkeys(list(range(0x200C, 0x2010)) + list(range(0x202A, 0x202F))
                             + list(range(0x206A, 0x2070)) + [0xFEFF])


def _git_name(component: str) -> bool:
    return component.translate(_HFS_IGNORED).lower().rstrip(" .") in GIT_NAMES


def safe_name(name: str) -> bool:
    """A name that can be a path in the parts tree, and is not one of ours."""
    if not name or name.startswith("/") or "\\" in name or ":" in name or "\0" in name:
        return False
    parts = name.rstrip("/").split("/")
    if any(p in ("", ".", "..") or _git_name(p) for p in parts):
        return False
    return parts[0] != RESERVED


# --- layout patch ----------------------------------------------------------------
#
#   b"ZL1", then one item per stretch of the original, in file order:
#     0, varint len, patch     bytes outside any entry's data: a deduce patch
#                              against the writer's bytes before that entry
#                              (or, for the last stretch, after the last one)
#     1, varint n              entry n's data, as the writer wrote it
#     2, varint n, varint len, patch
#                              entry n's data, patched (a directory entry
#                              holding something other than the usual)
#     3                        bytes outside any entry's data, the same as
#                              the writer's (the usual case)
#   and finally the stretch after the last entry's data (0, len, patch).

LAYOUT_MAGIC = b"ZL1"


def _gaps(regions, total: int, order):
    """{entry: (start, end)} of the bytes before each entry's data, in `order`,
    and the tail after the last."""
    gaps, prev = {}, 0
    for n in order:
        off, ln = regions[n]
        gaps[n] = (prev, off)
        prev = off + ln
    return gaps, (prev, total)


def make_layout(original: bytes, orig_regions, written: bytes, w_regions) -> bytes:
    """The patch that turns `written` into `original`. ValueError when the
    original's entries overlap or share data (then nothing can describe it)."""
    import deduce
    from deduce import _varint
    order = sorted(range(len(orig_regions)), key=lambda n: (orig_regions[n][0], n))
    prev_end = 0
    for n in order:
        off, ln = orig_regions[n]
        if off < prev_end or off + ln > len(original):
            raise ValueError("entries overlap or run past the end")
        prev_end = off + ln
    o_gaps, o_tail = _gaps(orig_regions, len(original), order)
    w_order = range(len(w_regions))
    w_gaps, w_tail = _gaps(w_regions, len(written), w_order)
    out = bytearray(LAYOUT_MAGIC)

    def gap(o, w):
        if original[o[0]:o[1]] == written[w[0]:w[1]]:
            return b"\3"
        p = deduce.diff_patch(written[w[0]:w[1]], original[o[0]:o[1]])
        return b"\0" + _varint(len(p)) + p

    for n in order:
        out += gap(o_gaps[n], w_gaps[n])
        (oo, ol), (wo, wl) = orig_regions[n], w_regions[n]
        if original[oo:oo + ol] == written[wo:wo + wl]:
            out += b"\1" + _varint(n)
        else:
            p = deduce.diff_patch(written[wo:wo + wl], original[oo:oo + ol])
            out += b"\2" + _varint(n) + _varint(len(p)) + p
    out += gap(o_tail, w_tail)
    return bytes(out)


def apply_layout(written: bytes, w_regions, patch: bytes) -> bytes:
    import deduce
    from deduce import _read_varint
    if not patch.startswith(LAYOUT_MAGIC):
        raise ValueError("not a zippy layout patch")
    w_gaps, w_tail = _gaps(w_regions, len(written), range(len(w_regions)))
    out = bytearray()
    i = len(LAYOUT_MAGIC)
    pending_gap = None
    while i < len(patch):
        kind = patch[i]
        i += 1
        if kind == 0:
            ln, i = _read_varint(patch, i)
            pending_gap = patch[i:i + ln]
            i += ln
            continue
        if kind == 3:
            pending_gap = b""
            continue
        n, i = _read_varint(patch, i)
        if n >= len(w_regions) or pending_gap is None:
            raise ValueError("bad layout patch")
        g = w_gaps[n]
        out += (deduce.apply_patch(written[g[0]:g[1]], pending_gap) if pending_gap
                else written[g[0]:g[1]])
        pending_gap = None
        wo, wl = w_regions[n]
        if kind == 1:
            out += written[wo:wo + wl]
        elif kind == 2:
            ln, i = _read_varint(patch, i)
            out += deduce.apply_patch(written[wo:wo + wl], patch[i:i + ln])
            i += ln
        else:
            raise ValueError("bad layout patch")
    if pending_gap is None:
        raise ValueError("layout patch without its tail")
    out += (deduce.apply_patch(written[w_tail[0]:w_tail[1]], pending_gap) if pending_gap
            else written[w_tail[0]:w_tail[1]])
    return bytes(out)
