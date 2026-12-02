#!/usr/bin/env python3
"""
other_methods.py - zip entries compressed with bzip2 (method 12) or LZMA (14).

Like deflate parts, they are stored plain and rebuilt from a compressor model
the clean filter deduces; what no model reproduces exactly gets the closest
one plus a residual (deduce.make_patch), never its compressed bytes.

    bzip2-<level>          libbzip2 (Python's bz2), block size level 1-9.
                           Its output depends only on the level, so a stream
                           from libbzip2 - almost every bzip2 writer - matches.
    lzma-<preset>[e]-<hdr> liblzma's raw LZMA1 encoder at that preset (`e` =
                           extreme), with the dictionary size and lc/lp/pb of
                           the entry's own header; <hdr> is that header in hex
                           (2 version bytes, properties size, properties), as
                           the zip spec puts it before the stream. Python's
                           zipfile writes LZMA this way (preset 6).

Model names are part of the pointer format: never change what one produces.
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
from typing import List, Optional, Tuple

METHOD_BZIP2, METHOD_LZMA = 12, 14
METHODS = (METHOD_BZIP2, METHOD_LZMA)
GPF_LZMA_EOS = 0x0002

CODEC_RE = re.compile(r"bzip2-[1-9]|lzma-[0-9]e?-[0-9a-f]{8,64}")


def _lzma_header(comp: bytes) -> Tuple[bytes, dict]:
    """(header bytes, LZMA1 filter options) from an entry's LZMA header."""
    if len(comp) < 4:
        raise ValueError("LZMA entry shorter than its header")
    _ver, psize = struct.unpack_from("<HH", comp, 0)
    if psize != 5 or len(comp) < 4 + psize:
        raise ValueError(f"LZMA properties of {psize} bytes")
    props = comp[4:4 + psize]
    filt = lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)
    return comp[:4 + psize], filt


def decompress(method: int, comp: bytes, flags: int) -> bytes:
    if method == METHOD_BZIP2:
        return bz2.decompress(comp)
    if method == METHOD_LZMA:
        hdr, filt = _lzma_header(comp)
        d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt])
        return d.decompress(comp[len(hdr):])
    raise ValueError(f"compression method {method}")


def compress(codec: str, data: bytes) -> bytes:
    if not CODEC_RE.fullmatch(codec):
        raise ValueError(f"unknown codec {codec!r}")
    if codec.startswith("bzip2-"):
        return bz2.compress(data, int(codec[6:]))
    _, preset, hdr = codec.split("-")
    hdr_b = bytes.fromhex(hdr)
    _, filt = _lzma_header(hdr_b)
    p = int(preset[0]) | (lzma.PRESET_EXTREME if preset.endswith("e") else 0)
    filt = dict(filt, preset=p)
    # The properties fix dictionary size and lc/lp/pb; the preset the rest.
    for k, v in lzma._decode_filter_properties(lzma.FILTER_LZMA1, hdr_b[4:]).items():
        filt[k] = v
    return hdr_b + lzma.compress(data, format=lzma.FORMAT_RAW, filters=[filt])


def candidates(method: int, comp: bytes) -> List[str]:
    """Every model worth trying, most common first."""
    if method == METHOD_BZIP2:
        return [f"bzip2-{l}" for l in (9, 1, 2, 3, 4, 5, 6, 7, 8)]
    if method == METHOD_LZMA:
        hdr, _ = _lzma_header(comp)
        presets = [f"{p}{e}" for e in ("", "e") for p in (6, 0, 1, 2, 3, 4, 5, 7, 8, 9)]
        return [f"lzma-{p}-{hdr.hex()}" for p in presets]
    return []


def deduce(method: int, data: bytes, comp: bytes) -> Tuple[Optional[str], List[str]]:
    """(exact codec or None, all candidates, closest first by shared prefix)."""
    from utils.utils import common_prefix
    scored = []
    for n, c in enumerate(candidates(method, comp)):
        try:
            out = compress(c, data)
        except Exception:
            continue
        if out == comp:
            return c, [c]
        scored.append((-common_prefix(out, comp), n, c))
    scored.sort()
    return None, [c for _, _, c in scored]
