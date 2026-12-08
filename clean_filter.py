#!/usr/bin/env python3
"""
Clean filter: store a document as a git tree of its unpacked parts, and hand
git a small text pointer in its place.

The pointer format (VERSION, TREE, HASH, PROFILE, DEFAULTS, ENTRY lines) is
defined and documented in pointer_format.py, which the smudge filter reads with
the same code. TREE is authoritative: smudge resolves that oid directly and
never looks up a ref, because a ref holds whichever version is newest.

There is deliberately no refname in the pointer. It would only restate what the
ref naming already derives from the file's own path, and two sources for one
fact is how they drift apart.

Notes:
- ZIP64 is read (sizes and offsets from the zip64 extra field and the zip64
  end records); the writer lays out 32-bit records and the layout patch adds
  the zip64 ones back.
- Entry names are kept as stored bytes; for paths in the parts tree they are
  decoded using GPF_UTF8 or CP437.
- Everything happens in memory: the document is unpacked into {name: bytes}
  and the parts tree is written from that, without a scratch folder.
"""

from __future__ import annotations
from pathlib import Path
import os
import struct
import sys
from typing import Dict, List, Optional, Tuple
import pygit2
import logging
import zlib
import block_breaks
import compression_profiles
import deduce
import lfs_parts
import other_methods
import pointer_format
import preflate_fallback
import zippy_setup
import zip_layout
from zip_layout import (SIG_LFH, SIG_CFH, SIG_EOCD, SIG_DD, METHOD_STORE, METHOD_DEFLATE)
from utils.utils import (read_u16, read_u32, calculate_sha256, common_prefix, repo_from_cwd,
                         configure_logging)

GPF_ENCRYPTED       = 0x0001
GPF_DATA_DESCRIPTOR = 0x0008
GPF_UTF8            = 0x0800

# The same record layouts zip_layout.write_archive packs.
_CFH = struct.Struct('<IHHHHHHIIIHHHHHII')     # central directory file header
_LFH = struct.Struct('<IHHHHHIIIHH')           # local file header

configure_logging("clean")      # zippy_clean.log, warnings only unless ZIPPY_LOG is set

SIG_EOCD64, SIG_EOCD64_LOC = 0x06064B50, 0x07064B50
U32_MAX, U16_MAX = 0xFFFFFFFF, 0xFFFF


def read_eocd(buf: bytes) -> Tuple[int, int, bytes]:
    """(central directory offset, its size, the zip's own comment); see locate()."""
    cd_off, cd_size, comment, _ = locate(buf)
    return cd_off, cd_size, comment


def locate(buf: bytes) -> Tuple[int, int, bytes, int]:
    """(central directory offset, its size, the zip's own comment, base), from
    the EOCD (End Of Central Directory) record, found by scanning backwards;
    for zip64, from the zip64 end record its locator points at. `base` is
    what every recorded offset is off by when bytes were put in front of an
    archive without fixing its offsets (a prepended self-extractor stub), as
    unzip works it out: the central directory ends where the end record
    starts. The returned directory offset already includes it."""
    start = len(buf) - min(len(buf), 65557)
    for i in range(len(buf) - 22, start - 1, -1):
        if read_u32(buf, i) == SIG_EOCD and i + 22 + read_u16(buf, i + 20) <= len(buf):
            cd_off, cd_size = read_u32(buf, i + 16), read_u32(buf, i + 12)
            comment = buf[i + 22:i + 22 + read_u16(buf, i + 20)]
            if (cd_off == U32_MAX or cd_size == U32_MAX or read_u16(buf, i + 10) == U16_MAX) \
                    and i >= 20 and read_u32(buf, i - 20) == SIG_EOCD64_LOC:
                e64 = struct.unpack_from('<Q', buf, i - 12)[0]
                if e64 + 56 <= len(buf) and read_u32(buf, e64) == SIG_EOCD64:
                    cd_size, cd_off = struct.unpack_from('<QQ', buf, e64 + 40)
                    return cd_off, cd_size, comment, 0
            base = i - cd_size - cd_off
            if (base > 0 and (cd_off + 4 > len(buf) or read_u32(buf, cd_off) != SIG_CFH)
                    and read_u32(buf, cd_off + base) == SIG_CFH):
                return cd_off + base, cd_size, comment, base
            return cd_off, cd_size, comment, 0
    raise ValueError('EOCD not found')


def _zip64_values(extra: bytes, usize: int, csize: int, off: int):
    """Sizes and offset from the zip64 extra field (id 1) where the 32-bit
    field holds 0xFFFFFFFF, in the order the spec lists them."""
    p = 0
    while p + 4 <= len(extra):
        hid, hlen = struct.unpack_from('<HH', extra, p)
        body = extra[p + 4:p + 4 + hlen]
        if hid == 1:
            q = 0
            vals = []
            for v in (usize, csize, off):
                if v == U32_MAX and q + 8 <= len(body):
                    vals.append(struct.unpack_from('<Q', body, q)[0])
                    q += 8
                else:
                    vals.append(v)
            return tuple(vals)
        p += 4 + hlen
    return usize, csize, off


def _decode_name(raw: bytes, gpf: int) -> str:
    try:
        return raw.decode('utf-8') if (gpf & GPF_UTF8) else raw.decode('cp437')
    except UnicodeDecodeError:
        return raw.decode('utf-8', 'replace')


def read_entries(buf: bytes, cd_off: int, cd_size: int, base: int = 0) -> List[Dict]:
    """
    One item per zip entry, in central directory order: `entry` is what the
    pointer records (the structure pointer_format writes and smudge rebuilds
    from), `comp` the entry's bytes as stored.
    """
    items: List[Dict] = []
    p, end = cd_off, cd_off + cd_size
    while p < end:
        (sig, made, cd_ver, _gpf, _method, cd_time, cd_date, crc, csize, usize, nlen, xlen,
         clen, _disk, iattr, eattr, lfh_off) = _CFH.unpack_from(buf, p)
        if sig != SIG_CFH:
            raise ValueError(f'Invalid CFH signature at 0x{p:X}')
        p += _CFH.size
        name_raw = buf[p:p + nlen]
        extra_cd = buf[p + nlen:p + nlen + xlen]
        comment = buf[p + nlen + xlen:p + nlen + xlen + clen]
        p += nlen + xlen + clen
        usize, csize, lfh_off = _zip64_values(extra_cd, usize, csize, lfh_off)
        lfh_off += base

        (lsig, ver, gpf, method, dtime, ddate, _lcrc, lcsize, _lusize, lnlen,
         lxlen) = _LFH.unpack_from(buf, lfh_off)
        if lsig != SIG_LFH:
            raise ValueError(f'Invalid LFH signature at 0x{lfh_off:X}')
        extra_lfh = buf[lfh_off + 30 + lnlen:lfh_off + 30 + lnlen + lxlen]
        data_off = lfh_off + 30 + lnlen + lxlen
        comp_len = csize if lcsize in (0, U32_MAX) else lcsize
        use_dd = bool(gpf & GPF_DATA_DESCRIPTOR)
        dd_has_sig = (use_dd and data_off + comp_len + 4 <= len(buf)
                      and read_u32(buf, data_off + comp_len) == SIG_DD)
        name = _decode_name(name_raw, gpf)
        is_dir = name_raw.endswith(b'/')
        entry = {
            'name': name,
            'name_raw': name_raw,
            'is_dir': is_dir,
            'lfh': {'version_needed': ver, 'flags': gpf, 'method': method,
                    'dos_time': dtime, 'dos_date': ddate, 'extra_lfh': extra_lfh},
            'cd': {'version_made_by': made, 'version_needed': cd_ver,
                   'dos_time': cd_time, 'dos_date': cd_date,
                   'internal_attr': iattr, 'external_attr': eattr,
                   'extra_cd': extra_cd, 'comment': comment},
            'policy': {'use_data_descriptor': use_dd, 'dd_has_signature': bool(dd_has_sig),
                       'flush_offsets': (), 'break_kind': compression_profiles.BREAK_NONE,
                       'preflate': None},
        }
        if data_off + comp_len > len(buf):
            raise ValueError(f'entry {name!r} runs past the end of the file')
        items.append({'name': name, 'entry': entry, 'method': method, 'is_dir': is_dir,
                      'comp': buf[data_off:data_off + comp_len], 'usize': usize, 'crc': crc,
                      'region': (data_off, comp_len), 'flags': gpf})
    return items


def unpack(items: List[Dict]) -> None:
    """
    The plain bytes of every file entry, kept on each item as 'data'. An entry
    that cannot be unpacked - encrypted, an unknown method, a damaged stream -
    is marked 'opaque' (with the reason) and keeps only its stored bytes. A
    size or CRC in the headers that does not match the data is not an error:
    the layout patch records the header as it is.
    """
    for it in items:
        it['opaque'] = None
        it['data'] = None
        if it['is_dir']:
            continue
        comp, method = it['comp'], it['method']
        try:
            if it['flags'] & GPF_ENCRYPTED:
                raise ValueError("it is encrypted")
            if method == METHOD_STORE:
                data = comp
            elif method == METHOD_DEFLATE:
                if comp:
                    d = zlib.decompressobj(-15)
                    data = d.decompress(comp) + d.flush()
                    if not d.eof:
                        raise ValueError("its deflate stream is cut short")
                else:
                    data = b''
            elif method in other_methods.METHODS:
                data = other_methods.decompress(method, comp, it['flags'])
            else:
                raise ValueError(f"it uses compression method {method}")
        except Exception as e:
            it['opaque'] = str(e) or type(e).__name__
            continue
        it['data'] = data


def is_deflated(it: Dict) -> bool:
    """A deflated file entry whose plain bytes are known."""
    return it['method'] == METHOD_DEFLATE and not it['is_dir'] and not it['opaque']


def assign_paths(items: List[Dict]) -> Dict[str, bytes]:
    """
    Where each entry's plain bytes go in the parts tree ({path: bytes}): its
    own name, or .zippy/part/<n> (ENTRY part=<n>) when the name cannot be a
    path there - unsafe, one of ours, a duplicate of an earlier entry, or
    the name of a folder another entry needs. Sets it['path'] and it['part'].
    """
    folders = set()
    for it in items:
        bits = it['name'].rstrip('/').split('/')
        for k in range(1, len(bits) if not it['is_dir'] else len(bits) + 1):
            folders.add('/'.join(bits[:k]))
    parts, taken = {}, set()
    for n, it in enumerate(items):
        it['part'], it['path'] = None, None
        if it['is_dir'] or it['opaque']:
            continue
        name = it['name']
        if not zip_layout.safe_name(name) or name in taken or name in folders:
            it['part'] = n
            it['path'] = zip_layout.part_path(n, name)
        else:
            it['path'] = name
            taken.add(name)
        parts[it['path']] = it['data']
    return parts


def stream_shape(comp: bytes, empty: bool, flushes) -> str:
    """'plain' (no empty block), 'tail' (one, at the very end) or 'flushes'."""
    if not empty:
        return 'plain'
    if not flushes and comp.endswith(compression_profiles.SYNC_TAIL):
        return 'tail'
    return 'flushes'


def _fit_entry(raw: bytes, comp: bytes, usize: int, flushes, profile, can_scan: bool,
               allow_fit: bool = True):
    """(break kind, offsets) with which `profile` reproduces `comp`, or None."""
    if profile['kind'] == 'msword':
        kind = compression_profiles.BREAK_FULL if flushes else compression_profiles.BREAK_NONE
        if compression_profiles.entry_matches(raw, comp, profile, kind, flushes):
            return kind, tuple(flushes)
        return None
    if compression_profiles.entry_matches(raw, comp, profile):
        return compression_profiles.BREAK_NONE, ()
    if not (allow_fit and compression_profiles.fittable(profile)
            and can_scan and block_breaks.supports_z_block()):
        return None
    offs = block_breaks.fit_breaks(raw, comp, usize, profile['level'],
                                   profile['memlevel'], profile.get('strategy', 0))
    return None if offs is None else (compression_profiles.BREAK_BLOCK, tuple(offs))


# Per-entry search (mixed documents): how many block-break fits to attempt for
# an entry no profile reproduces as it is. Fitting is the expensive step.
FIT_ATTEMPTS = 3


def _choose_profile(items: List[Dict]):
    """
    Pick, for every deflated entry, the profile that reproduces it and the
    breaks it needs. Returns (default profile name or None, {item index:
    (profile name, break kind, offsets)}). Entries missing from the dict are
    reproduced by no profile: the fallback (preflate) takes them, or raw.

    The default is what the pointer's PROFILE line names; entries with another
    profile carry profile= on their ENTRY line.

    1. One profile for the whole document, as producers normally use one:
       msword when every part ends in or contains a flush, otherwise the
       plain profiles ranked by how much of the largest entry each
       reproduces; the first that reproduces every entry wins. Trying this
       before going part by part keeps single-producer documents on one
       profile even where a small part would match several, so the pointer is
       the same whatever order the per-part search would take.
    2. Otherwise, per entry, largest first: the profiles already used in this
       document first, then every profile the stream's shape allows; exact
       matches first, then up to FIT_ATTEMPTS block-break fits. The default is
       the profile most entries use, ties going to the one used first.

    Early exit everywhere a wrong answer can be recognised:
      * every comparison against the original streams the compressor's output
        and stops at the first block that differs;
      * a candidate is dropped at the first entry it cannot reproduce, and the
        largest entry is tried first because it tells candidates apart best;
      * empty blocks are read with libz in one pass per entry: Word's flush
        offsets come from that pass, and the stream's shape rules profiles out
        without compressing anything;
      * the break fitter resumes from its last confirmed break and stops each
        round at the first difference.
    """
    deflated = [i for i, it in enumerate(items)
                if is_deflated(it) and it['comp']]
    if not deflated:
        # Nothing is compressed, so every profile rebuilds it; record the first.
        return compression_profiles.PROFILES[0]['name'], {}
    deflated.sort(key=lambda i: -len(items[i]['comp']))     # probe = largest
    raws = {i: items[i]['data'] for i in deflated}
    probe = deflated[0]

    can_scan = block_breaks.is_available()
    flushes: Dict[int, Tuple[int, ...]] = {}
    shape: Dict[int, str] = {}
    for i in deflated:
        empty, flushes[i] = False, ()
        if can_scan:
            try:
                empty, flushes[i] = block_breaks.empty_blocks(items[i]['comp'], items[i]['usize'])
            except Exception as e:
                logging.warning(f"block scan failed for {items[i]['name']}: {e}")
        shape[i] = stream_shape(items[i]['comp'], empty, flushes[i])

    usable = [p for p in compression_profiles.PROFILES if compression_profiles.is_available(p)]

    def ranked(profiles, i):
        """`profiles` by how much of entry i each reproduces before it first differs."""
        scored = []
        for n, p in enumerate(profiles):
            got = block_breaks.matching_prefix(
                compression_profiles.iter_compress_entry(raws[i], p), items[i]['comp'])
            scored.append((-got, n, p))
        return [p for _, _, p in sorted(scored, key=lambda t: t[:2])]

    # 1. one profile for every entry
    shapes = {shape[i] for i in deflated}
    candidates = []
    if 'plain' not in shapes:
        # Word ends every part with a flush: msword first, then the producers
        # that end with a sync flush (only when nothing has flushes inside).
        candidates += [p for p in usable if p['kind'] == 'msword']
        if shapes == {'tail'}:
            candidates += ranked([p for p in usable if p['kind'] != 'msword'
                                  and compression_profiles.accepts(p, 'tail')], probe)
    elif shapes == {'plain'}:
        candidates += ranked([p for p in usable if compression_profiles.accepts(p, 'plain')], probe)
    for profile in candidates:
        assign = {}
        for i in deflated:
            fit = _fit_entry(raws[i], items[i]['comp'], items[i]['usize'], flushes[i],
                             profile, can_scan)
            if fit is None:
                break
            assign[i] = (profile['name'],) + fit
        else:
            logging.info(f"Profile {profile['name']} reproduces every deflated entry")
            return profile['name'], assign
        logging.debug(f"Profile {profile['name']} rejected")

    # 2. per entry
    used: List[Dict] = []
    assign = {}
    for i in deflated:
        allowed = [p for p in usable if compression_profiles.accepts(p, shape[i])]
        order = [p for p in used if p in allowed] + [p for p in allowed if p not in used]
        hit = None
        for p in order:
            fit = _fit_entry(raws[i], items[i]['comp'], items[i]['usize'], flushes[i],
                             p, can_scan, allow_fit=False)
            if fit is not None:
                hit = (p, fit)
                break
        if hit is None and can_scan:
            fits = [p for p in used if p in allowed and compression_profiles.fittable(p)]
            fits += [p for p in ranked([p for p in allowed if compression_profiles.fittable(p)], i)
                     if p not in fits]
            for p in fits[:FIT_ATTEMPTS]:
                fit = _fit_entry(raws[i], items[i]['comp'], items[i]['usize'], flushes[i],
                                 p, can_scan)
                if fit is not None:
                    hit = (p, fit)
                    break
        if hit is None:
            logging.info(f"No profile reproduces {items[i]['name']}")
            continue
        p, fit = hit
        if p not in used:
            used.append(p)
        assign[i] = (p['name'],) + fit
    if not assign:
        logging.warning("No profile reproduces any entry; the pointer records PROFILE fallback")
        return None, {}
    counts = {p['name']: 0 for p in used}
    for name, _, _ in assign.values():
        counts[name] += 1
    default = max(counts, key=lambda n: counts[n])        # first used wins a tie
    logging.info("Profiles per entry: " + ", ".join(f"{n} x{c}" for n, c in counts.items())
                 + f"; {len(deflated) - len(assign)} for the fallback")
    return default, assign


def _preflate_corrections(items: List[Dict], only=None):
    """
    The fallback: preflate-rs corrections for every deflated entry, as
    (fallback tool/version or None, {item index: corrections}, {item index:
    why it has none}). The helper verifies each one by rebuilding the stream,
    so what is recorded does rebuild. Entries without corrections - preflate
    cannot model them, or there is no helper here - get a residual instead.
    """
    deflated = [i for i, it in enumerate(items)
                if is_deflated(it) and it['comp'] and (only is None or i in only)]
    if not deflated:
        return None, {}, {}
    try:
        tool = preflate_fallback.version()
    except preflate_fallback.PreflateUnavailable as e:
        logging.warning(f"fallback unavailable: {e}")
        return None, {}, {i: f"no zippy-preflate helper here ({e})" for i in deflated}
    results = preflate_fallback.split([items[i]['comp'] for i in deflated])
    corrections, failed = {}, {}
    for i, (corr, why) in zip(deflated, results):
        if corr is None:
            failed[i] = f"preflate cannot model it: {why}"
            logging.warning(f"preflate cannot model {items[i]['name']}: {why}")
        else:
            corrections[i] = corr
    logging.info(f"Fallback {tool}: {len(corrections)} of {len(deflated)} deflated entries, "
                 f"{sum(map(len, corrections.values()))} bytes of corrections")
    return tool, corrections, failed


# Set ZIPPY_DEDUCE=0 to skip the compressor search (measurements only: it
# changes the pointers clean writes).
DEDUCE_ENV = "ZIPPY_DEDUCE"


def _deduce_models(items: List[Dict], todo):
    """
    deduce.py for the entries no profile reproduces, largest first; models
    found earlier in the document are tried first on the next ones (producers
    use one compressor for a whole package, and the order depends only on the
    document, so the result stays deterministic). Returns ({item index: exact
    model}, {item index: closest model}).
    """
    found, closest, hints = {}, {}, []
    if os.environ.get(DEDUCE_ENV, "1") == "0":
        return found, closest
    for i in sorted(todo, key=lambda i: (-len(items[i]['comp']), i)):
        r = deduce.deduce(items[i]['data'], items[i]['comp'], hints)
        if r.model is not None:
            found[i] = r.model
            if r.model.params() not in hints:
                hints.append(r.model.params())
            logging.info(f"Deduced {items[i]['name']}: deflate={r.model.params_text()} "
                         f"events={r.model.events_text() or '-'} ({r.tried} tried)")
        else:
            closest[i] = r.nearest
            logging.info(f"No compressor model reproduces {items[i]['name']} ({r.tried} tried)")
    return found, closest


DEFAULT_MODEL = deduce.Model('zlib', 6, 8, 15, 0)


def _residuals(items: List[Dict], todo: Dict[int, str], closest) -> Dict[int, Tuple]:
    """{item index: (model, patch, why)}: the closest model and the patch from
    its output to the original stream, for every entry nothing reproduces."""
    out = {}
    for i, why in todo.items():
        data, comp = items[i]['data'], items[i]['comp']
        if items[i]['method'] in other_methods.METHODS:
            best = None
            for codec in closest.get(i, []):
                patch = deduce.make_patch(other_methods.compress(codec, data), comp)
                if best is None or len(patch) < len(best[1]):
                    best = (codec, patch)
            model, patch = best
            have = other_methods.compress(model, data)
        else:
            model, patch = deduce.best_residual(data, comp, closest.get(i) or [DEFAULT_MODEL])
            have = deduce.compress(data, model)
        if deduce.apply_patch(have, patch) != comp:                          # never unverified
            raise RuntimeError(f"residual for {items[i]['name']} does not rebuild it")
        out[i] = (model, patch, why)
    return out


def _codec_models(items: List[Dict]):
    """bzip2 and LZMA entries: ({item index: exact codec}, {item index: codecs,
    closest first})."""
    found, closest = {}, {}
    for i, it in enumerate(items):
        if it['is_dir'] or it['opaque'] or it['method'] not in other_methods.METHODS:
            continue
        codec, near = other_methods.deduce(it['method'], it['data'], it['comp'])
        if codec:
            found[i] = codec
        else:
            closest[i] = near
    return found, closest


def pointer_entries(items: List[Dict], assign, profile: str, corrections=None,
                    models=None, residual=None, codecs=None) -> List[Dict]:
    """
    The pointer's entry list: each entry with its profile (when not the
    document's `profile`) and breaks, its fallback corrections, or its deduced
    compressor model (and residual flag).
    `assign` is _choose_profile's {item index: (profile name, kind, offsets)}.
    """
    corrections, models, residual = corrections or {}, models or {}, residual or {}
    codecs = codecs or {}
    out = []
    for i, it in enumerate(items):
        name, kind, offs = assign.get(i, (None, compression_profiles.BREAK_NONE, ()))
        e = dict(it['entry'])
        model = models.get(i) or (residual[i][0] if i in residual else None)
        codec = codecs.get(i) or (model if isinstance(model, str) else None)
        if codec:
            model = None
        e['policy'] = dict(e['policy'], flush_offsets=tuple(offs),
                           break_kind=kind if offs else compression_profiles.BREAK_NONE,
                           preflate=corrections.get(i), raw=False,
                           profile=name if name and name != profile else None,
                           deflate=model.params_text() if model else None,
                           events=model.events_text() if model else "",
                           residual=i in residual, codec=codec,
                           part=it.get('part'), opaque=bool(it.get('opaque')))
        logging.debug(
            f"entry {it['name']!r}: method={it['method']} dir={it['is_dir']} "
            f"comp={len(it['comp'])} uncomp={it['usize']} profile={name or '-'} "
            f"breaks={compression_profiles.BREAK_NAMES[kind]}:{offs or '-'}")
        out.append(e)
    return out


def writer_part(entry: Dict, n: int, comp: bytes, data: Optional[bytes]):
    """What smudge's writer is handed for entry n, so clean and smudge lay out
    the same bytes: a directory's usual data; an opaque entry's stored bytes
    with CRC and size 0 (the layout patch has the real ones); otherwise the
    compressed bytes, with CRC and size of the plain part."""
    if entry['is_dir']:
        return zip_layout.dir_data(entry['lfh']['method']), 0, 0
    if data is None:
        return comp, 0, 0
    return comp, zlib.crc32(data) & 0xFFFFFFFF, len(data)


def _layout(buf: bytes, items: List[Dict], comment: bytes) -> Optional[bytes]:
    """
    None when smudge's zip writer, given the original compressed bytes, writes
    exactly `buf`; otherwise the layout patch that turns its output into `buf`
    (verified). No compression - a pass over the bytes, plus a diff of the
    bytes outside the entries' data. ValueError when nothing can describe it.
    """
    by_id = {id(it['entry']): (n, it) for n, it in enumerate(items)}

    def part(entry):
        n, it = by_id[id(entry)]
        return writer_part(it['entry'], n, it['comp'], it['data'])
    regions: list = []
    rebuilt = zip_layout.write_archive([it['entry'] for it in items], part, comment, regions)
    if rebuilt == buf:
        return None
    patch = zip_layout.make_layout(buf, [it['region'] for it in items], rebuilt, regions)
    if zip_layout.apply_layout(rebuilt, regions, patch) != buf:
        raise ValueError("the layout patch does not rebuild it")
    return patch


def plan_document(buf: bytes) -> Dict:
    """
    Unpack `buf` and decide how the document is stored: mode 'pointer'
    (profile, deduced model or fallback, some entries with a residual) or mode 'original'
    (stored whole), with the reason. 'parts' is what goes into the parts tree
    besides git-zippy's own files ({path: bytes}), 'dirs' the directory
    entries, which stay in the tree even when empty.
    """
    def original(reason, parts=None, dirs=()):
        # Parts that could be unpacked stay next to the whole document, for diffs.
        return {'mode': 'original', 'reason': reason, 'parts': parts or {}, 'dirs': list(dirs)}
    try:
        cd_off, cd_size, comment, base = locate(buf)
        items = read_entries(buf, cd_off, cd_size, base)
        unpack(items)
    except Exception as e:
        return original(f"it is not a zip this extension can read ({e})")
    if not items:
        return original("it has no zip entries")
    parts = assign_paths(items)
    dirs = [it['name'].rstrip('/') for it in items
            if it['is_dir'] and zip_layout.safe_name(it['name'])]
    try:
        layout = _layout(buf, items, comment)
    except Exception as e:
        return original(f"its zip layout cannot be described ({e})", parts, dirs)

    profile_name, assign = _choose_profile(items)
    # A deflated entry with no compressed bytes at all is not a deflate stream
    # anything can reproduce: a residual (deleting the model's 2 bytes) says so.
    unexplained = {i: "it has no deflate data" for i, it in enumerate(items)
                   if is_deflated(it) and not it['comp']}
    # Every other deflated entry no profile reproduces: deduce its compressor;
    # what no model reproduces goes to the fallback (preflate); what that
    # cannot model gets the closest model plus a residual. Nothing is stored
    # as its compressed bytes.
    rest = {i for i, it in enumerate(items)
            if is_deflated(it) and it['comp'] and i not in assign}
    fallback, corrections, models, closest = None, {}, {}, {}
    if rest:
        models, closest = _deduce_models(items, rest)
        rest -= set(models)
    if rest:
        fallback, corrections, failed = _preflate_corrections(items, rest)
        unexplained.update(failed)
    # bzip2 and LZMA entries: the same, with their own models.
    codecs, codec_closest = _codec_models(items)
    for i in codec_closest:
        unexplained[i] = "no bzip2/LZMA model reproduces it"
    closest.update(codec_closest)
    residual = _residuals(items, unexplained, closest)
    if profile_name:
        logging.info(f"Recording compression profile: {profile_name}")
    else:
        profile_name = pointer_format.FALLBACK_PROFILE
    return {'mode': 'pointer', 'items': items, 'profile': profile_name, 'assign': assign,
            'fallback': fallback if corrections else None, 'corrections': corrections,
            'models': models, 'residual': residual, 'codecs': codecs, 'layout': layout,
            'comment': comment, 'parts': parts, 'dirs': dirs}


def write_tree(repo, files: Dict[str, bytes], dirs=(), lfs_extensions=frozenset()) -> str:
    """
    Write a git tree from {path: bytes} (plus directories that must exist even
    when empty) and return its oid.

    Parts whose extension is in `lfs_extensions` go to the local LFS store and
    the tree holds their LFS pointer instead; see lfs_parts.py. So does a whole
    document stored at .zippy/original when the document uses LFS at all.
    """
    root: Dict = {}

    def node_for(components):
        node = root
        for c in components:
            node = node.setdefault(c, {})
            if not isinstance(node, dict):
                raise ValueError(f"{'/'.join(components)}: a part and a folder share a name")
        return node

    for d in dirs:
        node_for(d.split("/"))
    for path, data in files.items():
        *folders, leaf = path.split("/")
        node = node_for(folders)
        if isinstance(node.get(leaf), dict):
            raise ValueError(f"{path}: a part and a folder share a name")
        if path == zip_layout.ORIGINAL and lfs_extensions and data:
            node[leaf] = lfs_parts.store(repo, data)
        else:
            node[leaf] = lfs_parts.blob_for_part(repo, leaf, data, lfs_extensions)

    def write(node) -> pygit2.Oid:
        builder = repo.TreeBuilder()
        for name, value in node.items():
            if isinstance(value, dict):
                builder.insert(name, write(value), pygit2.GIT_FILEMODE_TREE)
            else:
                builder.insert(name, repo.create_blob(value), pygit2.GIT_FILEMODE_BLOB)
        return builder.write()

    return str(write(root))


def store_document(repo, buf: bytes, doc_hash: str, lfs_extensions=frozenset(),
                   display: str = "document") -> Tuple[str, str]:
    """
    Store the document's parts as a git tree and return (tree oid, pointer).
    Built completely before anything reaches stdout.
    """
    plan = plan_document(buf)
    files = dict(plan['parts'])
    if plan['mode'] == 'original':
        logging.warning(f"{display}: stored whole: {plan['reason']}")
        sys.stderr.write(f"[zippy] {display}: stored whole, not unpacked for rebuilding, "
                         f"because {plan['reason']}\n")
        files[zip_layout.ORIGINAL] = buf
    else:
        items = plan['items']
        for i, (_, patch, _) in plan['residual'].items():
            files[zip_layout.residual_path(i, {'name': items[i]['name'],
                                               'policy': {'part': items[i]['part']}})] = patch
        opaque = [i for i, it in enumerate(items) if it['opaque']]
        for i in opaque:
            files[zip_layout.opaque_path(i)] = items[i]['comp']
        if opaque:
            logging.warning(f"{display}: {len(opaque)} part(s) kept as stored, they cannot be "
                            f"unpacked: " + "; ".join(sorted({f"{items[i]['name']}: "
                                                              f"{items[i]['opaque']}"
                                                              for i in opaque})))
        if plan['layout']:
            files[zip_layout.LAYOUT] = plan['layout']
        if plan['residual']:
            size = sum(len(p) for _, p, _ in plan['residual'].values())
            comp = sum(len(items[i]['comp']) for i in plan['residual'])
            reasons = sorted(set(w for _, _, w in plan['residual'].values()))
            logging.warning(f"{display}: {len(plan['residual'])} part(s) with a residual "
                            f"({size:,} of {comp:,} compressed bytes): {'; '.join(reasons)}")
    try:
        tree_oid = write_tree(repo, files, plan['dirs'], lfs_extensions)
    except ValueError as e:
        # A part and a folder with the same name: no tree can hold both.
        plan = {'mode': 'original', 'reason': str(e)}
        logging.warning(f"{display}: stored whole: {e}")
        sys.stderr.write(f"[zippy] {display}: stored whole, not unpacked for rebuilding, "
                         f"because {e}\n")
        tree_oid = write_tree(repo, {zip_layout.ORIGINAL: buf}, (), lfs_extensions)

    if plan['mode'] == 'original':
        return tree_oid, pointer_format.write(tree_oid, doc_hash, pointer_format.ORIGINAL_PROFILE, [])
    entries = pointer_entries(plan['items'], plan['assign'], plan['profile'],
                              plan['corrections'], plan['models'], plan['residual'],
                              plan['codecs'])
    logging.info(f"{len(entries)} entries, profile {plan['profile']}, "
                 f"{len(plan['models'])} deduced, {len(plan['corrections'])} with preflate data, "
                 f"{len(plan['residual'])} with a residual")
    return tree_oid, pointer_format.write(tree_oid, doc_hash, plan['profile'], entries,
                                          plan['fallback'], plan['comment'],
                                          layout=plan['layout'] is not None)


# --- fast path: the document did not change ----------------------------------

FULL_CLEAN_ENV = "ZIPPY_FULL_CLEAN"   # set (to anything) to always clean in full
MAX_POINTER_BYTES = 1 << 20           # a pointer is a few KB


def _split_matches(repo, tree, lfs_extensions, prefix: str = "") -> bool:
    """Would write_tree split these parts between git and LFS the same way
    today? Only names and sizes are needed (plus the bytes of blobs small
    enough to be LFS pointers). A part stored in LFS only because its own bytes
    look like an LFS pointer (lfs_parts.blob_for_part) reads as a mismatch:
    the full clean then does the same thing again."""
    for entry in tree:
        path = prefix + entry.name
        if entry.filemode == pygit2.GIT_FILEMODE_TREE:
            if not _split_matches(repo, repo[entry.id], lfs_extensions, path + "/"):
                return False
            continue
        _, size = repo.odb.read_header(entry.id)
        if size == 0:
            continue                                   # empty parts are never LFS
        if path == zip_layout.ORIGINAL:
            want = bool(lfs_extensions)
        else:
            ext = entry.name.rsplit(".", 1)[-1].lower() if "." in entry.name else ""
            want = ext in lfs_extensions
        is_lfs = (size <= lfs_parts.MAX_POINTER_SIZE
                  and lfs_parts.parse_pointer(repo[entry.id].data) is not None)
        if want != is_lfs:
            return False
    return True


def kept_pointer(repo, path: str, doc_hash: str, lfs_extensions) -> Optional[str]:
    """
    The pointer already in the index for `path`, when it describes exactly
    these bytes (HASH), its parts tree is here, and the tree splits the parts
    between git and LFS as the current zippy-lfs setting would; else None.

    Why: git re-runs clean whenever a file's stat data changed, not only its
    content (git status after antivirus, sync clients or a copy of the
    repository touched the files; add -A; stash). The full clean then unpacks
    and fits the whole document again only to write the pointer the index
    already holds. Returning that pointer is safe because HASH is the sha256 of
    the exact bytes and the pointer was verified when it was made; smudge still
    checks the rebuild against HASH. An edited document has a different hash
    and gets the full clean. Side effect: after an upgrade that would choose
    other profiles, unchanged documents keep their pointers (nothing shows as
    modified); ZIPPY_FULL_CLEAN=1 git add --renormalize . re-cleans them.
    """
    if os.environ.get(FULL_CLEAN_ENV):
        return None
    try:
        entry = repo.index[path]                     # stage 0; a conflict has none
        kind, size = repo.odb.read_header(entry.id)
        if kind != pygit2.GIT_OBJECT_BLOB or size > MAX_POINTER_BYTES:
            return None
        data = repo[entry.id].data
        if not pointer_format.is_pointer(data):
            return None
        text = data.decode("utf-8")
        ptr = pointer_format.parse(text)             # refuses an unknown major version
        if ptr.hash != doc_hash:
            return None
        tree = repo.get(ptr.tree)
        if not isinstance(tree, pygit2.Tree) or not _split_matches(repo, tree, lfs_extensions):
            return None
        return text
    except (KeyError, ValueError, UnicodeDecodeError, pygit2.GitError):
        return None                                  # anything odd: the full clean decides


def _is_index_pointer(repo, rel_path: str, data: bytes) -> bool:
    """`data` is byte for byte the stage-0 index blob of `rel_path`."""
    try:
        return repo.index[rel_path].id == pygit2.hash(data)
    except (KeyError, ValueError, pygit2.GitError):
        return False


class CleanRefused(Exception):
    """A document clean will not store; the message is for the user."""


def clean_bytes(repo, path: str, docx_bytes: bytes) -> bytes:
    """
    The pointer for `docx_bytes`, the content of `path` (relative to the
    worktree) that git handed the filter. Raises CleanRefused (or anything
    else) instead of returning a pointer it cannot vouch for. Used by the
    single-file filter below and by the long-running filter (filter_process.py).
    """
    # Everything below is derived from docx_bytes - the content git actually
    # handed us. Reading the path instead would let the tree and the entry table
    # come from different revisions whenever the worktree file is not what is
    # being cleaned (stash, checkout, re-add).
    rel_path = path.replace("\\", "/")
    logging.info(f"Cleaning {rel_path}: {len(docx_bytes)} bytes")
    # An empty file (Windows Explorer's "New > Microsoft Word Document" makes
    # one) is not a zip, so it is stored whole like any other: a 5-line
    # `PROFILE original` pointer to a tree holding an empty .zippy/original.

    if pointer_format.is_pointer(docx_bytes):
        # The worktree holds pointer text rather than a document: a smudge
        # that failed (it writes the pointer instead), or a clone made before
        # zippy was installed. When it is exactly the pointer the index has
        # for this path, nothing changed: give it back, so unrelated git
        # commands that re-check the file (status, add of another file) work.
        # Any other pointer text - edited, copied to a new path, conflicted -
        # would store a pointer to a pointer, so it is refused.
        if _is_index_pointer(repo, rel_path, docx_bytes):
            logging.info(f"{rel_path}: holds the index's pointer text, kept as it is")
            return docx_bytes
        logging.error(f"{path}: worktree file is a pointer, not a document")
        raise CleanRefused(
            f"{path} contains pointer text, not a document, and it is not the"
            f" pointer stored for this path.\nRestore the files that still hold"
            f" their own pointers with:\n      git zippy checkout\n"
            f"or this one alone: rm -f {path} && git checkout -- {path}")

    # Which parts go to LFS is a property of the document's path, set in
    # .gitattributes (zippy-lfs=jpg,jpeg,png). Unset means none.
    lfs_extensions = lfs_parts.extensions_for(repo, rel_path)
    if lfs_extensions:
        logging.info(f"Parts with extensions {sorted(lfs_extensions)} go to LFS")
    docx_hash = calculate_sha256(docx_bytes)
    kept = kept_pointer(repo, rel_path, docx_hash, lfs_extensions)
    if kept is not None:
        logging.info(f"{rel_path}: unchanged (HASH {docx_hash}), kept the pointer in the index")
        return kept.encode("utf-8")
    # Built completely before anything reaches git, so a failure can never
    # leave git holding half a pointer.
    tree_oid, pointer = store_document(repo, docx_bytes, docx_hash, lfs_extensions, path)
    logging.info(f"Wrote pointer for {rel_path}: tree={tree_oid} hash={docx_hash}")
    data = pointer.encode("utf-8")
    NEW_TREES.append((str(pygit2.hash(data)), str(tree_oid)))
    return data


# (pointer blob oid, parts tree oid) written by this process, not recorded yet.
# Nothing else keeps a staged or stashed version from gc (TREE is only text in
# the pointer), so they go to refs/zippy/staged once per git command: by main()
# below, and by the long-running filter when git closes it.
NEW_TREES: List[Tuple[str, str]] = []


def record_new_trees(repo) -> None:
    """Add NEW_TREES to refs/zippy/staged. A failure costs only the protection
    (post-commit records committed trees in refs/zippy/local), never the clean."""
    if not NEW_TREES:
        return
    trees = list(NEW_TREES)
    NEW_TREES.clear()
    try:
        import parts_container
        parts_container.record_staged(repo, trees)
    except Exception as e:
        logging.warning(f"could not record {len(trees)} parts tree(s) in refs/zippy/staged: {e}")


def main():
    logging.info("clean_filter.py started")
    if len(sys.argv) < 2:
        logging.error("No path argument; git passes one via %f in the filter definition.")
        sys.stderr.write("Usage: clean_filter.py <path_to_docx>\n")
        sys.exit(1)
    path = sys.argv[1]
    data = sys.stdin.buffer.read()
    repo = repo_from_cwd()
    # First filter run in this repository: install its hooks and container
    # fetch refspec (once; see zippy_setup.py).
    zippy_setup.ensure_repo(repo.workdir or Path.cwd())
    try:
        pointer = clean_bytes(repo, path, data)
    except CleanRefused as e:
        sys.stderr.write(f"clean_filter.py: {e}\n")
        sys.exit(1)
    record_new_trees(repo)
    sys.stdout.buffer.write(pointer)

if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        # Exit non-zero so git aborts instead of storing the half-written pointer
        # that is already on stdout. Staying silent here is how a document ends
        # up committed as an unreadable pointer.
        logging.exception(f"Unhandled exception: {e}")
        sys.stderr.write(f"clean_filter.py: failed to clean "
                         f"{sys.argv[1] if len(sys.argv) > 1 else '<no path>'}: {e}\n")
        sys.exit(1)