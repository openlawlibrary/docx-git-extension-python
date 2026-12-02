#!/usr/bin/env python3
"""
Smudge filter: turn a pointer back into the original document.

Reads the pointer (pointer_format.py), reads the parts tree it names into
memory, recompresses every entry with the profile the pointer records for it
(the PROFILE line, or the entry's own profile=) and refuses the result unless
its SHA-256 matches the pointer's HASH.
"""
from __future__ import annotations
from pathlib import Path
import sys
import zlib
from typing import Dict, List
import pygit2
import logging
import compression_profiles
import lfs_parts
import parts_container
import pointer_format
import deduce
import other_methods
import preflate_fallback
import zippy_setup
import zip_layout
from utils.utils import calculate_sha256, configure_logging, repo_from_cwd

# Smudge only writes zips (zip_layout.py); reading them is the clean filter's job.
METHOD_STORE = zip_layout.METHOD_STORE
METHOD_DEFLATE = zip_layout.METHOD_DEFLATE

configure_logging("smudge")      # zippy_smudge.log, warnings only unless ZIPPY_LOG is set


def _preflate_streams(parts: Dict[str, bytes], entries: List[Dict]) -> Dict[int, bytes]:
    """Deflate streams rebuilt from fallback corrections, keyed by id(entry)."""
    todo = [(n, e) for n, e in enumerate(entries) if e['policy'].get('preflate') is not None
            and e['lfh']['method'] == METHOD_DEFLATE and not e['is_dir']]
    if not todo:
        return {}
    pairs = [(_part(parts, zip_layout.entry_path(n, e)), e['policy']['preflate']) for n, e in todo]
    streams = preflate_fallback.recreate(pairs)
    logging.info(f"Fallback rebuilt {len(streams)} deflated entries with preflate")
    return {id(e): s for (_, e), s in zip(todo, streams)}


def _part(parts: Dict[str, bytes], name: str) -> bytes:
    try:
        return parts[name]
    except KeyError:
        raise FileNotFoundError(f"parts tree has no {name}") from None


def build_docx_bytes(parts: Dict[str, bytes], entries: List[Dict], profile: Dict,
                     archive_comment: bytes = b"", layout: bool = False) -> bytes:
    """
    Build the archive in memory from the parts ({path in the parts tree:
    bytes}) and the pointer's entry list (zip_layout.write_archive lays it out).
    Each deflated entry is compressed with its own profile= or else `profile`,
    rebuilt from its preflate corrections (all of a document's in one helper
    call), compressed with its deduced model (deflate=, plus the residual
    patch when residual=1), or - raw=1 - copied from .zippy/raw/.
    """
    rebuilt = _preflate_streams(parts, entries)
    index = {id(e): n for n, e in enumerate(entries)}

    def part(ent):
        name, lfh, pol = ent['name'], ent['lfh'], ent['policy']
        n = index[id(ent)]
        if ent['is_dir']:
            return zip_layout.dir_data(lfh['method']), 0, 0
        if pol.get('opaque'):
            return _part(parts, zip_layout.opaque_path(n)), 0, 0
        raw = _part(parts, zip_layout.entry_path(n, ent))
        crc32 = zlib.crc32(raw) & 0xFFFFFFFF
        if pol.get('codec'):
            comp = other_methods.compress(pol['codec'], raw)
            if pol.get('residual'):
                comp = deduce.apply_patch(comp, _part(parts, zip_layout.residual_path(n, ent)))
        elif lfh['method'] == METHOD_STORE:
            comp = raw
        elif lfh['method'] != METHOD_DEFLATE:
            raise ValueError(f'Unsupported method {lfh["method"]} for {name}')
        elif pol.get('raw'):
            comp = _part(parts, f"{zip_layout.RAW_DIR}/{name}")
        elif pol.get('deflate'):
            comp = deduce.compress(raw, deduce.parse_model(pol['deflate'], pol.get('events') or ''))
            if pol.get('residual'):
                comp = deduce.apply_patch(comp, _part(parts, zip_layout.residual_path(n, ent)))
        elif id(ent) in rebuilt:
            comp = rebuilt[id(ent)]
        else:
            own = profile_for(pol['profile']) if pol.get('profile') else profile
            if own['kind'] == pointer_format.FALLBACK_PROFILE:
                raise ValueError(f"{name}: PROFILE fallback, but the entry has neither "
                                 f"preflate data nor raw=1")
            comp = compression_profiles.compress_entry(
                raw, own, pol.get('break_kind', compression_profiles.BREAK_NONE),
                pol.get('flush_offsets', ()))
        return comp, crc32, len(raw)

    if not layout:
        return zip_layout.write_archive(entries, part, archive_comment)
    regions: list = []
    written = zip_layout.write_archive(entries, part, archive_comment, regions)
    return zip_layout.apply_layout(written, regions, _part(parts, zip_layout.LAYOUT))


def read_parts(repo, tree: pygit2.Tree) -> Dict[str, bytes]:
    """
    Every file of a parts tree, {path: bytes}, in memory.

    A blob that is an LFS pointer is a part kept in LFS (see lfs_parts.py).
    Those are collected while walking and resolved together at the end, so
    that the ones missing locally are fetched in one parallel batch rather than
    one at a time in tree order.
    """
    parts: Dict[str, bytes] = {}
    pending: Dict[tuple, List[str]] = {}

    def walk(t, prefix):
        for entry in t:
            path = prefix + entry.name
            if entry.filemode == pygit2.GIT_FILEMODE_TREE:
                walk(repo[entry.id], path + "/")
                continue
            data = repo.odb.read(entry.id)[1]      # once; repo[oid].read_raw() reads twice
            ptr = lfs_parts.parse_pointer(data)
            if ptr is not None:
                pending.setdefault(ptr, []).append(path)
            else:
                parts[path] = data

    walk(tree, "")
    if pending:
        contents = lfs_parts.resolve_all(repo, {oid: size for oid, size in pending})
        for (oid, _size), paths in pending.items():
            for p in paths:
                parts[p] = contents[oid]
    return parts


def profile_for(profile_name):
    """
    The profile a pointer's PROFILE line, or an entry's profile=, names - no search.

    `fallback` means clean found no profile for any entry: every deflated entry
    then carries preflate data or raw=1, so nothing is compressed with a
    profile. A name this version does not know is an error, not a reason to
    guess: the pointer was written by a newer extension.
    """
    if profile_name in (pointer_format.ORIGINAL_PROFILE, pointer_format.FALLBACK_PROFILE):
        return {"name": profile_name, "kind": profile_name}
    named = compression_profiles.BY_NAME.get(profile_name)
    if named is None:
        raise ValueError(f"pointer names compression profile {profile_name!r}, which this "
                         f"version of the extension does not know; update the extension")
    why = compression_profiles.unavailable_reason(named)
    if why:
        raise RuntimeError(f"pointer needs the {profile_name} profile, but {why}")
    logging.debug(f"Profile {compression_profiles.describe(named)}")
    return named


def recreate_docx(repo, ptr: "pointer_format.Pointer", path: str = "<unknown>"):
    """
    Recreate the original document from the pointer.

    1) Load the parts tree the pointer names, BY OID.
    2) Read it into memory.
    3) Recompress to reproduce the original archive.

    Resolving by oid rather than by ref name is what makes checking out an older
    commit return that commit's document. A ref holds whichever version is
    newest, so resolving by name returns the latest parts for every revision -
    a wrong document, delivered without an error.
    """
    tree_oid, expected_hash = ptr.tree, ptr.hash
    logging.info(f"Creating document from parts tree {tree_oid} "
                 f"(pointer format {pointer_format.format_version(ptr.version)})")
    # Settle the profile first: an unknown or unavailable one fails here,
    # before any parts are read or images downloaded.
    profile_def = profile_for(ptr.profile)
    for name in sorted({e['policy']['profile'] for e in ptr.entries if e['policy'].get('profile')}):
        profile_for(name)                 # unknown or unavailable: fail now
    for model in sorted({e['policy']['deflate'] for e in ptr.entries if e['policy'].get('deflate')}):
        engine = deduce.parse_model(model).engine
        if not deduce.is_available(engine):
            raise RuntimeError(f"pointer needs the deflate model {model}, but zlib-ng is "
                               f"missing here: pip install zlib-ng")
    if ptr.fallback:
        # The corrections only mean something to the preflate-rs that made them.
        have = preflate_fallback.version()           # raises when the helper is missing
        if have != ptr.fallback:
            raise RuntimeError(f"pointer was written with {ptr.fallback} but the zippy-preflate "
                               f"helper here is {have}; build the matching helper")
    if tree_oid not in repo:
        # Typically a `git pull origin <branch>`, which does not fetch the
        # parts container: fetch it now rather than fail the checkout.
        # (libgit2 rescans the pack directory when a lookup misses, so the
        # caller's handle - kept open by the long-running filter - sees the
        # fetched packs too.)
        if parts_container.fetch_for_tree(repo, tree_oid):
            repo = pygit2.Repository(repo.path)
    try:
        obj = repo[tree_oid]
    except (KeyError, ValueError) as e:
        raise LookupError(
            f"parts tree {tree_oid} is not in this repository ({e}), nor in the remote "
            f"parts container. Check 'git zippy env', then 'git fetch'; if that does "
            f"not help, it was never pushed.") from e
    tree = obj.peel(pygit2.Tree)

    parts = read_parts(repo, tree)
    if profile_def["kind"] == pointer_format.ORIGINAL_PROFILE:
        # Stored whole: nothing to rebuild, the hash check still applies.
        docx_bytes = _part(parts, zip_layout.ORIGINAL)
    else:
        docx_bytes = build_docx_bytes(parts, ptr.entries, profile_def,
                                      ptr.archive.get('comment', b''),
                                      bool(ptr.archive.get('layout')))
    sha = calculate_sha256(docx_bytes)
    logging.info(f"Emit profile: {ptr.profile}, sha={sha}")

    # Refuse rather than emit. A rebuild that does not match the committed
    # hash is a different document, and writing it puts bytes on disk that
    # git believes are the committed ones - the worst failure available to a
    # version control tool. Raising here exits non-zero, and git then aborts
    # the checkout leaving no file at all, not a truncated one.
    if expected_hash and sha != expected_hash:
        logging.error(f"Hash mismatch. Expected: {expected_hash}, Got: {sha} (profile={ptr.profile})")
        raise ValueError(
            f"rebuild does not match the committed hash (expected {expected_hash}, "
            f"got {sha}, profile={ptr.profile})")
    # Report the document by the name the user knows it by. The tree oid is
    # in the log for anyone who needs it; on a corpus run a screen of hashes
    # tells you nothing about which file just went past.
    logging.info(f"Smudged {path}: profile={ptr.profile}, tree={tree_oid}")
    # Debug printout to console; stderr because stdout carries the document.
    sys.stderr.write(f"[zippy smudge] {path}: profile={ptr.profile}\n")
    return docx_bytes


def smudge_bytes(repo, path: str, data: bytes) -> bytes:
    """
    The document for `data`, the blob git hands the filter for `path`. Raises
    instead of returning bytes that are not the committed document. Used by
    the single-file filter below and by the long-running filter
    (filter_process.py).
    """
    logging.info(f"Smudging document: {path}")
    # Decide on the raw bytes. Git applies this filter to every path
    # .gitattributes matches, which includes files committed BEFORE the
    # attribute existed - those blobs are whole documents, not pointers, and
    # are copied through byte for byte.
    if not pointer_format.is_pointer(data):
        logging.info("Not a zippy pointer (%d bytes); passing through unchanged", len(data))
        return data
    try:
        ptr = pointer_format.parse(data.decode("utf-8"))
    except (pointer_format.PointerError, UnicodeDecodeError) as e:
        logging.error("Unreadable pointer for %s: %s", path, e)
        raise ValueError(f"{path}: {e}") from e
    return recreate_docx(repo, ptr, path)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "<unknown>"
    data = sys.stdin.buffer.read()
    try:
        if pointer_format.is_pointer(data):
            repo = repo_from_cwd()
            zippy_setup.ensure_repo(repo.workdir or Path.cwd())     # once per repository
        else:
            repo = None                                             # passed through, no repository needed
        out = smudge_bytes(repo, path, data)
    except Exception as e:
        logging.exception(f"Unhandled exception: {e}")
        # Fail loudly. Exiting 0 with nothing on stdout makes git write a 0-byte
        # document; exiting non-zero makes git abort the checkout and write no
        # file at all, which is the only honest outcome when the bytes we would
        # produce are not the bytes that were committed.
        sys.stderr.write(f"smudge_filter.py: failed to recreate {path}: {e}\n")
        sys.exit(1)
    sys.stdout.buffer.write(out)


if __name__ == "__main__":
    main()
