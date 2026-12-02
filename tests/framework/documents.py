"""
Test documents, generated - the repository is public, so no real documents.

A Document is a value: its bytes are a function of its fields, so the same
Document gives the same file on every run (on one OS: zipfile records the
creating system). Edits return a new Document. Real documents come in through
`--corpus DIR` instead.

Producers:
    zipfile     Python's zipfile, deflate level 6 (the python-docx profile)
    zipfile-9   deflate level 9 (no exact profile: exercises the fallback)
    stored      no compression
"""

from __future__ import annotations

import random
import struct
import zipfile
import zlib
from dataclasses import dataclass, replace
from io import BytesIO
from typing import Tuple

from .git_repo import sha256

DATE = (2024, 1, 2, 3, 4, 6)
PRODUCERS = ("zipfile", "zipfile-9", "stored")
KINDS = ("docx", "odt", "epub")

WORDS = ("the of and to in district neighborhood housing plan policy land use section "
         "shall may public council zoning permit board hearing notice").split()


def text(seed: int, words: int) -> str:
    rnd = random.Random(seed)
    return " ".join(rnd.choice(WORDS) for _ in range(words)).capitalize() + "."


def png(seed: int, size: int) -> bytes:
    """A valid PNG of about `size` bytes of random (incompressible) pixels."""
    width = 256
    height = max(1, size // (width * 3))
    rnd = random.Random(seed)
    raw = b"".join(b"\0" + rnd.randbytes(width * 3) for _ in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6))
            + chunk(b"IEND", b""))


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@dataclass(frozen=True)
class Document:
    kind: str = "docx"
    paragraphs: Tuple[str, ...] = ()
    images: Tuple[Tuple[str, bytes], ...] = ()      # (name, png bytes)
    producer: str = "zipfile"
    styles_size: int = 4000                          # a large shared part

    # --- edits (each returns a new Document) -----------------------------

    def edit_text(self, n: int = 0) -> "Document":
        """Flip the case of one letter: a one-character edit. Successive n give
        different documents."""
        paras = list(self.paragraphs)
        i = n % len(paras)
        p = paras[i]
        letters = [j for j, c in enumerate(p) if c.isascii() and c.isalpha()]
        j = letters[(n // len(paras)) % len(letters)]
        paras[i] = p[:j] + p[j].swapcase() + p[j + 1:]
        return replace(self, paragraphs=tuple(paras))

    def add_paragraph(self, seed: int, words: int = 30) -> "Document":
        return replace(self, paragraphs=self.paragraphs + (text(seed, words),))

    def add_image(self, seed: int, size: int = 50_000) -> "Document":
        name = f"image{len(self.images) + 1}.png"
        return replace(self, images=self.images + ((name, png(seed, size)),))

    def with_producer(self, producer: str) -> "Document":
        return replace(self, producer=producer)

    # --- bytes -----------------------------------------------------------

    @property
    def sha256(self) -> str:
        return sha256(self.to_bytes())

    def to_bytes(self) -> bytes:
        entries = {"docx": self._docx, "odt": self._odt, "epub": self._epub}[self.kind]()
        method, level = {"zipfile": (zipfile.ZIP_DEFLATED, None),
                         "zipfile-9": (zipfile.ZIP_DEFLATED, 9),
                         "stored": (zipfile.ZIP_STORED, None)}[self.producer]
        out = BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for name, data, stored in entries:
                info = zipfile.ZipInfo(name, DATE)
                info.external_attr = 0o644 << 16
                info.compress_type = zipfile.ZIP_STORED if stored else method
                z.writestr(info, data, compresslevel=None if stored else level)
        return out.getvalue()

    def _styles(self) -> bytes:
        return ("<styles>" + "".join(f'<style id="s{i}">{text(1000 + i, 8)}</style>'
                                     for i in range(self.styles_size // 60)) + "</styles>").encode()

    def _docx(self):
        W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        body = "".join(f"<w:p><w:r><w:t>{_esc(p)}</w:t></w:r></w:p>" for p in self.paragraphs)
        doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               f'<w:document xmlns:w="{W}" xmlns:r="{R}"><w:body>{body}</w:body></w:document>')
        img_rels = "".join(f'<Relationship Id="rIdImg{i}" Type="{R}/image" Target="media/{n}"/>'
                           for i, (n, _) in enumerate(self.images, 1))
        doc_rels = (f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
                    f'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" '
                    f'Type="{R}/styles" Target="styles.xml"/>{img_rels}</Relationships>')
        ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.'
              'org/package/2006/content-types"><Default Extension="rels" ContentType="application/'
              'vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType='
              '"application/xml"/><Default Extension="png" ContentType="image/png"/><Override '
              'PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
              'officedocument.wordprocessingml.document.main+xml"/></Types>')
        rels = (f'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.'
                f'openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" '
                f'Type="{R}/officeDocument" Target="word/document.xml"/></Relationships>')
        core = ('<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://'
                'schemas.openxmlformats.org/package/2006/metadata/core-properties"><dc:title '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">Test</dc:title></cp:coreProperties>')
        return ([("[Content_Types].xml", ct.encode(), False), ("_rels/.rels", rels.encode(), False),
                 ("word/document.xml", doc.encode(), False),
                 ("word/_rels/document.xml.rels", doc_rels.encode(), False),
                 ("word/styles.xml", self._styles(), False),
                 ("docProps/core.xml", core.encode(), False)]
                + [(f"word/media/{n}", d, False) for n, d in self.images])

    def _odt(self):
        body = "".join(f"<text:p>{_esc(p)}</text:p>" for p in self.paragraphs)
        content = ('<?xml version="1.0" encoding="UTF-8"?><office:document-content xmlns:office='
                   '"urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:'
                   f'tc:opendocument:xmlns:text:1.0"><office:body><office:text>{body}'
                   '</office:text></office:body></office:document-content>')
        pics = "".join(f'<manifest:file-entry manifest:full-path="Pictures/{n}" '
                       f'manifest:media-type="image/png"/>' for n, _ in self.images)
        manifest = ('<?xml version="1.0" encoding="UTF-8"?><manifest:manifest xmlns:manifest="urn:'
                    'oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry '
                    'manifest:full-path="/" manifest:media-type="application/vnd.oasis.'
                    'opendocument.text"/><manifest:file-entry manifest:full-path="content.xml" '
                    f'manifest:media-type="text/xml"/>{pics}</manifest:manifest>')
        return ([("mimetype", b"application/vnd.oasis.opendocument.text", True),
                 ("content.xml", content.encode(), False), ("styles.xml", self._styles(), False),
                 ("meta.xml", b"<office:document-meta/>", False),
                 ("META-INF/manifest.xml", manifest.encode(), False)]
                + [(f"Pictures/{n}", d, False) for n, d in self.images])

    def _epub(self):
        body = "".join(f"<p>{_esc(p)}</p>" for p in self.paragraphs)
        chapter = ('<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/'
                   f'xhtml"><head><title>Test</title></head><body>{body}</body></html>')
        container = ('<?xml version="1.0"?><container version="1.0" xmlns="urn:oasis:names:tc:'
                     'opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/'
                     'content.opf" media-type="application/oebps-package+xml"/></rootfiles>'
                     '</container>')
        items = "".join(f'<item id="img{i}" href="images/{n}" media-type="image/png"/>'
                        for i, (n, _) in enumerate(self.images, 1))
        opf = ('<?xml version="1.0"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0">'
               '<manifest><item id="c1" href="chapter1.xhtml" media-type="application/xhtml+xml"/>'
               f'{items}</manifest><spine><itemref idref="c1"/></spine></package>')
        return ([("mimetype", b"application/epub+zip", True),
                 ("META-INF/container.xml", container.encode(), False),
                 ("OEBPS/content.opf", opf.encode(), False),
                 ("OEBPS/chapter1.xhtml", chapter.encode(), False),
                 ("OEBPS/style.css", self._styles(), False)]
                + [(f"OEBPS/images/{n}", d, False) for n, d in self.images])


def make_document(kind: str = "docx", paragraphs: int = 20, images: int = 0,
                  image_size: int = 50_000, producer: str = "zipfile", seed: int = 0) -> Document:
    doc = Document(kind=kind, producer=producer,
                   paragraphs=tuple(text(seed * 1000 + i, 30) for i in range(paragraphs)))
    for i in range(images):
        doc = doc.add_image(seed * 1000 + 500 + i, image_size)
    return doc


def not_a_zip(seed: int = 0, size: int = 3000) -> bytes:
    """Bytes that are not a zip, under a document name: stored whole."""
    return b"not a zip " + random.Random(seed).randbytes(size)


# Named documents for parametrized fixtures: {"a.docx": "with_image"}.
PRESETS = {
    "small": lambda kind, seed: make_document(kind, paragraphs=5, seed=seed),
    "text": lambda kind, seed: make_document(kind, paragraphs=40, seed=seed),
    "with_image": lambda kind, seed: make_document(kind, paragraphs=20, images=1, seed=seed),
    # a large document whose bulk is unchanged parts (images not in LFS): what
    # a one-character edit must not re-send
    "large": lambda kind, seed: replace(make_document(kind, paragraphs=60, images=4,
                                                      image_size=300_000, seed=seed),
                                        styles_size=300_000),
    "zipfile-9": lambda kind, seed: make_document(kind, paragraphs=20, producer="zipfile-9", seed=seed),
    "stored": lambda kind, seed: make_document(kind, paragraphs=20, images=1, producer="stored",
                                               seed=seed),
}


def document_for(path: str, spec, seed: int = 0):
    """A spec is a Document, raw bytes, a preset name, or a dict of
    make_document arguments. The kind comes from the file extension."""
    if isinstance(spec, (Document, bytes)):
        return spec
    kind = path.rsplit(".", 1)[-1].lower()
    kind = kind if kind in KINDS else "docx"
    if isinstance(spec, str):
        return PRESETS[spec](kind, seed)
    return make_document(kind=kind, seed=seed, **(spec or {}))


# --- zip structures: what the pointer must describe exactly, or store whole ----
# Ported from the earlier playground suite (its case 18). Each builder returns
# bytes; ZIP_STRUCTURES maps a name to (builder, how clean must store it), a
# space-separated list of what the pointer must show:
#   "pointer"   unpacked, every part rebuilt by a profile or preflate
#   "deduced"   no profile fits: parts rebuilt from a deduced compressor model
#               (deflate=), no preflate, no residual
#   "residual"  at least one part rebuilt from its closest model plus a
#               residual patch (residual=1); nothing is kept as compressed bytes
#   "layout"    bytes the ENTRY lines cannot describe, in the layout patch
#               (ARCHIVE layout=1)
#   "part"      a part kept under .zippy/part/<n> (part=<n>): its name cannot
#               be a path in the tree
#   "codec"     a bzip2 or LZMA part rebuilt from a deduced model (codec=)
#   "opaque"    a part that cannot be unpacked at all, kept as stored (opaque=1)
#   "original"  the whole document at .zippy/original (PROFILE original):
#               only for files that are not readable zips

def _base(seed: int = 0) -> Document:
    return make_document("docx", paragraphs=10, seed=seed)


def _parts(seed: int = 0):
    return [(name, data) for name, data, _ in _base(seed)._docx()]


def _zip(entries, comment: bytes = b"", method=zipfile.ZIP_DEFLATED, dirs=()) -> bytes:
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for d in dirs:
            info = zipfile.ZipInfo(d, DATE)
            info.external_attr = (0o40755 << 16) | 0x10
            z.writestr(info, b"")
        for name, data in entries:
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = method
            z.writestr(info, data)
        z.comment = comment
    return out.getvalue()


class _Unseekable(BytesIO):
    """zipfile cannot seek back in it, so it writes data descriptors."""

    def seekable(self):
        return False

    def seek(self, *a):
        raise OSError("not seekable")

    def tell(self):
        return len(self.getbuffer())


def with_data_descriptors() -> bytes:
    out = _Unseekable()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in _parts():
            z.writestr(zipfile.ZipInfo(name, DATE), data)
    return out.getvalue()


def with_zip64() -> bytes:
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in _parts():
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            with z.open(info, "w", force_zip64=True) as f:
                f.write(data)
    return out.getvalue()


def _raw_zip(entries, comment: bytes = b"") -> bytes:
    """Hand-written zip of (name, flags, method, compressed, plain): nothing is
    recompressed, so odd streams stay odd."""
    out, cd = BytesIO(), []
    for name, flags, method, comp, plain in entries:
        n = name.encode("utf-8")
        off = out.tell()
        crc = zlib.crc32(plain) & 0xFFFFFFFF
        out.write(struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method, 0, 33,
                              crc, len(comp), len(plain), len(n), 0) + n + comp)
        cd.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, method, 0, 33,
                              crc, len(comp), len(plain), len(n), 0, 0, 0, 0, 0, off) + n)
    start = out.tell()
    for rec in cd:
        out.write(rec)
    out.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(cd), len(cd), out.tell() - start,
                          start, len(comment)) + comment)
    return out.getvalue()


def _deflate(data: bytes, level: int = 6) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def _deflate_as(data: bytes, level: int, memlevel: int, wbits: int, strategy: int = 0,
                tail: str = "", flush_every: int = 0, flush=zlib.Z_FULL_FLUSH) -> bytes:
    """Deflate the way some unknown producer might: odd settings, flushes
    every `flush_every` bytes, and `tail` flushes (P/S/F) before finishing."""
    c = zlib.compressobj(level, zlib.DEFLATED, -wbits, memlevel, strategy)
    out = b""
    step = flush_every or len(data) or 1
    for i in range(0, len(data), step):
        out += c.compress(data[i:i + step])
        if flush_every and i + step < len(data):
            out += c.flush(flush)
    modes = {"P": zlib.Z_PARTIAL_FLUSH, "S": zlib.Z_SYNC_FLUSH, "F": zlib.Z_FULL_FLUSH}
    for t in tail:
        out += c.flush(modes[t])
    return out + c.flush()


def _unknown_producer(**how) -> bytes:
    return _raw_zip([(n, 0, 8, _deflate_as(d, **how), d) for n, d in _parts()])


def with_empty_deflate_data() -> bytes:
    """A deflated entry with no compressed bytes at all (a 0-byte part some
    writers store that way): not a stream any model writes."""
    entries = [(n, 0, 8, _deflate(d), d) for n, d in _parts()]
    entries.append(("word/empty.xml", 0, 8, b"", b""))
    return _raw_zip(entries)


def with_unmodellable_part() -> bytes:
    """A valid deflate stream (one stored block) with non-zero padding bits: no
    profile, no deduced model and no preflate correction reproduces it: the
    closest model plus a residual (the one byte it gets wrong)."""
    entries = [(n, 0, 8, _deflate(d), d) for n, d in _parts()]
    d = b"hello world, stored with non-zero padding bits"
    odd = bytes([0xF9]) + struct.pack("<HH", len(d), 0xFFFF ^ len(d)) + d
    entries.append(("word/odd.xml", 0, 8, odd, d))
    return _raw_zip(entries)


def _custom_zip(entries, comment: bytes = b"", prefix: bytes = b"", between: bytes = b"",
                lfh_time=None, crc_xor: int = 0, cd_flags_xor: int = 0) -> bytes:
    """Like _raw_zip, with what odd writers do: bytes before the archive and
    between entries (offsets still right), a local header time that differs
    from the central one, central flags that differ from the local ones, a
    wrong CRC in the headers."""
    out, cd = BytesIO(), []
    out.write(prefix)
    for k, (name, flags, method, comp, plain) in enumerate(entries):
        if k:
            out.write(between)
        n = name.encode("utf-8")
        off = out.tell()
        crc = (zlib.crc32(plain) & 0xFFFFFFFF) ^ crc_xor
        t = 0 if lfh_time is None else lfh_time
        out.write(struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, flags, method, t, 33,
                              crc, len(comp), len(plain), len(n), 0) + n + comp)
        cd.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags ^ cd_flags_xor,
                              method, 0, 33, crc, len(comp), len(plain), len(n), 0, 0, 0, 0, 0,
                              off) + n)
    start = out.tell()
    for rec in cd:
        out.write(rec)
    out.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(cd), len(cd), out.tell() - start,
                          start, len(comment)) + comment)
    return out.getvalue()


def _deflated_parts(extra=()):
    return [(n, 0, 8, _deflate(d), d) for n, d in _parts()] + list(extra)


def with_zip64_data_descriptors() -> bytes:
    out = _Unseekable()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in _parts():
            with z.open(zipfile.ZipInfo(name, DATE), "w", force_zip64=True) as f:
                f.write(data)
    return out.getvalue()


def with_encrypted_entry() -> bytes:
    entries = [(n, 0, 8, _deflate(d), d) for n, d in _parts()]
    name, _, _, comp, plain = entries[2]
    entries[2] = (name, 0x1, 8, bytes(range(12)) + comp, plain)     # "encrypted" flag + header
    return _raw_zip(entries)


def with_duplicate_names() -> bytes:
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")                              # zipfile warns on duplicates
        return _zip(_parts() + [("word/document.xml", b"<w:document/>")])


def _odd_names():
    d = b"<x/>"
    return [(n, 0, 8, _deflate(d), d) for n in
            ("../evil.xml", "a:b.xml", "back\\slash.xml", ".git/config", ".zippy/layout",
             "word/../x.xml")]


ZIP_STRUCTURES = {
    "archive_comment": (lambda: _zip(_parts(), comment=b"made by some tool"), "pointer"),
    "data_descriptors": (with_data_descriptors, "pointer"),
    "directory_entries": (lambda: _zip(_parts(), dirs=("word/", "word/media/")), "pointer"),
    "non_ascii_part_names": (lambda: _zip(_parts() + [("word/media/слика ü 图.png", png(3, 2000))]),
                             "pointer"),
    "level_9": (lambda: _raw_zip([(n, 2, 8, _deflate(d, 9), d) for n, d in _parts()]), "pointer"),
    "unmodellable_part": (with_unmodellable_part, "residual"),
    "empty_deflate_data": (with_empty_deflate_data, "residual"),
    "unknown_zlib_settings": (lambda: _unknown_producer(level=2, memlevel=3, wbits=12), "deduced"),
    "unknown_huffman_only": (lambda: _unknown_producer(level=6, memlevel=7, wbits=15, strategy=2),
                             "deduced"),
    "unknown_partial_sync_tail": (lambda: _unknown_producer(level=3, memlevel=5, wbits=15,
                                                            tail="PS"), "deduced"),
    "unknown_full_flushes": (lambda: _unknown_producer(level=4, memlevel=6, wbits=14,
                                                       flush_every=700), "deduced"),
    "unknown_sync_flushes": (lambda: _unknown_producer(level=7, memlevel=9, wbits=15,
                                                       flush_every=900, flush=zlib.Z_SYNC_FLUSH),
                             "deduced"),
    "zip64": (with_zip64, "layout"),
    "zip64_data_descriptors": (with_zip64_data_descriptors, "layout"),
    "lzma": (lambda: _zip(_parts(), method=zipfile.ZIP_LZMA), "codec"),
    "bzip2": (lambda: _zip(_parts(), method=zipfile.ZIP_BZIP2), "codec"),
    "encrypted_entry": (with_encrypted_entry, "opaque layout"),
    "unknown_method": (lambda: _raw_zip(_deflated_parts([("word/x.bin", 0, 99, b"abc", b"abc")])),
                       "opaque layout"),
    "truncated_deflate": (lambda: _raw_zip(_deflated_parts(
        [("word/cut.xml", 0, 8, _deflate(b"x" * 5000 + bytes(range(256)) * 20)[:-40], b"")])),
        "opaque"),
    "duplicate_names": (with_duplicate_names, "part"),
    "unsafe_names": (lambda: _raw_zip(_deflated_parts(_odd_names())), "part"),
    "part_and_folder": (lambda: _raw_zip(_deflated_parts(
        [("word", 0, 8, _deflate(b"file"), b"file")])), "part"),
    "trailing_bytes": (lambda: _base().to_bytes() + b"JUNK AFTER THE ARCHIVE", "layout"),
    "stub_prepended": (lambda: b"MZ stub " * 50 + _zip(_parts()), "layout"),
    "bytes_before": (lambda: _custom_zip(_deflated_parts(), prefix=b"MZ self-extractor stub" * 20),
                     "layout"),
    "bytes_between": (lambda: _custom_zip(_deflated_parts(), between=b"\0" * 7), "layout"),
    "header_times_differ": (lambda: _custom_zip(_deflated_parts(), lfh_time=0x5A5A), "pointer"),
    "header_flags_differ": (lambda: _custom_zip(_deflated_parts(), cd_flags_xor=0x0800), "layout"),
    "wrong_crc": (lambda: _custom_zip(_deflated_parts(), crc_xor=0xDEADBEEF), "layout"),
    "not_a_zip": (lambda: not_a_zip(), "original"),
}
