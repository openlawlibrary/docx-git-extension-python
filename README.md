# git-zippy (docx-git-extension-python, WIP)

## General information
The Docx Git Extension is designed to dramatically `improve the efficiency of storing often-changing docx files`.

Git can very efficiently store many versions of, e.g., a text file, because it is only storing the changes between files. However, docx files are a zipped collection of xml files and assets (e.g. images). Git is famously bad at storing versioned zip files because a single character change to the unzipped contents results in a completely different compressed zip. Thus, a single-character change to the contents of a 50mb zip will result in the repository growing by 50 megabytes.

The Docx Git Extension resolves this by transparently unzipping the docx file just prior to commit and rezipping it just prior to checkout. It tracks all metadata necessary for a reproducible zip, thus ensuring that a hash of the docx before and after this round trip is identical (reproducible zipping).

The extension, `git zippy`, implements `clean/smudge filters and post-commit/pre-push hooks` to transparently unzip/zip the docx files. It stores the unzipped contents of the docx files as a git tree, kept reachable by one container ref (`refs/zippy/parts`). Currently, it is written in Python and the goal is to convert it to rust to maximize performance and portability and to package it as a GitHub extension for easy installation and distribution.

The extension currently handles docx files created by `python-docx` and `aspose`. It uses tuned `zlib` compressor to match the compression algorithm of the fore-mentioned docx creators.

Additionally, the extension can be upgraded to support any zip-based file format by reproducing its compressor performance. However, if compressor performance is not matched, pointer file can be extended to store additional metadata and therefore allow custom, deterministic recompression at low level. This solution is less performant, but can be used for `storing any zip-based file format`.

## Installation
Like git-lfs: install once per machine, and every repository sets itself up.

1. Put the launcher on your PATH (a symlink is fine) and build the fallback helper:
   ```
   ln -s <extension>/git-zippy ~/.local/bin/git-zippy
   cargo build --release --manifest-path <extension>/preflate-helper/Cargo.toml
   ```
2. With the Python that has pygit2 and zlib-ng (`pip install pygit2 zlib-ng`, e.g. in a venv):
   ```
   git zippy install            # filter config in ~/.gitconfig; records that Python
   git zippy install --local    # or: only for the repository you are in
   ```
3. Opt documents in, like `git lfs track`, and commit `.gitattributes`:
   ```
   git zippy track "*.docx" "*.odt" --lfs      # --lfs = jpg,jpeg,png; --lfs=png,gif picks; none without
   git add .gitattributes
   ```
   which writes:
   ```
   *.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
   ```
   - `filter=zippy`: store the document unpacked.
   - `merge=binary`: never merge two versions of a document line by line. Git would otherwise merge the pointer text and leave conflict markers in it, and the checkout fails. With it, a conflict keeps your version; pick one with `git checkout --ours/--theirs <file>`, then `git add`.
   - `-text`: no line-ending conversion of pointers (`core.autocrlf` on Windows).
   - `zippy-lfs=…`: which part types go to Git LFS (see below).

That is all: the first time the filter runs in a repository - `git add`, or the checkout of a plain `git clone` - it installs the post-commit and pre-push hooks and the container fetch refspec there (`zippy_setup.py`). The hooks run `git-zippy hook <name>` through the launcher's absolute path, so they name no interpreter; a new Python only needs `git zippy install` again. A hook git-lfs wrote is replaced (ours runs git-lfs's after it); any other existing hook is left alone, with a message saying what to add to it.

Other commands: `git zippy track` without patterns lists what is tracked (and flags lines missing `merge=binary` or `-text`; so does `git zippy env`), `git zippy untrack PATTERN`, `git zippy env` (what is configured, found and missing), `git zippy verify [REV]` (every pointer has its parts tree), `git zippy checkout [PATH...]` (replace files that still hold pointer text with their documents), `git zippy sync [REMOTE]` (publish the parts of commits pushed without hooks, merge and push the parts container), `git zippy prune` (drop from `refs/zippy/local` the versions nothing names any more), `git zippy uninstall [--local]`, `git zippy version`.

## Structure
- `git-zippy` (launcher) and `zippy_cli.py`: the `git zippy` commands
- `clean_filter.py`, `smudge_filter.py`: the filter
- `parts_container.py`: the parts container and the hook logic; `zippy_setup.py`: per-repository setup
- `zip_layout.py`: the zip writer smudge uses and clean checks documents against; `zippy_track.py`: `git zippy track`
- `pointer_format.py`: the pointer file; `compression_profiles.py`, `block_breaks.py`, `msword_compressor.py`: rebuilding deflate streams; `preflate_fallback.py` + `preflate-helper/`: the fallback; `lfs_parts.py`: images in Git LFS

## Parts container
Each document's parts are a git tree, named by oid on the pointer's `TREE` line. One ref keeps all of them reachable, so they are fetched, pushed and survive `git gc`:

```
refs/zippy/parts -> commit -> tree
                              ab/
                                cd/
                                  abcd1234...   (a parts tree)
```

- A parts tree sits at `<first 2 hex>/<next 2 hex>/<its oid>`: always two levels (65,536 buckets), so its path depends only on its oid and every clone agrees on it.
- **clean** records every new version in `refs/zippy/staged` as soon as it is staged, so a version only a stash holds survives gc.
- **post-commit** adds the trees of the documents the commit changed to `refs/zippy/local` (never pushed, a set rather than a history, it keeps them from gc until they are published; so versions never pushed stay on this machine) and drops from `refs/zippy/staged` what is committed or no longer staged or stashed.
- **pre-push** checks that every pointer in the pushed commits has its tree, adds those trees (only those) to the container, pushes the container and only then lets the branch go. Only if the remote container moved (the push is rejected) does it fetch and merge it (a union of the two; it cannot conflict) and push again. If the container cannot be pushed, the branch is not pushed either. Then it drops the published trees from `refs/zippy/local`. `git push --no-verify` skips this, so do not use it for documents (`git zippy sync` repairs it).
- **fetch** stores the remote container at `refs/zippy-remotes/origin/parts`, beside the local one.
- `git zippy verify` checks that every pointer at `HEAD` has its tree; `git zippy sync` merges and pushes by hand.


## Pointer file
Git stores a short text pointer in place of each document; the parts live in a separate git tree. Format 1.0:

```
ZIPPY-POINTER git-zippy document; run 'git zippy install', then 'git zippy checkout'
VERSION 1.0
TREE be10c2f9ce2dfb27c12dd4b063685180d95e04eb
HASH da7da6feb0040ed37ce506aa4e8af859fedb97de87a5212b615bd97bdc6df544
PROFILE aspose-ml#8
DEFAULTS ver=20 flags=0 method=8 time=45532 date=23880 made=45 cdver=20 cdtime=45532 cddate=23880 iattr=0 eattr=0 dd=0 lextra= cextra= comment=
ENTRY [Content_Types].xml
ENTRY word/document.xml
ENTRY word/media/image1.jpeg breaks=18525,18598,62256,132156,20333,81003
```

- One line per zip entry, in archive order; an entry lists only the header fields that differ from `DEFAULTS`.
- `flush=` (Word) and `breaks=` (other packagers) are gaps: the first number is the offset from the start of the part, each next one the distance from the previous.
- Byte fields are hex, with runs of 4+ zero bytes written `(N)`; names escape bytes outside printable ASCII, space and `%` as `%XX`.
- A zip with its own comment gets an `ARCHIVE comment=<hex>` line before `DEFAULTS`; other documents have no `ARCHIVE` line.
- `pointer_format.py` holds the full specification, the writer and the parser, shared by clean and smudge.

**Versioning.** `VERSION <major>.<minor>` is always the second line. A minor increase only adds information an older reader can ignore without rebuilding different bytes; anything that changes how a document is rebuilt is a new major, and a reader refuses a major it does not know.

## Compression profiles
Every pointer names the profile each part is rebuilt with, so checkout rebuilds once and never searches.

| Profile | Compressor | Who writes it |
|---|---|---|
| `python-docx` | zlib 6, memLevel 8 | python-docx, Python's zipfile, LibreOffice, Java (Apache POI, docx4j), JSZip (docx on npm), pandoc |
| `msword` | Word's tuned zlib, full flushes | desktop Word |
| `aspose-ml#1`..`#9` | zlib 5, memLevel 1..9 | Aspose.Words |
| `sharepoint` | zlib 6/9, sync flush before the end | SharePoint, for the package parts it rewrites (`[Content_Types].xml`, rels, `docProps/core.xml`) |
| `sharepoint-fast` | zlib 1/9, sync flush before the end | SharePoint, for the parts it adds (`customXml/*`, `docProps/custom.xml`) |
| `word-web` | zlib-ng 2.2, level 6 | Word for the web (.NET 9+), saving the document |
| `word-web-fast` | zlib-ng 2.2, level 1 | Word for the web, for the parts it adds |
| `infozip-9` | zlib 9/9 with block breaks | Info-ZIP `zip -9` (epub build scripts). Its default `-6` matches `python-docx` except on incompressible parts (images), which go to the fallback |

Clean picks them:

- First one profile for the whole document, as most producers use one: `msword` when every deflated part ends with or contains a flush (Word's mid-part flush offsets are read with libz); otherwise the plain profiles, tried in order of how much of the largest part each reproduces, with block breaks fitted where needed.
- When no single profile reproduces every part - SharePoint keeps the bytes of the parts it does not touch and writes the ones it changes with its own settings - each part gets its own: the profiles already used in the document first, then every profile the stream's shape allows (a stream ending in a sync flush can only come from a few), exact matches before block-break fits. The pointer's `PROFILE` line names the profile most parts use; the others are on their `ENTRY` lines (`profile=`). Parts no profile reproduces go to the fallback below, part by part.
- Every comparison streams the compressor's output and stops at the first block that differs, largest part first. The break fitter resumes from its last confirmed break, so its cost grows with the part's size, not with size times breaks, and it has no limit on the number of breaks.

`PROFILE fallback` means no profile reproduced any part.

Like the helper, zlib-ng must be on every machine that adds documents: without it, Word for the web parts go to the fallback, so the same document gets a different pointer (and `git status` shows it modified). `git zippy install` checks for it.

## Fallback compression (preflate)
For every deflated part no profile reproduces (all of them in a `PROFILE fallback` document), clean asks [preflate-rs](https://github.com/microsoft/preflate-rs) to model it. It records the difference from its prediction, typically 40-80 bytes per part, as `preflate=<base64>` on the part's `ENTRY` line, plus the version that made it:

```
PROFILE fallback
FALLBACK preflate-rs/0.7.6
ENTRY word/document.xml time=12106 date=23898 preflate=AAAEDAAEIAE+AP8DAQQAAAQQBAQDAA4AIDDw9zrPvwsT0D2gHJ4=
```

Smudge rebuilds those parts from the plain part plus its corrections, byte for byte. The corrections format changes between preflate-rs releases, so smudge refuses to use a helper of another version than the pointer names.

preflate-rs runs in a small Rust helper, `preflate-helper/` (`zippy-preflate`, pure Rust; needs Rust 1.89 or newer). Build it once per machine:

```
cargo build --release --manifest-path preflate-helper/Cargo.toml
```

It is found at `$ZIPPY_PREFLATE`, then `preflate-helper/target/release/`, then on `PATH`; `git zippy env` prints which one is used. One helper process handles a whole document, its parts in parallel. Clean verifies every correction by rebuilding the stream inside the helper, so nothing is recorded that would not rebuild.

## Deduced compressors (before preflate)
A part no profile reproduces is first given to `deduce.py`, which works out how it was compressed from the stream itself: zlib or zlib-ng, level, memLevel, window size and strategy (by trying them, each stopped at the first differing block), and where the producer flushed (every sync, full or partial flush leaves an empty block, and `Z_BLOCK` a block cut early; inflate reports them all). The result rebuilds the part from its plain bytes alone - no helper, nothing stored:

```
ENTRY word/document.xml deflate=zlib-1-7-15-0 events=42725PS
```

`events=` lists gaps (like `breaks=`) each followed by the flushes at that offset: `B` Z_BLOCK, `P` partial, `S` sync, `F` full. The example is SharePoint's .NET writer: zlib level 1, memLevel 7, a partial and a sync flush before finishing. On the 20k real documents it reproduces 2,823 of the 4,745 parts that used to need preflate.

The search is the slow step of clean (typically 0.1-3 s for a document from an unknown producer; documents a profile matches, and unchanged documents, cost what they did). Smudge never searches. The result depends only on the document, so the pointer is the same on every machine.

## Last resort: every document checks out
Two tiers behind the profiles, deduced models and preflate, so no document is ever stored in a state it cannot be rebuilt from:

- **One part** that nothing reproduces exactly - or a fallback part on a machine without the helper - gets the closest deduced model plus a **residual**: the patch from that model's output to the original stream, at `.zippy/residual/<entry name>` in the parts tree. Its `ENTRY` line gets `deflate=... residual=1`. Only the bytes the model gets wrong are stored (7 bytes for a stream with stray padding bits); only a stream no model comes near costs about its own size. A part is never kept as its compressed bytes: those change completely with every edit, so every version would cost the whole part again. Clean logs how many parts and bytes, and why.
- **Unusual zips** are described too, not stored whole:
  - **Layout patch.** Clean lays the archive out again with smudge's own writer (`zip_layout.py`), using the original compressed bytes, and compares the result with the document byte for byte (one pass, about 0.04 s on a 17 MB document). Where they differ - zip64 records, bytes before, between or after the entries (a self-extractor stub), local and central headers that disagree, a wrong CRC - the difference outside the entries' data is stored as a small patch at `.zippy/layout` and the `ARCHIVE` line gets `layout=1`. Only the headers and extra bytes are in it, so it does not grow with the parts.
  - **bzip2 and LZMA entries** are unpacked like deflated ones and rebuilt from a deduced codec (`codec=bzip2-9`, `codec=lzma-6-<header>`), or the closest one plus a residual.
  - **Duplicate or unsafe entry names** (`..`, `.git`, `:` or `\`, a name that is another part's folder) are kept at `.zippy/part/<n>` (`part=<n>` on the `ENTRY`).
  - **Entries that can't be unpacked** (encryption, Deflate64 and other methods, a damaged stream) keep their stored bytes at `.zippy/opaque/<n>` (`opaque=1`); the rest of the document is unpacked as usual. Clean logs which and why.
- **The whole document** only when it is not a zip at all, has no entries, or its entries overlap. The pointer then says `PROFILE original`, and the file is stored as it is at `.zippy/original` in the parts tree (in LFS when the document uses LFS). That document costs what it would in plain git.

A document that did not change is not unpacked again: when its bytes are the ones the pointer in the index describes (same SHA-256, parts tree present, same LFS split), clean returns that pointer as it is. That keeps `git status` fast after something touched the files' timestamps, and it means an upgrade of the extension does not show unchanged documents as modified. To re-clean them anyway:

```
ZIPPY_FULL_CLEAN=1 git add --renormalize .
```

Pointers depend on what clean finds: a fallback document added on a machine without the helper gets `residual=1` entries instead of `preflate=` data, and re-adding it elsewhere would change its pointer. Build the helper on every machine that adds documents; `git zippy env` shows whether it is there.

## Images in Git LFS
Document parts can be kept in Git LFS instead of the git object store. It is opt-in per document path, with an attribute next to the filter:

```
*.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
```

The value lists part extensions (a bare `zippy-lfs` means `jpg,jpeg,png`, the same list `git zippy track --lfs` writes). Without it nothing changes - pointers stay byte-identical to before.

LFS keeps a part's bytes as they are, uncompressed, while git compresses its blobs. So the default lists only formats that are already compressed. EMF, WMF, BMP and TIFF compress well (EMF about 2.7x in our documents) and are cheaper in git; list them (`zippy-lfs=jpg,jpeg,png,emf`) only if clone size matters more than storage, since every clone fetches every version of what is in git.

- **clean** writes each matching part to the local LFS store (`.git/lfs/objects`) and puts the standard three-line LFS pointer in the parts tree. No `git lfs` process is started.
- **smudge** reads pointers back from the local store and fetches only missing objects, through `git lfs smudge`, several at a time. Endpoint and credentials come from `.lfsconfig` and your credential helper as usual.
- **push** needs nothing extra: the pre-push hook pushes the parts container first, and `git lfs pre-push` uploads the images its new commits reference.

In a fresh clone, `git lfs fetch --all origin` after fetching the parts container downloads every image in one batch before checkout; otherwise smudge downloads what it needs on demand. See `lfs_parts.py` for details.

## Upcoming work
- Long-running filter (`filter.zippy.process = git-zippy filter-process`), in the Rust version: the repository and pack indexes are opened once per git command instead of once per document, and git's delayed checkout lets smudge rebuild documents in parallel. (In the Python version ~0.13 s of a small document's clean is interpreter and pygit2 start-up, about an hour per 30k documents.)
- Cache of fitted breaks and preflate corrections keyed by the compressed part's SHA-256 and the profile, so unchanged parts and repeated images skip the work on re-add and renormalize.
- More known profiles as samples come in: Google Docs and Apple Pages exports, WPS/OnlyOffice, the Open XML SDK on .NET 8 and earlier for Windows (zlib-intel), Node's built-in zlib (Chromium's), Info-ZIP's default level for images (a port of its deflate).
- Unit and integration testing
- Extending documentation
- Rewriting to Rust (links preflate-rs directly instead of the helper)
