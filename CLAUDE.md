# git-zippy - handoff

A git extension that stores zip-based documents (.docx, .odt, .epub) **unpacked** in git and rebuilds them **byte-identical** at checkout. Command: `git zippy`. Python today; a Rust rewrite follows the test phase.

- Source: `github.com/openlawlibrary/docx-git-extension-python`, public - never commit real documents
- Test repository: `github.com/openlawlibrary/docx-plugin-test` (private)

## 1. Goals

1. **Now: testing** - the test suite (`tests/`, §7), and real documents on a new branch of `docx-plugin-test`.
2. **Then: Rust rewrite.** Optimizations for a ~30k-document repository happen in Rust, not Python.
3. **Windows support is required.**

## 2. Status

Everything is in `main` (`eedd96b`, pushed 2026-12-08): the test suite, the long-running filter, the docs, `git zippy checkout`, `refs/zippy/local` and `refs/zippy/staged` (§4), failed documents (§4). The local branches `wip/local-ref`, `wip/test-suite`, `feat/deduce-compressor`, `feat/parts-container` and `refactor/simplify-in-memory` are fully merged.

To settle: the docs call the product "zippygit"; `CLAUDE.md` and the launcher say `git-zippy`.

## 3. How it works

```
git add      -> clean   : unzip in memory -> zip checks -> profile per part -> parts tree (images -> LFS) -> text pointer; record the tree in refs/zippy/staged (once per git command)
git commit   -> post-commit hook : add the commit's parts trees to refs/zippy/local (never pushed); tidy refs/zippy/staged
git push     -> pre-push hook    : pointers have trees? add the pushed commits' trees to refs/zippy/parts, push the container FIRST, non-sparse (fetch + union-merge + retry only if rejected), then the branch; then git lfs pre-push
git checkout -> smudge  : parse pointer -> repo[TREE] (fetch container if missing) -> extract (LFS) -> rebuild once -> sha256 == HASH, else the pointer text is written and the path reported at the end (§4 Failed documents)
```
clean and smudge run in one `filter_process.py` per git command (`filter.zippy.process`); `filter.zippy.clean`/`smudge` stay configured for git < 2.11.

| File | Role |
|---|---|
| `git-zippy` | sh launcher: runs `zippy_cli.py` with the Python in `git config zippy.python` |
| `zippy_cli.py` | `install [--local] [--python P] [--force]`, `uninstall`, `env`, `track`, `untrack`, `version`, `verify [REV]`, `sync [REMOTE]`, `checkout [PATH...]`, `hook post-commit|pre-push` |
| `zippy_setup.py` | per-repository setup on the first filter run (hooks, fetch refspec), `SETUP_VERSION = "2"` |
| `zippy_track.py` | `.gitattributes` lines |
| `zippy_checkout.py` | `git zippy checkout`: replace pointer files on disk (clone before install) with documents |
| `clean_filter.py` | `clean_bytes`, `kept_pointer` (fast path), `plan_document`, `_choose_profile`, `store_document` |
| `smudge_filter.py` | `smudge_bytes`, `recreate_docx`, `build_docx_bytes`, `profile_for` |
| `filter_process.py` | long-running filter (`filter.zippy.process`): pkt-line protocol, delayed checkout in threads |
| `zip_layout.py` | the one zip writer (clean's byte check and smudge), reserved `.zippy/` paths, `safe_name` |
| `pointer_format.py` | pointer spec, writer, parser |
| `compression_profiles.py` | profiles, `accepts(profile, shape)`, `fittable`, `is_available` |
| `block_breaks.py` | libz scan (empty blocks, flush offsets), linear Z_BLOCK break fitter |
| `msword_compressor.py` | Word's tuned zlib (deflateTune + full flushes); needs a shared zlib |
| `deduce.py` | deduces zlib/zlib-ng parameters and flush events from a stream; residual patches |
| `other_methods.py` | bzip2 (12) and LZMA (14) entries: decompress, codec models (`codec=`) |
| `preflate_fallback.py`, `preflate-helper/` | Rust helper `zippy-preflate` (preflate-rs `=0.7.6`, Rust >= 1.89) |
| `parts_container.py` | `refs/zippy/parts`, hooks, verify, sync |
| `lfs_parts.py` | LFS pointers for image parts, local `.git/lfs/objects` |

## 4. Decisions

### Pointer format 1.0 (text, one fact per line)
```
ZIPPY-POINTER git-zippy document; run 'git zippy install', then 'git zippy checkout'
VERSION 1.0
TREE <parts tree oid>
HASH <sha256 of the document>
PROFILE <name> | fallback | original
FALLBACK preflate-rs/0.7.6                     # when some ENTRY has preflate=
ARCHIVE comment=<hex> layout=1                 # when the zip has a comment / a layout patch
DEFAULTS ver=20 flags=0 method=8 time=0 date=33 made=45 cdver=20 cdtime=0 cddate=33 iattr=0 eattr=0 dd=0 lextra= cextra= comment=
ENTRY word/document.xml breaks=27118,40102
ENTRY customXml/item1.xml flags=6 profile=sharepoint-fast
ENTRY word/settings.xml deflate=zlib-1-7-15-0 events=6589PS
ENTRY docProps/app.xml preflate=AAAECgAEIAFM...
ENTRY word/odd.xml deflate=zlib-0-8-15-0 residual=1
ENTRY word/x.xml method=14 codec=lzma-6-0914050005...
ENTRY ../evil.xml part=7
ENTRY secret.xml flags=1 opaque=1
```
- Names `%XX`-escaped; bytes as lowercase hex with zero runs of 4+ as `(N)`; `flush=`/`breaks=` are gaps (first offset, then distances).
- DEFAULTS: most common value, a tie goes to the first in archive order.
- `PROFILE` = the profile most parts use; others carry `profile=`. `fallback` = no profile for any part. `original` = the whole document at `.zippy/original`, 5-line pointer.
- An entry has at most one of flush/breaks, preflate, deflate, codec, opaque, raw; `profile=` only alongside flush/breaks; `events=` only with `deflate=`; `residual=1` with `deflate=` or `codec=`; `part=<n>` (n = the entry's position) with anything. `raw=1` is still read, no longer written.
- Paths in the parts tree: `.zippy/part/<n>[.ext]` (part=), `.zippy/opaque/<n>`, `.zippy/residual/<name>` or `.zippy/residual/.zippy/part/<n>`, `.zippy/layout` (patch `ZL1`: per gap before each entry's data and the tail, a diff of the writer's output against the original; entries' data copied or patched).
- `deflate=`/`events=`/`residual=`/`codec=`/`part=`/`opaque=`/`layout=` were added to 1.0 (2026-12-02), as new profile names are: an older reader rejects the unknown key instead of rebuilding wrong bytes. Strictly the versioning rule asks for 2.0 - to decide before the beta ends.
- Versioning: a minor version may only add what an older reader can ignore; anything that changes the rebuild is a new major; an unknown major is refused. **No backwards compatibility during beta** - repositories are reset instead.
- Profile names are part of the format: never rename one or change what it produces; add a new name.

### Compression profiles
| Profile | Compressor | Producer |
|---|---|---|
| `python-docx` | zlib 6/8 | python-docx, Python zipfile, LibreOffice, Java (POI, docx4j), JSZip, pandoc, Info-ZIP -6 text parts |
| `msword` | Word's tuned zlib, full flushes | desktop Word |
| `aspose-ml#1..#9` | zlib 5, memLevel 1..9 | Aspose.Words |
| `sharepoint` | zlib 6/9 + sync flush before the end | parts SharePoint rewrites |
| `sharepoint-fast` | zlib 1/9 + sync flush | parts SharePoint adds (`customXml/*`, flags 0x6) |
| `word-web`, `word-web-fast` | zlib-ng 2.2, level 6 / 1, memLevel 8 | Word for the web (.NET 9+) |
| `infozip-9` | zlib 9/9 + block breaks | Info-ZIP `zip -9` |

Selection: (1) one profile for all parts, if one exists (msword when no stream is plain; the sync-flush profiles when every part ends `00 00 ff ff 03 00`; otherwise the plain profiles ranked by how much of the largest part each reproduces) - single-producer documents get the same pointers as before per-part profiles existed; (2) otherwise per part, largest first: profiles already used, then those the stream's shape allows, exact matches before up to 3 block-break fits; (3) leftovers go to preflate, preflate failures to raw.
`sharepoint`'s memLevel 9 is an assumption (small parts can't distinguish 8 from 9).

### Fallback and last resort: every document checks out
Decided 2026-12-02: a part is never stored as its compressed bytes (they change completely with every edit, so every version costs the whole part); clean deduces the compressor instead, even though that is slow.
1. profile - 0 bytes extra
2. deduced model (`deduce.py`, `deflate=` + `events=`) - 0 bytes extra, no helper. Search: zlib and zlib-ng x level x memLevel x windowBits x strategy (windows above the part's size collapse to 15), scored by matching prefix with the flushes the stream shows (empty blocks from one inflate Z_BLOCK pass; both sync and full scored); stage 1 at windowBits 15, stage 2 the smaller windows for the 4 best families; give up below 32 matching bytes; fit events for the 6 closest distinct outputs (generalised `fit_breaks`: Z_BLOCK where the original cut a block, P/S/F where it has empty blocks, lookahead over the next 2 flush points decides S vs F; tail flushes tried before Z_FINISH). Models already found in the document are tried first (deterministic: depends only on the document). Found SharePoint's .NET writer: zlib 1/7/15 + `PS` before finishing.
3. preflate-rs corrections (`preflate=`; ~30 B per zlib part, up to ~7% of the compressed size for Go/zopfli/libdeflate), verified by the helper
4. closest model + residual (`deflate=... residual=1`, patch `ZR1` at `.zippy/residual/<name>`, `deduce.make_patch`): the model with the smallest patch among the 8 closest distinct outputs and level 0; replaces `raw=1` (preflate can't model it, no helper, or empty deflate data). Stray padding bits: 7 bytes instead of the stream.
5. original - the whole document at `.zippy/original` (in LFS if the document uses LFS), only when it isn't a zip clean can read (no end record, no entries, overlapping entries, a layout the patch can't rebuild).

Phase 2 (2026-12-02): zips the pointer couldn't describe are no longer stored whole.
- Layout patch: clean writes the zip with smudge's writer from the original compressed bytes and records `(offset, len)` of every entry's data in both; `zip_layout.make_layout` diffs everything outside the data (gaps before each entry's data, the tail: zip64 records, prepended/between/trailing bytes, LFH != CD, wrong CRC) with `deduce.diff_patch` (difflib up to 256 KB, else one insert). `ARCHIVE layout=1`, `.zippy/layout`. Zip64 is read (extra field, zip64 end record); a prepended stub whose offsets were not fixed is found as unzip does (`locate`: base = EOCD offset - cd_size - cd_off).
- bzip2/LZMA: `other_methods.py`, `codec=` (libbzip2 levels; liblzma raw LZMA1 presets with the entry's own header), else the closest codec + residual.
- Names that can't be tree paths (unsafe per `safe_name`, duplicates, a name that is another part's folder): `part=<n>`, plain bytes at `.zippy/part/<n>[.ext]` (extension kept for LFS and diffs).
- Entries that can't be unpacked (encrypted, Deflate64/other methods, truncated deflate): `opaque=1`, stored bytes at `.zippy/opaque/<n>`; the writer gets them with CRC/size 0 and the layout patch restores the headers. Logged as a warning.
- Measured: suite 108 passed, 1 skipped, 4 xfailed; `--corpus playground/inputs` 36 passed; the 20,187 real documents rebuild byte-identical; 18,752 pointers identical, 1,435 differ only by phase 1's deduced parts; none uses layout/part/codec/opaque; the stub detection never triggers on them. `bench_versions.py`, 21 versions after gc, phase 1 -> 2 (helper): zip64 319 -> 65 KiB, sfx-prefix 267 -> 65 KiB (4.1 KB layout patch, mostly the stub), lzma 310 -> 85 KiB, bzip2 374 -> 85 KiB.
- Test expectations: `ZIP_STRUCTURES` in `tests/framework/documents.py` lists the features each structure must show (`layout`, `codec`, `part`, `opaque`, `residual`, `pointer`, `original`).

Rejected: a token-listing tier (the 2025 `fallback_compressor.py`): larger than raw, not delta-friendly.

Measured 2026-12-02 (`ZIPPY_DEDUCE=0` turns the search off, for measurements only):
- The 2,107 documents of the 20k set that needed preflate (§8.22), in memory, 12 processes: all byte-identical; 2,823 of 4,745 preflate parts now deduced, 920 documents no longer need the helper, preflate bytes 842 KB -> 598 KB. Clean median 29 ms -> 653 ms per document, p99 0.38 -> 4.5 s, max 1.8 -> 20.7 s (taken while another benchmark ran); smudge unchanged (~8-10 ms). Two-stage search vs every candidate on 152 sampled parts: same hits, 14% of the time.
- `tests/perf/bench_versions.py` (one ~50 KB document, 21 versions, one paragraph each, after `git gc`), old -> new: zlib 2/3/12 with helper 90 -> 85 KiB, without helper 458 -> 85 KiB (raw parts); .NET flush tail without helper 444 -> 85 KiB; full flush every 4 KB 133/162 -> 85 KiB; stored blocks with odd padding 94 -> 90 KiB. `git add` per version 0.1-0.7 s -> 0.1-2.6 s.
- Not done: reusing the previous version's model as a hint (fast, but the same bytes could then get another pointer); libdeflate/zopfli/Go producers; Deflate64 and encrypted parts (opaque, whole per version).

### Parts container
One ref `refs/zippy/parts`: commit -> tree `ab/cd/<parts tree oid>`. Append-only, merged by union, never conflicts. Fetch refspec `+refs/zippy/parts:refs/zippy-remotes/<remote>/parts`; smudge fetches the container on demand.
- **`refs/zippy/local` and `refs/zippy/staged` (done 2026-12-02 / 2026-12-07, §8.13):** a tree is kept from gc only by a zippy ref (`TREE` is text in the pointer blob). **staged:** clean records each tree it writes, once per git command (`clean_filter.NEW_TREES`, flushed by the single-file filter before it answers and by the long-running filter when git closes it), at `ab/cd/<pointer blob oid>` -> parts tree, incremental insert (`record_staged`). Covers staged-only and stashed versions and commits made without hooks. **local:** post-commit adds the commit's trees (pointers it adds or changes) to `refs/zippy/local`, then `tidy_staged` keeps in staged only entries whose tree is not in local or published and whose pointer blob the index (any stage) or a stash commit still holds - no history walk; after a plain commit nothing is left and the index is not read (20k-entry index: ~50 ms in Python when it is). Neither ref is pushed or in the refspec; both are sets (one parentless commit), updated by compare-and-swap (`git update-ref <ref> <new> <old>`, retried); `refs/zippy/parts` is also updated by CAS. pre-push adds only the pushed commits' trees to `refs/zippy/parts`; published trees leave local after each push and on every local update. `git zippy prune` drops local trees no branch, tag, remote branch, stash or reflog entry names (walk of every ref and reflog entry; manual). `verify` accepts a tree only in local or staged while REV is on no remote branch, else reports `NOT PUBLISHED`. `git zippy sync` first publishes local trees whose commits are already on the remote's branches (`--no-verify` repair). Hooks: post-commit and pre-push only, `SETUP_VERSION` stays "2"; a `post-rewrite` (and `pre-auto-gc`) hook from development builds is removed on the next setup (`RETIRED_HOOKS`). Amend and rebase reuse pointers clean already recorded; `rebase --apply` runs no post-commit, its commits are covered by staged until the next commit, then by pre-push.
- **pre-push (changed 2026-11-17, committed `7a9ecc5`):** pushes the container straight away; only when that push is rejected (the remote container moved) does it fetch, union-merge (with a fresh pygit2 handle - an object read through the pre-fetch handle can fail with "object not found") and retry, up to 3 times. No `ls-remote`/fetch on the common path.
- **The container push runs with `-c pack.useSparse=false`.** git's default since 2.27 (sparse) treats an object as already on the remote only if the remote has it *at the same path*. In this layout every version moves a document's unchanged parts to a new path, so a sparse push re-sends all of them. Measured on 10-A909 (2 MB + 780 KB images, not in LFS), one-char edit: 2.92 MiB sparse vs 8.59 KiB non-sparse (real push). The non-sparse walk visits everything the container holds: 0.12 s at 10k parts trees, 0.23 s at 30k, 0.99 s at 100k (packed, warm cache) - linear, ~3 s extrapolated at 300k.
- **Fetch has the same issue and the client cannot fix it:** a plain git server with default config sent 3,058,534 bytes for that edit; with `pack.useSparse=false` on the server 8,798; a server repacked with a bitmap (GitHub-like) 8,563. GitHub not verified; a self-hosted server should set `pack.useSparse=false` or keep bitmaps.
- The changed part itself is always sent whole (no delta: thin-pack bases are path-based too).
- Identical documents (same content, any name or branch) give the same parts tree oid, so the container holds them once; identical parts of different documents are single blobs too. The container path depends only on content, never on the document's name.
- What zippy puts in `.git`: `refs/zippy/parts`, `refs/zippy-remotes/<remote>/parts`, the `post-commit` and `pre-push` hooks, the fetch refspec and `filter.zippy.*` config, and the objects (parts trees, blobs; images under `.git/lfs/objects`). Nothing else. The filters' logs (`zippy_clean.log`, `zippy_smudge.log`) are written into the working tree; decided 2026-11-19 to keep them there.
- `git fetch` downloads every object reachable from the fetched refs, not only the refs (§8.12).
- **Against plain git** (measured 2026-11-19, `playground/review-2026-11-19.md`, `playground/perf/one_edit.py`): a one-byte edit saved by the same program adds 3-11 KB with zippy but the whole document with plain git (10-A909 +3.06 MB, test5 +12.5 MB), locally and on the origin (receive-pack unpacks pushes under `receive.unpackLimit`=100 into loose objects), until a full gc deltas the versions. After gc zippy still wins when the producer changes (26-A4298 Word -> zipfile: plain git stores it twice) and against git-lfs whole-file (9 versions of 26-A4298: 17 MB vs 157 MB), and a push sends only the changed part.
- **Storage and gc: keep git's defaults** (measured 2026-11-17, synthetic 30k-parts-tree container, 1,200 one-char edits of 10-A909; `tests/perf/bench_container.py --document <10-A909> --parts-trees 30000 --edits 1200`). An edit costs ~41 KB of loose objects until packed; automatic gc packs them at ~2.4 KB per edit (`gc.auto=100` is worse: 3.7 KB, more packs); a full `git gc` deltas versions against each other (1,200 versions well under 100 KB). gc settings don't affect push size or time.
- `safe_name` (changed 2026-11-16, committed `7a9ecc5`) also rejects `.git`, `.gitmodules` and their NTFS/HFS spellings: GitHub's fsck would reject a push containing them.
- **Considered and rejected (2026-11-16/17):** a `docs/<document path>/` layout with an oid `index/` (push ~1 KB in constant time, sparse works; rejected for the more complex three-way merge, the index, larger loose objects before gc, and a misleading "latest from any branch" view; prototype measured 1,078 bytes per one-char edit); one container ref per branch (git-style conflicts, but GitHub-side PR merges run no hooks); a hash of the document path (no gain over the path); repacking or bitmaps before push (bitmaps help only when the remote's container tip is in the bitmapped pack, which it usually is not); one ref per document (`refs/zippy/docs/<path>`: ref names can't hold every file name - spaces, `..`, `.lock`, trailing dots; loose ref files hit Windows path limits and case folding; every ref is advertised on each fetch and push, 30k+ refs; no atomic update of many refs).

### Install model (like git-lfs)
- `git zippy install` once per machine (global; `--local` per repository). It requires pygit2 and zlib-ng in that Python and records it as `zippy.python`.
- Each repository sets itself up on its first clean or smudge (hooks + refspec), so a plain `git clone` is enough. git-lfs hooks are replaced and chained; foreign hooks are left alone with a hint.
- Hooks call `sh <ext>/git-zippy hook <name>`, so the Rust binary can take over the same command line.

### `.gitattributes` (written by `git zippy track "*.docx" --lfs`)
```
*.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
```
`merge=binary`: two edits of one document conflict instead of line-merging pointers. `-text`: no CRLF conversion of pointers.

### LFS
`https://lfs.openlawlibrary.us/openlawlibrary/docx-plugin-test` - **not** `lfs-dev.openlawlibrary.biz` (sandbox).

**Which parts go to LFS (decided 2026-11-19): `jpg,jpeg,png` by default; EMF stays in git.**
- LFS stores and transfers a part's bytes as they are: uncompressed, never deltified. A git blob is zlib-compressed, and gc can delta versions. So a format that compresses well costs more in LFS, and one that is already compressed costs about the same.
- EMF (Windows Enhanced Metafile) is a list of drawing records, often with uncompressed bitmaps inside, so it compresses well: in `playground/inputs` 6.76 MB raw, 2.50 MB deflated (2.7x). In LFS it would cost 6.76 MB of storage and download per version; as a git blob about 2.5 MB. The same holds for WMF, BMP and TIFF (none was in the default list; WMF parts in the corpus are a few KB). PNG and JPEG are already compressed: LFS costs at most what the producer's deflate saved (26-A4298's JPEGs, deflated ~10% by Word: +5.2 MB, +30% in total; 10-A909's PNGs, stored: nothing).
- What LFS gives in return: a part in git is fetched by every clone, every version of every document on every branch (§8.12); a part in LFS only when a document using it is checked out. So the trade is repository size and transfer (git, for compressible data) against clone size (LFS, for large parts). For EMF the 2.7x weighs more; a project that wants EMF in LFS anyway lists it: `zippy-lfs=jpg,jpeg,png,emf`.
- Repositories whose `.gitattributes` has a bare `zippy-lfs` (= the default list) re-split documents with EMF on their next clean, so those show as modified once; an explicit list is unaffected. A rule by content instead of extension was considered (2026-12-07) and left for later: on the 20k set images are 23.5 MB of LFS next to a 277 MB pack (480 png/jpg parts, 68% under 64 KB), so it would change little. If repository size is the priority, the candidate is size-only: images in git, parts >= 50 MB to LFS. Any such rule must depend only on the part's bytes (it changes the pointer) and, like profile names, never change in place.

### Clean fast path (decided 2026-11-20)
When the bytes being cleaned are the ones the index's pointer for that path describes, clean returns that pointer as it is (`clean_filter.kept_pointer`) instead of unpacking and fitting the document again.
- Why: git re-runs clean whenever a file's stat data changed, not only its content - `git status` after antivirus, indexers, OneDrive/Dropbox or a copy of the repository touched the files, `add -A`, `commit -a`, stash, `add --renormalize`. Measured: `git status` after touching 6 documents (27 MB) 1.82 s -> 0.53 s; 26-A4298 alone 1.28 s -> 0.10 s; a 10 KB document 0.09 -> 0.08 s (Python start-up is all that is left; the Rust filter removes that, §10). The suite with `--corpus` went from ~2 min to 72 s.
- Conditions, all required: `ZIPPY_FULL_CLEAN` unset; a stage-0 index entry for the path that is a pointer this build can parse (an unknown major is refused); its HASH equals the input's sha256; its TREE is a tree in the object store; and the tree splits parts between git and LFS as the current `zippy-lfs` attribute would (`_split_matches`: names and sizes from object headers, plus the bytes of blobs small enough to be LFS pointers). Anything else, or any error: the full clean.
- Safe because HASH is the sha256 of the exact document bytes, the pointer was verified when it was made, and smudge still checks every rebuild against HASH. An edited document has another hash; a conflicted path has no stage-0 entry.
- Consequence: after an upgrade that chooses other profiles, unchanged documents keep their pointers (nothing shows as modified). To re-clean everything: `ZIPPY_FULL_CLEAN=1 git add --renormalize .`
- Tests: `tests/integration/test_clean.py` (a valid hand-made pointer is kept, `ZIPPY_FULL_CLEAN=1` replaces it; a `zippy-lfs` change still re-splits, both ways).

### Failed documents (decided 2026-12-08)
Requirement: every document is handled separately; one document's failure never affects another, and failures are reported once the whole command is done.
- Why the filter can't report failure to git: git dies at the first failed file of a required filter, delayed or not (`fatal: <path>: smudge filter zippy failed`), and leaves the command half done. Measured with a toy filter on git 2.34: a failed `switch` wrote the other files but left HEAD and the index on the old branch (then `switch` refuses, only `checkout -f` recovers); a failed clone or `reset --hard` left the index empty.
- So smudge never fails toward git: a document it can't rebuild (missing parts, offline LFS, HASH mismatch, unknown version) gets its pointer text and status success. git finishes: HEAD, index and every other document are right, `git status` is clean. The long-running filter collects the failures and prints one report when git closes it (`smudge_filter.failure_report`: path + first line of the reason, then "fix the cause, then git zippy checkout"); the single-file filter reports per document. Never a wrong document: the pointer text is not a document.
- Clean passes pointer text through only when it is byte for byte the stage-0 index blob of that path (`clean_filter._is_index_pointer`), so unrelated commands that re-check those files work. Edited, copied or conflicted pointer text is still refused. Clean failures still fail `git add` (nothing staged: the safe outcome).
- Exit code: the git command exits 0. `git zippy verify` without REV reports `POINTER TEXT <path>` and exits 1 (for CI); `git zippy checkout` rebuilds them and exits 1 while any remain.
- Tests: `test_filter_process.py::test_failed_documents_do_not_stop_the_others` (4 documents, 2 failing, offline `switch`, every mode), `test_collaboration.py::test_push_without_hooks_is_caught_and_repaired` (the clone finishes, `git zippy checkout` after `sync`), `test_pointer_text_is_kept_only_when_unchanged`.

### Long-running filter (done 2026-11-20, committed `7b4c535`)
`git zippy install` sets `filter.zippy.process` = `"<python>" "<ext>/filter_process.py"`; git prefers it to clean/smudge (git 2.11+). One Python process per git command instead of one per document: imports, pygit2 and the repository handle are paid once. The per-file work is unchanged (`clean_filter.clean_bytes`, `smudge_filter.smudge_bytes`).
- Protocol: gitattributes(5) "Long Running Filter Process", version 2, capabilities clean, smudge, delay. A reply is built completely before its first byte is sent. A failed clean answers `status=error` (git fails that path, as with exit 1); a failed smudge answers success with the pointer text (§4 Failed documents). fd 1 is moved to a private descriptor and pointed at stderr, so a stray print or subprocess cannot corrupt the stream.
- Logs (changed 2026-11-23): `zippy_clean.log` / `zippy_smudge.log` in the working tree as before, but warnings and errors only, and the file is created on the first message (a quiet run leaves none). `ZIPPY_LOG=info|debug` brings the detail back (`utils.configure_logging`, also used by the single-file filters). At DEBUG the 20k-document repository grew 166 MB of logs after one add and a few checkouts.
- Delayed checkout - **opt-in since 2026-11-23** (`ZIPPY_JOBS=N`, N > 1; default 1 = delay not offered to git). On the 20k real documents (§8.22) 8 threads made a full checkout 2.3x slower (387 s vs 168 s) and used 6x the real memory (557 vs 90 MB anonymous): the parts are small (~10 KB, ~100-200 us of C work per pygit2 read or deflate call, Python in between), so threads mostly hand the GIL back and forth: measured 1.0x for pygit2 reads and 0.4x for the msword compressor with 8 threads, though the compressor scales 4.6x on 200 KB parts (profile analysis in the 20k report, §8.22); the best setting found was only 10% faster than serial. The 64 KiB threshold and the corpus gain below came from 36 large documents and do not carry over. A process pool (each with its own repository) is the candidate if parallel checkout is wanted in Python; in Rust, threads.
- How it works when enabled (git offers `can-delay=1` on checkout, clone, reset --hard, switch): a document whose parts tree is local and whose parts total >= 64 KiB (`ZIPPY_DELAY_MIN`) is rebuilt in a thread pool and handed over when git asks (`list_available_blobs`). Each thread has its own pygit2 handle.
- Not delayed: a missing parts tree (smudge fetches the container; parallel fetches raced - a small fetch writes loose objects one by one, and another worker read a root tree whose subtrees were not written yet: found by the suite); documents under 64 KiB of parts (delaying costs ~0.5 ms each, more than a small rebuild: 300 small documents 0.37 s serial, 0.51 s all delayed; corpus 1.25 s at 64 KiB, 1.92 s at 256 KiB because LFS images count only as pointers).
- Memory: git sends every smudge request before collecting any delayed blob, so finished documents wait; past 256 MiB (`ZIPPY_DELAY_MEMORY`) they wait in a temporary folder `.git/zippy-delayed-*`, removed when the process ends.
- Failed documents: see §4 "Failed documents" (the same in every mode since 2026-12-08). Before, git died at the first failed file, delayed or not; delayed checkout announced failures last so the others were written first (2026-12-07).
- Measured 2026-11-20 (`tests/perf/bench_filter.py --small 300 --corpus playground/inputs`, median of 3, Linux/WSL, 12 cores, git 2.34.1). Seconds, single-file filters / process / process with delay (8 threads, now opt-in):

  | | 300 small (1.1 MB) | 36 corpus (122 MB) |
  |---|---|---|
  | `git add -A` (full clean) | 25.5 / 0.80 / 0.80 | 9.8 / 6.8 / 6.8 |
  | `git status` after touching all (fast path) | 24.6 / 0.23 / 0.23 | 3.1 / 0.31 / 0.31 |
  | `git checkout -- .` (smudge) | 23.6 / 0.37 / 0.38 | 5.2 / 2.3 / 1.25 |

  ~80 ms of start-up per document is gone: 30-100x for small documents; at 30k documents the §10 estimate of ~50 minutes for a full checkout or a `git status` after every mtime changed becomes about 25-40 s of filter time in Python. Clean of large documents is compute-bound (profile fitting) and gains only the start-up; it has no parallel mode in the protocol (git cleans one file at a time).
- Tests: `tests/integration/test_filter_process.py` runs many documents (edit, switch, reset --hard, checkout of deleted files, status after touch, fresh clone) and a failing document in four modes: as installed (no delay), every document delayed (`ZIPPY_JOBS=4 ZIPPY_DELAY_MIN=0`), delayed and spilled (`ZIPPY_DELAY_MEMORY=0`), single-file filters (a `GIT_CONFIG_GLOBAL` without `filter.zippy.process`; an empty `-c filter.zippy.process=` does not fall back, git then fails). The rest of the suite runs the process filter as installed. `test_logs_only_on_request`: no log file by default, detail with `ZIPPY_LOG=debug`.

## 5. Constraints

- **Byte-identical checkout**: smudge never writes a document unless sha256 == HASH; otherwise the file gets the pointer text and is reported (§4 Failed documents).
- **Deterministic clean**: the same document must give the same pointer, or `git status` shows unchanged documents as modified. So the helper and zlib-ng must be on every machine that adds documents. The fast path (§4) keeps an unchanged document's pointer even where a full clean would now differ; a document added for the first time always gets the full clean.
- Smudge never searches; the pointer names everything.
- Windows: paths with spaces, `core.autocrlf=true`, Git Bash and GUI clients.
- No real documents in the public repository; the suite takes them via `--corpus` / `$ZIPPY_CORPUS`.
- preflate-rs is pinned (`=0.7.6`); pointers record the version and smudge refuses any other.
- Old names are gone for good: `filter=docx`, `docx-lfs=`, `refs/docx/*`, `DOCX-POINTER`, `docx-preflate`, `configure_git_repo.sh`.

## 6. Setup (Linux / WSL)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install pygit2 zlib-ng pytest pytest-xdist
cargo build --release --manifest-path <ext>/preflate-helper/Cargo.toml
export PATH="<ext>:$PATH"
git lfs install
git zippy install
git zippy env          # nothing MISSING; zlib-ng 2.2.x; fallback preflate-rs/0.7.6
```
In a test repository: `git zippy track "*.docx" "*.odt" "*.epub" --lfs`, `.lfsconfig` with the LFS URL above, then add documents. Useful checks:
```bash
git zippy verify && git status --short
git grep -h --cached '^PROFILE' | sort | uniq -c        # profiles used
git grep -c --cached ' preflate='                        # parts on the fallback
git grep -c --cached ' deflate='                         # parts with a deduced model
git grep -c --cached ' residual=1'                       # parts with a residual
git grep -l --cached '^PROFILE original'                 # stored whole
git grep -l --cached 'layout=1'                          # layout patch
git grep -c --cached ' opaque=1'                         # parts kept as stored bytes
# bytes the next push would send (branch + container, as the hook does):
printf '%s\n' HEAD refs/zippy/parts '^origin/<branch>' '^refs/zippy-remotes/origin/parts' | git -c pack.useSparse=false pack-objects --revs --stdout --thin --delta-base-offset | wc -c
```

## 7. Test suite (`tests/`, see `tests/README.md`)
Black-box pytest: it drives only `git` and `git zippy` and never imports the extension, so it tests the Rust binary unchanged (`--zippy DIR --zippy-install=""`). Fixtures follow taf's and platform's tests: per-test origin (bare, `file://`) and client directories, the indirect-parametrized `pushed_repo` (like taf's `origin_auth_repo`), `SetupManager` + tasks. Isolated HOME, `GIT_CONFIG_NOSYSTEM=1`; Git LFS uses its built-in `file://` transfer, so no LFS server. Documents are generated (`tests/framework/documents.py`); real ones only via `--corpus`.
```bash
pytest tests -n auto [-m "not slow"] [--corpus DIR] [--autocrlf true] [--seeds N --steps N] [--zippy DIR]
```
- Layers: `integration/test_roundtrip.py` (kinds x producers, LFS, odd names, many documents, clean clone, new extension), `test_branches.py` (switching, delete, re-add, rename), `test_collaboration.py` (races, conflicts, held-back branch, push-size budget, clone before install, container overwritten on the origin), `test_history.py` (amend, rebase, cherry-pick, merge, reset, force-push, gc, v1/v2/v3), `test_local_ref.py` (§8.13: unpushed versions stay local, branches publish one at a time, prune and the reflog, staged versions, stash across gc, staged version replaced before the commit), `test_partial_clone.py` (§8.12: CI clone of commits only), `test_known_gaps.py` (strict xfails: §4 fetch size from a default server, local-path clone (accepted: `refs/zippy/parts` arrives with the next fetch)), `scenarios/test_random_operations.py` (random actions of three users against the invariants).
- Pushed bytes are counted by a `remote.origin.receivepack` wrapper (branch and container push; not LFS). Push-size budget 12 KB for a one-char edit of a 1.3 MB document; measured ~4.1 KB; with a sparse container push 67 KB (images in LFS) to 1.27 MB, so the test catches a regression of §4.
- Status 2026-11-20 (Linux, git 2.34.1, git-lfs 3.0.2): 75 passed, 4 xfailed, 1 skipped (corpus) with `-n auto` (12 cores); with `--corpus playground/inputs` 111 passed, 4 xfailed in 72 s; 16 random seeds x 30 steps. On 2026-11-19, after the review session: 24 random seeds x 30 steps with the new operations; all 36 `playground/inputs` documents with `--corpus`, now also re-cleaned after a touch (determinism). Added: zip structures ported from the playground suite, fetch size (`remote.origin.uploadpack` counter), `--no-verify` push caught at checkout and repaired by `sync`, stash, reset --soft/--mixed, shared image stored once, a 150-character name; `tasks.stage` guards same-size edits against git's stat cache (one flaky failure seen before it). Review notes: `playground/review-2026-11-19.md`. Before that: 54 passed, 4 xfailed, 1 skipped (corpus), ~60 s with `-n 8`; on 2026-11-18 also `--autocrlf true`, 40 random seeds x 30 steps, and the 36 documents in `playground/inputs` via `--corpus`. pytest 9.2 and pytest-xdist are installed in `~/new_workspace/.venv`: `~/new_workspace/.venv/bin/python -m pytest tests -n auto`.
- Rules: never import the extension (git commands only); a known problem is a strict xfail in `test_known_gaps.py`; when behaviour changes, change the extension or one test's expectation, not the framework.
- Interpretations to confirm with the user: case 5 "overriding existing ref" is tested two ways (a branch moved by reset/force-push/`branch -f`; the origin's container set back to an older commit); case 12 ".lock" as `x.lock.docx` and a `dir.lock/` folder.
- **Next (testing session):**
    1. Windows run: the list below; also the receive-pack wrapper and launcher under Git Bash.
    2. Random scenarios: add force-push; `switch` rarely has another branch to go to.
    3. Not covered yet: LFS over HTTP (only git-lfs's `file://` transfer is used; port `helpers/lfs_server.py` from `playground/tests.zip`, or the real `lfs.openlawlibrary.us`), GitHub-side behaviour (PR merges run no hooks; fetch size, §8.10), partial clone (§8.12), shallow clone.
    4. Opt-in `tests/perf/` for `playground/perf/` (`compare.py`, `one_edit.py`); the §4 container measurements are in `tests/perf/bench_container.py`.

Not yet run on Windows. Proposed but not implemented - the ones expected to fail or differ on Windows first:
- part names invalid on Windows (`? * < > | "`, trailing dot or space, `CON`/`NUL`) and part names differing only in case: since clean and smudge work in memory (no temp folder), part names never touch the file system, so these should now give the same pointer on every OS - to confirm on Windows. `safe_name` keeps rejecting `:` and `\` everywhere (decided 2026-12-02; since phase 2 such a part goes to `.zippy/part/<n>`, the document is no longer stored whole)
- partial clone (`--filter=blob:none`): libgit2 can't lazy-fetch (§8.12)
- GUI clients (VS Code, GitHub Desktop, TortoiseGit): PATH, `sh`, quoting
- interactive rebase creating new document versions (post-commit may not run)

## 8. Open questions


5. **Golden pointers** (to decide where). A golden pointer is the pointer an earlier, trusted run produced for a document, saved as a file; the test cleans the document again and requires byte-for-byte the same pointer. It catches any change in what clean writes - profile choice, DEFAULTS, ENTRY attributes, LFS split - which the roundtrip tests miss: they only check that the rebuild is byte-identical, and one document has many pointers that rebuild it exactly (a part as `msword`, as another profile with `breaks=`, as `preflate=` corrections, as `raw=1`; images in LFS or in git; the whole document as `original`). Two kinds of change pass the roundtrip tests and only a golden pointer catches them: (a) a quality regression - parts that used to match a profile now fall to preflate, raw or `original` (bigger, needs the helper); (b) a different but equally good choice - another profile ranking or DEFAULTS tie-break. Either way the same document gets another pointer on another version: two people adding it get different pointers (a `merge=binary` conflict, no dedupe), `ZIPPY_FULL_CLEAN`/`--renormalize` shows unchanged documents as modified (the fast path hides this otherwise, §4), and the Rust rewrite's pointers must equal Python's. Why not in this repository: pointers of real documents reveal part names, sizes, sha256, timestamps and archive comments - information about private documents. Proposal: keep them next to the corpus, outside this repository (`<corpus>/.golden/<name>.pointer`, or in `docx-plugin-test`); `--corpus DIR` compares when `DIR/.golden` exists, and `--update-golden` rewrites them. Pointers of the generated documents (`tests/framework/documents.py`) can be golden files in this repository, if generation is deterministic.
6. **Producers without samples yet: Google Docs, Apple Pages .docx export, WPS/OnlyOffice** (need the apps or accounts; `playground/inputs/test_libre_office.odt` says `LibreOffice/26.8.0.3$Windows` in `meta.xml`, not WPS; the 20k set is Word, plus 17 from Outlook and ~380 without `Application`). Made locally 2026-12-02 by re-zipping the 18 parts of `10-A204.docx` (no samples committed; script and outputs only in a session scratchpad), all byte-identical:

   | Producer | PROFILE | other parts | clean |
   |---|---|---|---|
   | Node 24 built-in zlib (Chromium's fork, `1.3.2.1-motley`), level 1 | python-docx | 15 preflate, 3 breaks | 2.5 s |
   | same, level 6 (default) / 9 | word-web | 3-7 deflate=, 3-8 preflate | 2.3-2.4 s |
   | .NET 6 `ZipArchive` on Windows (zlib-intel), Fastest | python-docx | 15 preflate, 3 breaks | 2.6 s |
   | same, Optimal (default) | infozip-9 | 15 preflate | 3.3 s |
   | .NET 6 on Linux (system zlib), Optimal / Fastest | python-docx / fallback | - / 18 deflate= | 0.2 / 1.1 s |

   So Chromium's zlib and zlib-intel (same SIMD lineage: at level 1, 12 of 18 parts are identical byte for byte) are not reproduced by any profile or by `deduce.py`, and depend on the helper. Candidates: a profile per fork (bundle or port Chromium zlib's deflate), or extend the deduce search. Node libraries that use pako (JSZip, the `docx` package) are plain zlib; Node's own zlib is used by archiver/yazl. Open XML SDK writes through `ZipArchive`, so the .NET rows stand for it.

<!-- Numbers kept stable for references: 7 (parts over the host's size limit) removed 2026-12-02, none of the 20k documents comes near it; 8 (container push size) and 9 (storage and gc) are settled, see §4 Parts container and §6. Removed 2026-12-07: 14 (perf scripts, now tests/perf/bench_container.py, §10), 16 (duplicate part names, part=<n> since phase 2, §4), 17 (measurements against plain git, now in §4 Parts container), 18 (plain-blob documents, merged into 15), 19 (small fixes, done), 20 (LFS rule by content, left for later, §4 LFS), 21 (clean fast path, done, §4). -->

10. **Container follow-ups.**
    - `git zippy log <doc>` / `git zippy diff <doc> [rev rev]` from the pointers: `git log -- <doc>` lists versions, `git diff <TREE a> <TREE b> -- word/document.xml` compares parts (Word writes `document.xml` on 1-2 lines: `--word-diff` or a pretty-printing textconv).
    - Verify fetch size against GitHub (§4): to test on the GitHub server.
11. **Removing a document from history (`git zippy forget`, to design).** Needed for a sensitive document committed by mistake; `git filter-repo` on the branches alone does not help, the parts stay in the container every clone fetches. Not a matter of dropping one container commit: container commits are cumulative snapshots, so the parts tree is in every container commit from the one that added it to the tip. The tool must:
    - rewrite each of those container commits without the tree (every later container hash changes) and force-push `refs/zippy/parts`;
    - stop other clones from bringing it back: their local containers still hold it and the union merge would re-add it on their next push - a tombstone list honoured by the merge and pre-push, plus a reset of every clone's local container;
    - deal with the branch pointers that name the tree (they no longer check out): rewrite the branch history too (`filter-repo`) or agree on a replacement;
    - delete the document's LFS objects on the LFS server separately; GitHub keeps unreachable objects (and cached views) until its support purges them, as with any sensitive-data removal.
12. **Clones fetch the whole container.** `git fetch` downloads every object reachable from the fetched refs, not just the refs (`git ls-remote` is refs only). The refspec and smudge's on-demand fetch bring `refs/zippy/parts`, i.e. every version of every document (LFS images excepted: only their pointers). `--depth 1` does not help: the container's newest commit already holds every tree. Matters for CI and one-document checkouts: at 300k versions likely hundreds of MB to a few GB (the synthetic 100k container was 165 MB with small documents). The container is shared by all branches, so a clone or fetch also brings the versions of branches it never checks out (fetching a branch alone is cheap: commits and pointers only). The container's commit chain can't be fetched without its trees, and partial clone filters (`--filter=tree:0`, `blob:none`) don't help because libgit2 can't fetch missing objects later. Only the first fetch is large; later ones bring what anyone pushed since. Options:
    - fetch parts trees by oid when smudge needs them (`git fetch origin <oid>`; check GitHub's support for fetching trees by oid). The container ref then only keeps the trees alive on the server. Costs: one batched fetch for a checkout of many documents, and an explicit prefetch for offline work;
    - accept and document the cost.
    - **CI that validates history without documents - works today, tested 2026-12-02.** `git clone --filter=tree:0 --no-checkout <url>` + `git fetch --filter=tree:0 origin +refs/zippy/parts:refs/zippy-remotes/origin/parts`: commits only (plus `main`'s root tree, 114 bytes, which clone fetches even with `--no-checkout`), no smudge runs. Every commit of the branches and of the container re-hashes to its oid with no lazy fetch. GitHub (`docx-plugin-test`): 27 commits + 1 tree, 40 KB, ~6 s; a full fetch of the branches and container is 2.4 MiB. Test: `tests/integration/test_partial_clone.py` (origin with `uploadpack.allowFilter`). The validator must read commits only (a tree or blob read would lazy-fetch, or fail in libgit2/pygit2). Done: documented in `docs/how-to/clone-history-for-ci.md`; nothing more needed for this use case.
    - **Partial clone with a checkout** (to decide; background 2026-12-01, not tested). `git clone --filter=blob:none` gets commits and trees but fetches blobs only when git itself needs them (the promisor remote fetches by oid). git does fetch the *pointers* on checkout, before handing them to smudge. Smudge then reads parts through pygit2 (libgit2), which knows nothing about promisors: a missing part blob is just "object not found". On top, the container fetch smudge runs (`fetch_for_tree`) inherits the clone's filter (`remote.origin.partialclonefilter`), so it brings the container's trees but no blobs - smudge would fail on every document. `--filter=tree:0` is worse (parts trees missing too). Options:
        - **detect and refuse** (cheap): smudge/`env` check `extensions.partialclone` and say "zippy does not support partial clone; clone without --filter". Today the user gets a confusing missing-object error.
        - **support it** (fixes much of the clone size above): before rebuilding, smudge lists the parts tree's blob oids, checks which are missing (`odb.exists` does not trigger a fetch), and fetches them in one batch the way git's lazy fetch does (`git -c fetch.negotiationAlgorithm=noop fetch --no-tags --filter=blob:none origin <oid>...`, or piping the oids to `git cat-file --batch`, which lazy-fetches). A clone would then hold the container's trees but only the blobs of documents actually checked out. To check: GitHub allows fetching blobs by oid (it supports partial clone, so it should); pre-push in a partial clone (the non-sparse walk may hit missing blobs: `pack-objects` must treat promisor objects as present on the remote, not lazy-fetch them); `verify`, which reads blobs.
        - Recommendation: detect-and-refuse now (small), support together with the options above.
13. **Unpushed versions reach the remote - done 2026-12-02 (`refs/zippy/local`, §4 Parts container).** Decided: local staging ref. Why it is needed: a committed tree is not kept alive by its branch (`TREE` is only text in the pointer blob), so only a zippy ref keeps it from gc; before, that ref was the pushed container. Tests: `tests/integration/test_local_ref.py` (the former strict xfail `test_unpushed_versions_stay_local` now passes). Open: pushes that bypass hooks still need `git zippy sync` (`verify` reports `NOT PUBLISHED` and prints the likely cause and that fix); the prune of unreachable trees is a manual command. Uncommitted versions - done 2026-12-07 (`refs/zippy/staged`, §4): before, a staged-only tree was in no zippy ref (saved only because `git commit` re-cleans the unchanged file) and a stashed one was lost after gc (`git stash pop` failed in smudge). Options weighed: a stash-only fix (scan stashes whenever zippy runs: small, but staged-only versions stay open and a stash is safe only if zippy runs before gc); clean-time recording into `refs/zippy/local` (covers everything, but local then collects every intermediate `git add` and needs a history-walking prune, e.g. from a `pre-auto-gc` hook); chosen: clean-time recording into a separate `refs/zippy/staged`, tidied by post-commit without a history walk, no extra hook, `post-rewrite` dropped. Tests in `test_local_ref.py`: staged before any commit and commit without hooks, stash across a commit and `gc --prune=now`, a staged version replaced before the commit.

<!-- gap: removed item(s) 14 -->

15. **Files with `filter=zippy` in the wrong form.** Two mirror cases; both come from a machine or tool without zippy.
    - **Pointer text on disk** - done 2026-12-08 (§4 Failed documents): clean passes it through when it is exactly the index's pointer for that path; any other pointer text is refused. Example: Ana clones without zippy, installs, then `git add notes.txt` re-checks `report.docx` (pointer text): clean returns the index's pointer, the add succeeds.
    - **A document committed as a plain blob** (to do). A `.docx` committed without zippy (a machine without it, the GitHub web upload) checks out byte-identical, because smudge passes non-pointer bytes through. But every clone shows it modified, and `verify` reports "0 pointer(s), 0 problems". verify should list paths with `filter=zippy` whose blob is not a pointer.
        Example: Ben uploads `contract.docx` through GitHub's web UI; the commit holds the 2 MB document itself. Every clone checks it out fine, but `git status` shows `M contract.docx` (clean turns it into a pointer, which differs from the committed blob), and `git zippy verify` says "0 pointer(s) at HEAD: 0 ok, 0 problem(s)". A test belongs in `test_roundtrip` (commit with `GIT_CONFIG_GLOBAL` pointing at a config without zippy, see `clone_without_zippy`).

<!-- gap: removed item(s) 16, 17, 18, 19, 20, 21 -->

22. **20k real documents, offline (2026-11-23..26).** The 20,187 `.docx` of a private legal-document repository (not to be named or committed here; copies and the full results, including what used to be in this item, in `~/new_workspace/zippy-dc-offline/REPORT.md`).
    - Conclusions: all rebuild byte-identical, per document and through git; pointers are deterministic; none stored whole. Profiles: msword 88%, sharepoint-fast 9%, the rest under 2%. Through git (after the 2026-11-25 speed-ups): add 210 s, checkout 116 s, `file://` clone 236 s, status after touching all 24.5 s; 896 MB of documents -> 277 MB pack + 23.5 MB LFS. Threads don't speed Python up (the GIL); separate processes give 3.4x at 8, so Rust should use threads.
    - Open: 2,107 documents (10%) needed preflate for some part, 1,671 of them sharepoint-fast (88% of that profile's documents, mostly `word/document.xml`); corrections are tiny (median 64 B), so the profile looks like a near miss for this producer. The deduce search (2026-12-02, §4) removed the helper from 920 of them; improving the profile would remove most of the rest.

## 9. Working agreements (from the 2026-11-18 session review)
- State the deciding priorities before a design is built (e.g. "repo size, UX and performance; not network"); compare options against them first. The `docs/<path>` layout was built and reverted for lack of this.
- Paste referenced material (case lists, suggestions) in the same message that refers to it.
- Test cases: one line of expected behaviour each, unique numbers.
- Commit work in progress to a branch; never leave it only in a session or the scratchpad. Say "committed" only after `git log -1` shows it. Claude commits only when asked.
- One topic per session, with this file as the handoff; when asking for notes, say what is decided and what is open.

## 10. Rust rewrite (agreed, not started)
- One `git-zippy` binary including the helper, prebuilt per platform; hooks call `git zippy` via PATH.
- Long-running filter (`filter.zippy.process`): done in Python 2026-11-20 (§4 "Long-running filter", with measurements); the Rust binary keeps the same protocol and the delay rules (only local trees, a size threshold, spill past a memory budget), and can make delay the default since its threads run in parallel - re-measure on the 20k set (§8.22). Before it: clean 0.09-0.14 s and smudge 0.08-0.10 s for a small document, mostly start-up; at 30k documents a full checkout, or `git status` after every mtime changed, ~50 minutes serially.
- zlib (libz-sys, static) incl. deflateTune for msword; zlib-ng 2.2 for word-web.
- Generic zlib parameter search before preflate (pointers that don't depend on a preflate version); per-tier counts in the clean log for the 30k scan; cache keyed by part sha256 + profile; zip64. (In-memory unpack and rebuild is already done in Python.)
- Only if the scan shows a need: preflate after trimming trailing bytes or junk padding bits; Huffman tables + matches without literals for streams preflate rejects; a port of Info-ZIP's deflate (-1/-3, images at -6).
- Compare against the Python numbers with the same scripts before and after: `tests/perf/bench_container.py` (container storage under gc, push size; the §4 numbers came from it), `bench_filter.py` (filter start-up and throughput), `bench_versions.py` (versions of unusual producers), and the 20k set (§8.22).
- Remote measurements on the 20k set (push, fetch, clone against GitHub and the LFS server): with the Rust build (moved from §8.22).
- Optimization point: protecting uncommitted versions (§4 Parts container, `refs/zippy/staged`). In Python, clean adds one ref update per git command and post-commit reads the index ids when uncommitted versions remain (~50 ms at 20k entries); in Rust both should be a few ms (read the index once, incremental tree writes). Measure with the 20k set.
- Reference: an Aspose 17 MB document takes ~2.2 s to clean and ~1.4 s to smudge; ~0.13 s per document was Python and pygit2 start-up (gone with the long-running filter).
