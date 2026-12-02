# Pointer file format 1.0

For each tracked document, git stores a pointer: a UTF-8 text file with one fact per line. `pointer_format.py` holds the full specification, the writer and the parser.

## Example

```
ZIPPY-POINTER placeholder - this repository stores documents unpacked with git-zippy; run 'git zippy install', then 'git checkout -- .' to get the real file
VERSION 1.0
TREE be10c2f9ce2dfb27c12dd4b063685180d95e04eb
HASH da7da6feb0040ed37ce506aa4e8af859fedb97de87a5212b615bd97bdc6df544
PROFILE msword
FALLBACK preflate-rs/0.7.6
DEFAULTS ver=20 flags=0 method=8 time=0 date=33 made=45 cdver=20 cdtime=0 cddate=33 iattr=0 eattr=0 dd=0 lextra= cextra= comment=
ENTRY [Content_Types].xml
ENTRY word/document.xml flush=27118,40102
ENTRY customXml/item1.xml flags=6 profile=sharepoint-fast breaks=812
ENTRY word/settings.xml deflate=zlib-1-7-15-0 events=6589PS
ENTRY docProps/app.xml preflate=AAAECgAEIAFM...
ENTRY word/odd.xml deflate=zlib-0-8-15-0 residual=1
```

## Lines

Lines appear in this order.

| Line | Required | Content |
|---|---|---|
| `ZIPPY-POINTER ...` | yes | Fixed notice for people who see a pointer instead of a document |
| `VERSION <major>.<minor>` | yes | Always the second line |
| `TREE <oid>` | yes | Git tree holding the unpacked parts |
| `HASH <sha256>` | yes | SHA-256 of the exact document bytes; smudge refuses to write a document that doesn't match |
| `PROFILE <name>` | yes | The compression profile most parts use, or `fallback`, or `original` |
| `FALLBACK preflate-rs/<version>` | when any entry has `preflate=` | The preflate-rs version that made the corrections |
| `ARCHIVE [comment=<hex>] [layout=1]` | when the zip has a comment or a layout patch | The archive comment; `layout=1`: the patch from the writer's output to the original zip's headers and extra bytes is at `.zippy/layout` |
| `DEFAULTS <field>=<value> ...` | yes, except for `original` | Header values an `ENTRY` doesn't repeat |
| `ENTRY <name> [<field>=<value> ...]` | one per zip entry, in archive order | Entry name and anything that differs from `DEFAULTS` |

A `PROFILE original` pointer has only the first five lines; the document is stored whole at `.zippy/original` in the parts tree.

## Header fields

Used on `DEFAULTS` and, where they differ, on `ENTRY`:

| Field | Zip header value |
|---|---|
| `ver` | Version needed to extract (local header) |
| `flags` | General purpose bit flags |
| `method` | Compression method (0 stored, 8 deflate) |
| `time`, `date` | DOS modification time and date (local header) |
| `made` | Version made by |
| `cdver` | Version needed to extract (central directory) |
| `cdtime`, `cddate` | DOS time and date (central directory) |
| `iattr`, `eattr` | Internal and external file attributes |
| `dd` | Data descriptor after the data: 0 none, 1 without signature, 2 with signature |
| `lextra`, `cextra` | Extra field bytes (local, central) |
| `comment` | Entry comment |

`DEFAULTS` holds each field's most common value; a tie goes to the first entry in archive order.

## Entry fields

At most one of `flush=`/`breaks=`, `preflate=`, `deflate=`, `codec=`, `opaque=` and `raw=` appears on an entry.

| Field | Meaning |
|---|---|
| `profile=<name>` | This part uses another profile than the `PROFILE` line. Never combined with `preflate=`, `deflate=` or `raw=`. |
| `flush=<gaps>` | Word: uncompressed offsets of the full flushes inside the part |
| `breaks=<gaps>` | Other producers: uncompressed offsets where blocks were cut early |
| `preflate=<base64>` | preflate-rs corrections for this part |
| `deflate=<engine>-<level>-<memLevel>-<windowBits>-<strategy>` | A compressor model clean deduced for this part; engine `zlib` or `ng` (zlib-ng 2.2) |
| `events=<gaps>` | With `deflate=`: where the producer flushed. Each gap is followed by the flushes at that offset: `B` Z_BLOCK, `P` partial, `S` sync, `F` full |
| `codec=<name>` | A bzip2 or LZMA part: `bzip2-<level>` or `lzma-<preset>[e]-<header hex>` |
| `residual=1` | With `deflate=` or `codec=`: the model is close but not exact; the patch to the original stream is at `.zippy/residual/<name>` (`.zippy/residual/.zippy/part/<n>` with `part=`) |
| `part=<n>` | The entry's name can't be a path in the tree (a duplicate, `..`, `.git`, another part's folder); its plain bytes are at `.zippy/part/<n>[.ext]`. `n` is the entry's position, from 0 |
| `opaque=1` | The entry can't be unpacked (encrypted, unsupported method, damaged); its stored bytes are at `.zippy/opaque/<n>` |
| `raw=1` | Read but no longer written: the original compressed bytes are at `.zippy/raw/<name>` |

`flush=`, `breaks=` and `events=` list gaps: the first number is the offset from the start of the part, each next one the distance from the previous one.

## Encoding

- **Names:** bytes outside printable ASCII, space, and `%` are written as `%XX`.
- **Byte fields:** lowercase hex. A run of 4 or more zero bytes is written `(N)`.

## Versioning

- A minor version may only add information an older reader can safely ignore without rebuilding different bytes.
- Anything that changes how a document is rebuilt is a new major version.
- A reader refuses a major version it doesn't know.
- Profile names are part of the format: a profile is never renamed or changed; a new one gets a new name.

> **Beta:** pointers are not kept backwards compatible during beta. Repositories are reset instead.
