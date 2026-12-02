# Compression profiles

A profile names the compressor settings that reproduce a part's compressed bytes exactly. Each pointer records the profile of every part, so checkout rebuilds each part once, without searching.

## Profiles

| Profile | Compressor | Producers |
|---|---|---|
| `python-docx` | zlib level 6, memLevel 8 | python-docx, Python `zipfile`, LibreOffice, Java (Apache POI, docx4j), JSZip, pandoc, Info-ZIP `zip -6` text parts |
| `msword` | Word's tuned zlib with full flushes | desktop Word |
| `aspose-ml#1` … `aspose-ml#9` | zlib level 5, memLevel 1 to 9 | Aspose.Words |
| `sharepoint` | zlib 6/9, sync flush before the end | SharePoint, for package parts it rewrites (`[Content_Types].xml`, rels, `docProps/core.xml`) |
| `sharepoint-fast` | zlib 1/9, sync flush before the end | SharePoint, for parts it adds (`customXml/*`, `docProps/custom.xml`) |
| `word-web` | zlib-ng 2.2, level 6 | Word for the web (.NET 9+), saving the document |
| `word-web-fast` | zlib-ng 2.2, level 1 | Word for the web, for parts it adds |
| `infozip-9` | zlib 9/9 with block breaks | Info-ZIP `zip -9` |

`word-web` and `word-web-fast` need the `zlib-ng` Python package. Without it, those parts go to the fallback.

## Special `PROFILE` values

| Value | Meaning |
|---|---|
| `fallback` | No profile reproduced any part. Each deflated part has a deduced `deflate=` model or `preflate=` corrections. |
| `original` | The file isn't a zip clean can read (not a zip, no entries, overlapping entries), so it is stored whole at `.zippy/original`. |

## Storage tiers

For each part, clean uses the first tier that reproduces it:

| Tier | Pointer | Extra storage |
|---|---|---|
| 1. Profile | `PROFILE` or `profile=`, maybe `flush=`/`breaks=` | none |
| 2. Deduced compressor | `deflate=`, maybe `events=` | none |
| 3. Fallback corrections | `preflate=` | typically 30–80 bytes per part |
| 4. Closest model + residual | `deflate=` or `codec=`, and `residual=1` | the bytes the model gets wrong, at `.zippy/residual/<name>`; about the part's compressed size only when no model comes near |
| 5. Whole document | `PROFILE original` | the whole document, as in plain git |

bzip2 and LZMA parts go through tiers 2 and 4 with a codec model (`codec=`) instead of a deflate one. A part that can't be unpacked at all (encrypted, Deflate64 or another method, a damaged stream) keeps its stored bytes (`opaque=1`), which cost what they would in plain git; the document's other parts are still unpacked.

What the zip writer doesn't reproduce outside the parts' data - zip64 records, extra bytes before, between or after entries, local and central headers that disagree - goes into a layout patch (`ARCHIVE layout=1`), typically a few hundred bytes.

## How clean picks profiles

1. **One profile for the whole document**, if one fits every part:
   - `msword` when every deflated part ends with or contains a flush;
   - the sync-flush profiles when every part ends with a sync flush;
   - otherwise the plain profiles, tried in order of how much of the largest part each reproduces, with block breaks fitted where needed.
2. **Otherwise, a profile per part**, largest part first: the profiles already used in the document, then every profile the stream's shape allows; exact matches before block-break fits.
3. **Remaining parts** get a deduced compressor model (`deduce.py`): zlib or zlib-ng parameters found by search, plus the flushes read from the stream.
4. **Parts no model reproduces** go to the fallback helper; parts it can't model get the closest model and a residual.

The `PROFILE` line names the profile most parts use; other parts carry `profile=`.
