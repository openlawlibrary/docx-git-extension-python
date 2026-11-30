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
| `fallback` | No profile reproduced any part. Each deflated part has `preflate=` corrections or `raw=1`. |
| `original` | The pointer can't describe the zip, so the whole document is stored at `.zippy/original`. |

## Storage tiers

For each part, clean uses the first tier that reproduces it:

| Tier | Pointer | Extra storage |
|---|---|---|
| 1. Profile | `PROFILE` or `profile=`, maybe `flush=`/`breaks=` | none |
| 2. Fallback corrections | `preflate=` | typically 30–80 bytes per part |
| 3. Raw part | `raw=1` | the part's compressed size, on top of the plain part kept for diffs |
| 4. Whole document | `PROFILE original` | the whole document, as in plain git |

A document is stored whole when the zip uses zip64, encryption, a compression method other than stored or deflate, extra bytes before, between or after entries, local and central headers that disagree, duplicate or unsafe entry names, or is damaged.

## How clean picks profiles

1. **One profile for the whole document**, if one fits every part:
   - `msword` when every deflated part ends with or contains a flush;
   - the sync-flush profiles when every part ends with a sync flush;
   - otherwise the plain profiles, tried in order of how much of the largest part each reproduces, with block breaks fitted where needed.
2. **Otherwise, a profile per part**, largest part first: the profiles already used in the document, then every profile the stream's shape allows; exact matches before block-break fits.
3. **Remaining parts** go to the fallback helper; parts it can't model are stored raw.

The `PROFILE` line names the profile most parts use; other parts carry `profile=`.
