# About byte-identical rebuilds

zippygit promises that the document you check out is the exact bytes you committed. This page explains why that is hard, and how the pieces of zippygit work together to keep the promise.

## The difficulty: compression isn't unique

Unpacking a zip is easy; packing it again identically is not. Deflate, the compression used inside `.docx` files, allows many valid encodings of the same data. Which one you get depends on the compressor library, its version, the compression level, its memory setting, and when the program chose to flush or end a block. Word, LibreOffice, Aspose, SharePoint and Word for the web each make different choices, and some mix several within one document.

The zip structure around the compressed data varies too: timestamps, attribute fields, version numbers, extra fields, entry order and comments.

So to rebuild a document, zippygit must know not only the content but exactly how the program that wrote it would have compressed and packed it.

## Recording the zip structure

The pointer records every zip header field needed to write the archive again, entry by entry. Most entries in a document share the same values, so the pointer writes the common values once on a `DEFAULTS` line and only differences on each `ENTRY` line. This keeps pointers short and readable.

Before trusting this description, clean checks it: it lays the archive out again with the same writer smudge uses, using the original compressed bytes, and compares the result with the document byte for byte. If anything doesn't match (zip64, encryption, data hidden between entries, disagreeing headers, duplicate names), the zip is stored whole instead.

## Recording the compression: profiles

For the compressed data, zippygit relies on **profiles**: known settings that reproduce what a given program writes. Clean tries them against each part and records which one matched. Smudge then rebuilds each part once with that profile, without searching. That keeps checkout fast and predictable.

Most documents come from a single program, so clean first looks for one profile that fits every part. Documents touched by more than one program, such as a Word document that SharePoint later updated, get a profile per part.

Some programs end compressed blocks at points that depend on their internal buffers. zippygit fits those **block breaks** and records their positions on the entry, so the rebuild ends blocks in the same places.

Profile names are part of the pointer format. A profile is never changed once released; a new behaviour gets a new name. Otherwise pointers written earlier would rebuild differently.

## When no profile fits

Not every compressor is known. For parts no profile reproduces, zippygit uses a fallback: **preflate-rs** models the compressed stream and records only how the real stream differs from its prediction, typically a few dozen bytes. Clean checks every correction by rebuilding the stream before recording it. Because the correction format can change between preflate-rs releases, the pointer records the version, and smudge refuses to use any other.

If even that fails, the part's original compressed bytes are kept as they are (a **raw** part), next to its uncompressed version, which stays for diffs. And if the zip as a whole can't be described, the document is stored **whole**. These last two tiers cost more space but mean every document can be committed and checked out.

## The final check

Every pointer carries the SHA-256 of the original document. Smudge computes the hash of what it rebuilt and, if it doesn't match, writes no file and fails the checkout. A wrong document is never written silently.

## Consequence: clean must be deterministic

The same document must always produce the same pointer, on every machine. Otherwise `git status` would show unchanged documents as modified on some machines. This is why machines that add documents need the same tools: without `zlib-ng`, Word for the web parts fall back to preflate; without the helper, fallback parts become raw. Either way the pointer differs.

To avoid unnecessary work, and keep pointers stable across upgrades, clean reuses the pointer already in the index when a document's bytes still match its `HASH`. That is safe because the hash covers the exact bytes and smudge checks it again on every rebuild.
