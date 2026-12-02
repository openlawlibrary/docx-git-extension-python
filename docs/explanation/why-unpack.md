# About storing zip documents in git

## Why git handles documents badly

Git stores history efficiently because consecutive versions of a file are mostly the same: when it packs objects, it stores one version and describes the others as differences from it. A text file that changes by one word costs a few bytes per version.

A `.docx` file isn't a text file. It is a zip archive of XML files and media, and each XML file inside is compressed. Compression spreads the effect of a small change across everything that follows it in the stream, so two versions of a document that differ by one word have compressed bytes that differ almost everywhere after that word. Git finds little to share between them and stores close to a whole new copy each time. A 20 MB document edited fifty times adds most of a gigabyte to the repository, and every clone downloads it.

Git LFS doesn't solve this. It moves large files out of the git object store, but still keeps a complete copy of every version.

## What zippygit does instead

zippygit hands git the content it is good at: the files inside the document, uncompressed.

When you `git add` a document, zippygit's clean filter unpacks it in memory and stores each part as an ordinary git blob, together in a git tree. In place of the document, git records a short text **pointer** that names that tree and everything needed to rebuild the original zip. A one-word edit now changes one blob, usually `word/document.xml`, and git deltas it against the previous version as it would any text file. Parts that didn't change, such as styles, themes, fonts and images, are the same blobs as before and cost nothing.

When you check out, the smudge filter reads the pointer, collects the parts, and compresses and zips them again, producing the exact original bytes.

```
git add       document.docx ──clean──▶ pointer (in the commit)
                                       parts tree (in refs/zippy/parts)

git checkout  pointer + parts tree ──smudge──▶ document.docx (byte-identical)
```

Everything else is ordinary git. Branches, merges, history and remotes work as usual, and the parts are reachable through one extra ref that zippygit's hooks push and fetch for you (see [About the parts container](parts-container.md)).

## Why the rebuild must be exact

Reproducing the content isn't enough: the rebuilt file has to be the same bytes as the original. If it weren't, `git status` would report the freshly checked-out document as modified, signatures and checksums over the file would break, and nobody could be sure that what they check out is what was committed. That requirement shapes most of zippygit's design; [About byte-identical rebuilds](byte-identical-rebuilds.md) explains how it is met.

## Where it helps, and where it doesn't

The gain is largest for documents that change often and in small ways, such as legal texts, contracts and reports under revision. A one-byte edit typically adds a few kilobytes instead of the whole document.

After a full `git gc`, plain git can find some deltas between versions too, so the difference at rest narrows. It stays large when the program saving the document changes, which changes how everything is compressed, and on the way there: before gc, and in what each push transfers.

The benefit is smallest for documents that are mostly media, since images are already compressed and gain nothing from unpacking. Parts that can't be unpacked (encrypted, or an unsupported compression method) and files that aren't readable zips are kept as they are and cost what they would in plain git.

zippygit also adds work: every `git add` of a document unpacks and analyses it, and every checkout rebuilds it.
