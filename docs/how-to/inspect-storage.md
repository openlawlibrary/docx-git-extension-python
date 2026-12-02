# How to see how documents were stored

This guide shows you how to check how zippygit stored a repository's documents: which compression profiles it used, and which documents or parts needed a fallback and so cost more space.

Run these from the repository's top folder. They read the pointers in the index, so they reflect what is staged.

## Count documents by profile

```bash
git grep -h --cached '^PROFILE' | sort | uniq -c
```

`fallback` means no profile matched any part, and `original` means the document was stored whole. See [Compression profiles](../reference/compression-profiles.md).

## Find documents that needed extra data

Parts rebuilt from fallback corrections (small extra cost):

```bash
git grep -c --cached ' preflate='
```

Parts rebuilt from a deduced compressor model (no extra cost):

```bash
git grep -c --cached ' deflate='
```

Parts with a residual, the closest model plus a patch (larger when no model comes near):

```bash
git grep -c --cached ' residual=1'
```

Parts kept as their stored bytes because they can't be unpacked (encrypted, unsupported method):

```bash
git grep -c --cached ' opaque=1'
```

Documents with a layout patch (zip64, extra bytes, disagreeing headers; small):

```bash
git grep -l --cached 'layout=1'
```

Files stored whole because they aren't readable zips, as plain git would (largest):

```bash
git grep -l --cached '^PROFILE original'
```

## See why a document was stored the way it was

Re-add it with detailed logging:

```bash
ZIPPY_LOG=info ZIPPY_FULL_CLEAN=1 git add -- path/to/document.docx
```

and read `zippy_clean.log` in the working tree. Checkout details go to `zippy_smudge.log` the same way. `ZIPPY_LOG=debug` gives more.

## Compare two versions of a document's contents

Each pointer's `TREE` line names the unpacked document. To see which parts changed between the last commit and the one before:

```bash
OLD=$(git show HEAD~1:notes.docx | sed -n 's/^TREE //p')
NEW=$(git show HEAD:notes.docx | sed -n 's/^TREE //p')
git diff --stat $OLD $NEW
git diff --word-diff $OLD $NEW -- word/document.xml
```

Word writes `document.xml` on one or two very long lines, so `--word-diff` is easier to read than a line diff.

## Check the setup

```bash
git zippy env
```

shows the installed tools, configuration, hooks, fetch refspecs, and how many parts trees each container holds.
