# How to start tracking documents in a repository

This guide shows you how to make zippygit store a repository's documents unpacked. It assumes zippygit is [installed](install.md) on your machine.

## Track new documents

1. From inside the repository, name the document types to track:

   ```bash
   git zippy track "*.docx" "*.odt" "*.epub"
   ```

   Quote the patterns so the shell doesn't expand them. To keep images inside documents in Git LFS, add `--lfs` (see [How to keep document images in Git LFS](store-images-in-lfs.md)).

   It also adds the lock files that Word (`~$report.docx`) and LibreOffice (`.~lock.report.docx#`) leave next to an open document to `.gitignore`, so `git add -A` doesn't pick them up.

2. Commit `.gitattributes` and `.gitignore`, so every clone uses the same rules:

   ```bash
   git add .gitattributes .gitignore
   git commit -m "Store documents with zippygit"
   ```

From now on, `git add` stores matching documents unpacked.

## Convert documents that are already committed

`git zippy track` doesn't touch files already in history. If some matched files were already committed, it says so:

```
3 file(s) matching "*.docx" are already committed; re-add them: git add --renormalize -- "*.docx"
```

Re-add them and commit:

```bash
git add --renormalize -- "*.docx"
git commit -m "Store existing documents with zippygit"
```

Older commits keep the plain documents. Only new versions are stored unpacked.

## Track only some folders or files

Patterns follow `.gitattributes` rules, so you can be specific:

```bash
git zippy track "contracts/**/*.docx"
```

Paths with spaces are fine; `git zippy track` escapes them as `.gitattributes` requires.

## Keep logs out of commits

zippygit writes warnings to `zippy_clean.log` and `zippy_smudge.log` in the working tree. Add them to `.gitignore`:

```bash
printf 'zippy_*.log\n' >> .gitignore
```

## Check what is tracked

```bash
git zippy track
```

lists each tracked pattern. A line missing `merge=binary` or `-text` is flagged; run `git zippy track` with that pattern again to fix it.

## Stop tracking a pattern

```bash
git zippy untrack "*.odt"
```

This removes the `.gitattributes` line. Commit `.gitattributes` afterwards. Documents already committed stay stored as they are.

## Related

- [`.gitattributes` attributes](../reference/gitattributes.md) explains each attribute `track` writes.
