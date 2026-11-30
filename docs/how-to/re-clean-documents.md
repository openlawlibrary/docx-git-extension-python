# How to re-clean documents after upgrading zippygit

This guide shows you how to store documents again with the current version of zippygit, for example after an upgrade that adds a compression profile, or after building the fallback helper on a machine that lacked it.

zippygit doesn't redo unchanged documents on its own: if a document's bytes match the pointer already in the index, it keeps that pointer. That keeps `git status` fast, and means an upgrade doesn't show every document as modified.

1. Force a full clean of every tracked document:

   ```bash
   ZIPPY_FULL_CLEAN=1 git add --renormalize .
   ```

   To limit it, give a path instead of `.`.

2. See what changed:

   ```bash
   git status --short
   ```

   Only documents that are now stored differently show as modified.

3. Commit them:

   ```bash
   git commit -m "Re-store documents with zippygit <version>"
   ```

Do this on a machine with both `zlib-ng` and the fallback helper installed (`git zippy env` shows no `MISSING`), or the pointers may differ from what other machines produce.

## Related

- [How to see how documents were stored](inspect-storage.md), to compare the profile counts before and after.
