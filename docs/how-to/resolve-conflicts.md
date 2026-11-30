# How to resolve a conflict between two versions of a document

This guide shows you what to do when a merge or pull reports a conflict in a document. Git can't merge two versions of a document, so you pick one and, if needed, copy changes across by hand.

When it happens, git says:

```
warning: Cannot merge binary files: notes.docx (HEAD vs. 8903b3bc...)
CONFLICT (content): Merge conflict in notes.docx
```

The working-tree file is still your version (`ours`) and opens normally.

## Keep one version

1. Choose the version to keep:

   - Yours:

     ```bash
     git checkout --ours notes.docx
     ```

   - The other branch's:

     ```bash
     git checkout --theirs notes.docx
     ```

2. If you need changes from the other version too, keep a copy of it before you choose:

   ```bash
   git checkout --theirs notes.docx
   cp notes.docx notes-theirs.docx
   git checkout --ours notes.docx
   ```

   Open both, copy the changes you need into `notes.docx`, save it, and delete `notes-theirs.docx`.

3. Mark the conflict resolved and finish the merge:

   ```bash
   git add notes.docx
   git commit
   ```

## If the file contains conflict markers

If you see `<<<<<<<` lines in a pointer, or checkout fails right after a merge, the document's `.gitattributes` line is missing `merge=binary`. Git then merged two pointers line by line.

1. Restore one side as above (`git checkout --ours` or `--theirs`), then `git add` it.
2. Fix the attribute so it doesn't happen again:

   ```bash
   git zippy track "*.docx"
   git add .gitattributes
   ```

## Related

- [`merge=binary`](../reference/gitattributes.md#mergebinary) in the attribute reference.
