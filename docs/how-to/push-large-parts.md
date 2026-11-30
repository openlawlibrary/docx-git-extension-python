# How to push a document with a part over the host's size limit

This guide helps when `git push` fails because one part of a document is too large for the git host. GitHub, for example, rejects files over 100 MB (error `GH001`). A very large document can have a `word/document.xml` of that size, and by default XML parts are stored in git, not LFS.

zippygit pushes the parts before the branch, so when this happens the branch isn't pushed either.

## Send that document's XML to LFS

It assumes Git LFS is set up for the repository (see [How to keep document images in Git LFS](store-images-in-lfs.md)).

1. Add a line for just that document to `.gitattributes`, **after** the general `*.docx` line, so it takes precedence:

   ```
   *.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
   big-report.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png,xml
   ```

2. Re-add the document:

   ```bash
   git add .gitattributes
   git add --renormalize -- big-report.docx
   git commit --amend    # or a new commit, if the old one was already pushed
   ```

3. Push again.

## If the oversized part was already added to the container

The container only grows, so the large part from the failed attempt is still recorded in your local `refs/zippy/parts`, and the next push sends it again. Reset the local container to the remote's before pushing:

```bash
git fetch
git update-ref refs/zippy/parts refs/zippy-remotes/origin/parts
git push
```

The `pre-push` hook adds back the parts your pushed commits need, and says how many it added. Run `git zippy verify` afterwards to check.

> **Caution:** This drops every container entry that isn't on the remote yet, including parts of commits on other local branches. Those are added back when you push those branches. Do it only after amending away the commit with the large part, as in step 2.

## Alternative

Leave the document out of zippygit: give it a line without `filter=zippy`, or keep it out of the repository.
