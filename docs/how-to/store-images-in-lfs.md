# How to keep document images in Git LFS

This guide shows you how to store the images inside documents in Git LFS instead of the git object store, so clones fetch only the images of documents they check out.

It assumes Git LFS is installed (`git lfs install`) and your remote has an LFS server. To decide whether you want this at all, read [About Git LFS for document parts](../explanation/lfs-trade-offs.md).

## Turn it on

1. Track documents with `--lfs`:

   ```bash
   git zippy track "*.docx" --lfs
   ```

   This keeps `jpg`, `jpeg` and `png` parts in LFS. To choose the types yourself, list them:

   ```bash
   git zippy track "*.docx" --lfs=jpg,jpeg,png,gif
   ```

2. If the LFS server isn't the default for your remote, point to it in `.lfsconfig`:

   ```ini
   [lfs]
       url = https://lfs.example.com/your-org/your-repo
   ```

3. Commit both files:

   ```bash
   git add .gitattributes .lfsconfig
   git commit -m "Keep document images in LFS"
   ```

Documents added from now on put matching parts in LFS. Pushing needs nothing extra: git-lfs uploads the images during `git push`.

## Move images of committed documents to LFS

Changing `zippy-lfs` changes how documents are split, so re-add them:

```bash
git add --renormalize -- "*.docx"
git commit -m "Move document images to LFS"
```

The same applies in reverse when you remove a type from the list.

## Download all images before working offline

In a fresh clone, smudge downloads images as documents are checked out. To get every image in one batch instead:

```bash
git lfs fetch --all origin
```

## Related

- [`zippy-lfs`](../reference/gitattributes.md#zippy-lfs) in the attribute reference.
- [How to push a document with a part over the host's size limit](push-large-parts.md) uses the same attribute for large XML parts.
