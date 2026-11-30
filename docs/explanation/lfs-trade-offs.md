# About Git LFS for document parts

zippygit can keep some document parts, normally images, in Git LFS instead of the git object store. Whether that helps depends on what you want to save: repository size, or clone size.

## What changes

A part in git is a blob: zlib-compressed, deltified against earlier versions by `git gc`, and downloaded by every clone. Every clone gets every version of every document on every branch, because the parts container holds them all.

A part in LFS is stored and transferred as it is: uncompressed and never deltified. But it is downloaded only when a document using it is checked out.

## Which parts belong in LFS

For a format that is **already compressed**, like JPEG or PNG, git's compression gains little, so LFS costs about the same storage while sparing clones from downloading old images. That is why `jpg`, `jpeg` and `png` are the default list.

There is one wrinkle: some programs deflate images inside the zip anyway (Word saves a few percent on JPEGs). LFS stores the inflated image, so it can cost slightly more than the compressed git blob.

For a format that **compresses well**, the balance tips the other way. EMF, the Windows vector format Word uses for many diagrams, often contains uncompressed bitmaps, and compresses about 2.7 times in real documents. In LFS each version costs its full size, in storage and every download. As a git blob it costs a third of that. The same holds for WMF, BMP and TIFF. These stay in git by default. A project where clone size matters more can still list them.

Large XML parts are a special case. They compress very well, so git is cheaper, but a single part over the hosting service's file size limit (100 MB on GitHub) can't be pushed at all. Then LFS is the only option for that document.

## Why the rule must be the same everywhere

Which parts go to LFS changes the parts tree, and so the document's pointer. If two machines split a document differently, each would see the other's version as modified. So the decision depends only on the `zippy-lfs` attribute, which is committed in `.gitattributes`, and on the part's name. It doesn't depend on anything about the machine.

For the same reason, changing the list re-splits documents on their next `git add`, and they show as modified once.

## Open question

An extension list is a rough proxy for "already compressed". A rule based on part content (size thresholds plus a measure of how compressible the bytes are) is being considered. Like profile names, such a rule would be part of the format and could never change once released.
