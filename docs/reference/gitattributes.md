# `.gitattributes` attributes

A path is stored by zippygit when its `.gitattributes` line sets `filter=zippy`. `git zippy track` writes the full line:

```
*.docx filter=zippy merge=binary -text zippy-lfs=jpg,jpeg,png
```

Standard `.gitattributes` rules apply: the last matching line wins for each attribute.

## filter=zippy

Runs zippygit's clean filter on `git add` and its smudge filter on checkout. Required.

Any zip-based file can be tracked. Typical types are `.docx`, `.odt` and `.epub`.

## merge=binary

Makes git treat two changed versions of a document as a conflict instead of merging the pointer text line by line. During the conflict the working-tree file is the current branch's version.

Without it, a merge can write conflict markers into a pointer, and the document can't be checked out. Strongly recommended; `git zippy track` and `git zippy env` flag lines that lack it.

## -text

Turns off line-ending conversion for the path, so `core.autocrlf` doesn't change pointers. Strongly recommended, and needed on Windows.

## zippy-lfs

Lists the extensions of document parts to store in Git LFS instead of the git object store.

| Value | Parts stored in LFS |
|---|---|
| not set | none |
| `zippy-lfs` (no value) | `jpg`, `jpeg`, `png` |
| `zippy-lfs=EXT,EXT,...` | parts whose names end in one of the listed extensions |

Changing the value changes how documents are split into git and LFS, and so changes their pointers. Documents re-split on their next `git add` and show as modified once.

`jpg`, `jpeg` and `png` are the default because they are already compressed. Formats that compress well, such as `emf`, `wmf`, `bmp` and `tiff`, cost less as git blobs.
