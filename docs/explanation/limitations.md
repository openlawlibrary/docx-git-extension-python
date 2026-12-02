# About known limitations

zippygit is in beta. These are its known limitations, and the reasons behind them.

## Clones download every version of every document

The parts container is shared by all branches and holds every version, so the first fetch of it downloads all of them (LFS parts excepted). Shallow clones don't help, because the container's newest commit already references every tree. Partial clones don't work either: the library zippygit uses to read parts can't fetch missing objects later.

Later fetches bring only what is new. The cost matters most for CI and for one-off checkouts of large repositories. Fetching parts trees one by one, on demand, is one option being considered.

## Unpushed versions are published

`post-commit` adds every commit's parts to the shared container, and `pre-push` pushes the whole container. So the content of commits that never reach the remote, such as local branches, amended commits and squashed work-in-progress, is pushed as well. A separate local-only container for unpushed versions has been designed but not built.

## A committed document can't be removed from history yet

Rewriting branch history (for example with `git filter-repo`) doesn't remove a document's parts: they remain in the container, which every clone fetches. Every container commit since the document was added holds it, and other clones would add it back on their next push. A `git zippy forget` command is planned. Until then, treat any document you commit as permanent.

## Every machine that adds documents needs the full toolset

Clean must produce the same pointer for the same document everywhere. A machine without `zlib-ng` or the fallback helper produces different pointers for some documents, and other machines then see them as modified. A machine without zippygit at all commits plain documents, and `git zippy verify` doesn't detect those yet.

## Clone before install needs a manual step

A repository cloned before zippygit was installed contains pointers instead of documents. The instruction inside each pointer (`git checkout -- .`) doesn't work by itself; see [How to get documents out of a clone made before installing](../how-to/recover-clone-before-install.md).

## Large parts stay in git

Only parts listed in `zippy-lfs` go to LFS, matched by name. A huge XML part, such as a 170 MB `document.xml`, ends up as a git blob and can exceed the hosting service's file size limit. See [How to push a document with a part over the host's size limit](../how-to/push-large-parts.md).

## Performance

The Python implementation starts one filter process per git command and handles documents one at a time. Typical documents take tens of milliseconds to add or check out, but a repository with tens of thousands of documents takes minutes for a full checkout. Parallel checkout exists as an experimental option (`ZIPPY_JOBS`); with threads it is usually slower because of Python's global interpreter lock. The planned Rust rewrite is meant to remove these limits.

## Platforms and formats

- Windows is a target but hasn't been tested yet.
- Encrypted parts, and parts compressed with a method other than deflate, bzip2 and LZMA (Deflate64, for example), are kept as their stored bytes: each version of such a part costs its whole size. The document's other parts are unpacked as usual.
- Empty (0-byte) files and other files that aren't zips are stored whole.
- Producers without a profile yet (for example Google Docs, Apple Pages and WPS/OnlyOffice exports) are handled by the fallback, at a small extra cost per part.
