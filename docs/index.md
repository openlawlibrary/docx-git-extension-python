# zippygit documentation

zippygit is a git extension that stores zip-based documents (`.docx`, `.odt`, `.epub`) unpacked in git and rebuilds them byte-identical when you check them out. You keep working with ordinary document files, and a one-word edit to a 20 MB document costs a few kilobytes of history instead of 20 MB.

> **Status:** beta. The Python implementation is the reference while the test phase runs; a Rust rewrite will follow. Pointer formats are not kept backwards compatible during beta. Windows is a target platform but has not been tested yet.

## Tutorials: learn by doing

- [Your first zippy repository](tutorials/first-repository.md): install zippygit, version a Word document, edit it, and clone it on a second machine.

## How-to guides: get a task done

- [How to install zippygit on a machine](how-to/install.md)
- [How to start tracking documents in a repository](how-to/track-documents.md)
- [How to keep document images in Git LFS](how-to/store-images-in-lfs.md)
- [How to resolve a conflict between two versions of a document](how-to/resolve-conflicts.md)
- [How to get documents out of a clone made before installing](how-to/recover-clone-before-install.md)
- [How to repair missing parts trees](how-to/repair-missing-parts.md)
- [How to push a document with a part over the host's size limit](how-to/push-large-parts.md)
- [How to see how documents were stored](how-to/inspect-storage.md)
- [How to clone only the commit history for CI](how-to/clone-history-for-ci.md)
- [How to re-clean documents after upgrading zippygit](how-to/re-clean-documents.md)
- [How to uninstall zippygit](how-to/uninstall.md)

## Reference: look something up

- [Commands](reference/commands.md)
- [`.gitattributes` attributes](reference/gitattributes.md)
- [Configuration, environment variables and files](reference/configuration.md)
- [Pointer file format 1.0](reference/pointer-format.md)
- [Compression profiles](reference/compression-profiles.md)

## Explanation: understand the design

- [About storing zip documents in git](explanation/why-unpack.md)
- [About byte-identical rebuilds](explanation/byte-identical-rebuilds.md)
- [About the parts container](explanation/parts-container.md)
- [About Git LFS for document parts](explanation/lfs-trade-offs.md)
- [About known limitations](explanation/limitations.md)
