# About the parts container

## The problem: git doesn't follow pointers

A commit contains a document's pointer, and the pointer's `TREE` line names the unpacked parts. But to git that line is just text inside a file. Git doesn't know the commit depends on the tree, so it wouldn't push it, fetch it, or protect it from garbage collection. Something has to make every parts tree reachable.

## One ref for all documents

zippygit keeps one extra ref, `refs/zippy/parts`. It points to a commit whose tree holds every parts tree the repository has committed:

```
refs/zippy/parts -> commit -> tree
                              ab/
                                cd/
                                  abcd1234...   (a parts tree)
```

Each parts tree sits at a path built from its own id: the first two hex digits, the next two, then the full id. The path depends only on the content, never on the document's name or branch. So every clone agrees on where a tree goes, and identical documents, even under different names or on different branches, are stored once.

The container only grows. Two containers merge by taking the union of their entries, which can't conflict. That is what lets several people push documents at the same time without zippygit ever asking anyone to resolve a container conflict.

## How it stays in step with branches

zippygit's filter and hooks do the bookkeeping:

- **clean** records every new version, as soon as you stage it, in `refs/zippy/staged`. Until a commit names it, that ref is the only thing keeping it from git's garbage collection, which matters for a version kept only in a stash.
- **post-commit** records the trees of the documents a commit changed in a second ref, `refs/zippy/local`, and removes from `refs/zippy/staged` whatever is now committed or no longer staged or stashed. Neither ref is pushed or fetched: they only keep the trees from git's garbage collection until they are published.
- **pre-push** checks that every pointer being pushed has its tree, adds the trees of the commits being pushed (and only those) to the container, then pushes the container *before* the branch. Afterwards it drops the published trees from `refs/zippy/local`. If someone else pushed a container in the meantime, it fetches theirs, merges, and retries. If the container can't be pushed, the branch push stops too, so a remote never has pointers it can't resolve.
- **fetch** stores each remote's container at `refs/zippy-remotes/<remote>/parts`, and checkout fetches it on demand when a tree is missing.

This ordering is the reason not to use `git push --no-verify` with documents: it skips the container push, and others then get pointers without parts. `git zippy sync` repairs that afterwards.

## Unpushed versions stay on your machine

Only the parts of commits you push reach the remote. Versions on branches you never push, commits you amended, and work-in-progress you squashed stay in `refs/zippy/local`. Versions you staged or stashed but haven't committed stay in `refs/zippy/staged`.

`refs/zippy/local` is a set, not a history: one commit with no parent, replaced whenever a tree is added or removed. Branches play no part in it. You can commit on one branch, switch, commit on another, and push either one first; each push publishes only its own commits' trees. Because it is never merged, it can't conflict. Updates use compare-and-swap, so two git commands running at once can't lose each other's trees.

A tree leaves `refs/zippy/local` when it is published, or when `git zippy prune` finds that no branch, tag or reflog entry names a commit that uses it any more. So a deleted branch's documents can still be recovered with `git reflog` until git expires the reflog entry.

A version leaves `refs/zippy/staged` at the next commit, once it is committed or once neither the staging area nor a stash holds it any more, for example a version you staged and then replaced by staging the document again.

## Why the push isn't "sparse"

Since git 2.27, git computes what to push using path-based rules: it treats an object as already on the remote only if the remote has it *at the same path*. In the container, every new version of a document puts its unchanged parts under a new path (the new tree's id). With the default rules, git would re-send all of them on every push, about 3 MB instead of 9 KB for a one-character edit of a document with images.

So zippygit pushes the container with `pack.useSparse=false`. Git then walks everything the container holds to work out what is new. That costs a fraction of a second at tens of thousands of parts trees, and grows linearly.

Fetching has the same issue, and only the server can fix it. A self-hosted git server should set `pack.useSparse=false` or keep reachability bitmaps. Servers with bitmaps, as GitHub uses, send only what is new.

## Alternatives that were rejected

- **One ref per document:** ref names can't hold every file name (spaces, `..`, `.lock`), loose ref files hit Windows path limits and case folding, and tens of thousands of refs are advertised on every fetch and push.
- **One container per branch:** gives git-style conflicts, and merges done on the hosting service (pull requests) run no hooks.
- **A layout by document path:** small constant-size pushes, but needs a three-way merge and an index, and gives a misleading "latest version from any branch" view.

## What it costs

Because the container is shared by all branches and holds every version, a fresh clone downloads every version of every document, except LFS parts. Later fetches bring only what is new. [About known limitations](limitations.md) covers this.
