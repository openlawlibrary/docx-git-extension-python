# How to repair missing parts trees

This guide shows you how to fix documents that can't be checked out because their unpacked parts never reached the remote. That usually follows a `git push --no-verify`, or a push from a machine where zippygit's hooks weren't installed.

You'll see it after a checkout, clone or pull. The command finishes, but the document holds its pointer text, and zippygit says so at the end:

```
[zippy] 1 document(s) could not be rebuilt; they hold their pointer text for now:
[zippy]     notes.docx: parts tree 3f2a... is not in this repository (...), nor in the remote parts container. ...
[zippy]   Fix the cause (often: fetch, or go online for LFS), then run: git zippy checkout
```

`git zippy verify` reports the same.

## Find the problem

```bash
git zippy verify
```

checks every pointer at `HEAD`. To check another commit or branch, name it: `git zippy verify origin/main`.

| Output | Meaning |
|---|---|
| `N pointer(s) at HEAD: N ok, 0 problem(s)` | Every document at `HEAD` can be rebuilt here. |
| `POINTER TEXT  <path>` | The file holds pointer text: its checkout failed. Fixed by the steps below. |
| `MISSING OBJECT  <path>  <tree>` | This clone doesn't have the parts. |
| `NOT PUBLISHED  <path>  <tree>` | The commit is on a remote branch, but its parts are only in this clone. The branch was pushed without zippy's `pre-push` hook. |
| `NOT IN CONTAINER  <path>  <tree>` | The parts are here, but neither this clone's container nor a fetched remote container holds them. |

## On the machine that pushed the document

The parts exist only there. `verify` on this machine reports `NOT PUBLISHED`, followed by a note on the likely cause. The usual cause is `git push --no-verify`. Hooks turned off with `core.hooksPath`, or a tool that pushes without running hooks, have the same effect.

Publish the parts:

```bash
git zippy sync origin
```

Use the remote the branch was pushed to. `sync` adds the parts of every commit already on that remote to `refs/zippy/parts` and pushes it. Then run `git zippy verify` again.

`verify` reads your copies of the remote branches (`refs/remotes/*`). Run `git fetch` first if the branch was pushed from another clone.

## On every other clone

Fetch the container, then rebuild the files that hold pointer text:

```bash
git fetch
git zippy checkout
```

Only those files are touched; your other changes are kept.

Then check:

```bash
git zippy verify
git status --short
```

## Fix `NOT IN CONTAINER`

1. Fetch first. A clone made from a local folder path (not a `file://` URL) is missing the container until its first fetch.

   ```bash
   git fetch
   git zippy verify
   ```

2. If the problem remains and your branch has unpushed commits, push normally. The `pre-push` hook publishes the parts the pushed commits need.

   ```bash
   git push
   ```

## If the parts are gone everywhere

If no machine has the parts any more, that version can't be rebuilt. Restore the document from another copy and commit it again.

## Avoid it next time

Don't use `git push --no-verify` in a repository with documents: it skips the hook that pushes the parts. When zippygit can't push the container, it holds back the branch push on purpose, and says why. Fix that cause and push again.

## Related

- [`git zippy verify` and `git zippy sync`](../reference/commands.md)
- [About the parts container](../explanation/parts-container.md)
