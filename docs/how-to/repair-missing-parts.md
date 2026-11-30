# How to repair missing parts trees

This guide shows you how to fix documents that can't be checked out because their unpacked parts never reached the remote. That usually follows a `git push --no-verify`, or a push from a machine where zippygit's hooks weren't installed.

You'll see it as a failed checkout, clone or pull:

```
fatal: notes.docx: smudge filter zippy failed
```

or as `git zippy verify` reporting a problem.

## Find the problem

```bash
git zippy verify
```

checks every pointer at `HEAD`. To check another commit or branch, name it: `git zippy verify origin/main`.

| Output | Meaning |
|---|---|
| `N pointer(s) at HEAD: N ok, 0 problem(s)` | Every document at `HEAD` can be rebuilt here. |
| `MISSING OBJECT  <path>  <tree>` | This clone doesn't have the parts. |
| `NOT IN CONTAINER  <path>  <tree>` | The parts are here, but neither this clone's container nor a fetched remote container holds them. |

## On the machine that pushed the document

The parts exist only there. Push them:

```bash
git zippy sync origin
```

`verify` on this machine reports no problem, because the parts are local. Run `sync` anyway when someone else reports the failure.

## On every other clone

Fetch the container, then restore the files the failed checkout left out:

```bash
git fetch
git reset --hard
```

> **Caution:** `git reset --hard` discards uncommitted changes. In a clone with work of your own, restore only the affected document instead: `git checkout HEAD -- <path>`.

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

2. If the problem remains and your branch has unpushed commits, push normally. The `pre-push` hook adds any parts the pushed commits need.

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
