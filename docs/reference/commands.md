# Commands

All commands run as `git zippy <command>`. The `git-zippy` launcher must be on `PATH`. It runs `zippy_cli.py` with the Python recorded in `git config zippy.python`, or `python3` if none is recorded.

| Command | Purpose |
|---|---|
| [`install`](#install) | Configure the filter for the machine or one repository |
| [`uninstall`](#uninstall) | Remove the configuration |
| [`track`](#track) | Add `.gitattributes` lines, or list them |
| [`untrack`](#untrack) | Remove `.gitattributes` lines |
| [`env`](#env) | Show what is configured, found and missing |
| [`verify`](#verify) | Check that every pointer has its parts tree |
| [`sync`](#sync) | Merge and push the parts container by hand |
| [`version`](#version) | Print the version |
| [`hook`](#hook) | Entry point for the git hooks |

Run with no command or an unknown one, `git zippy` prints usage and exits with status 2.

## install

```
git zippy install [--local] [--python PATH] [--force]
```

Writes the filter configuration and records the Python to use.

| Option | Effect |
|---|---|
| `--local` | Write to the current repository's config instead of `~/.gitconfig`. Fails outside a repository. |
| `--python PATH` | Python to run the filters with. Default: the Python running the command. |
| `--force` | Inside a repository, rewrite its hooks even if they are not zippygit's or git-lfs's. |

Fails with status 1 if that Python can't import `pygit2` or `zlib_ng`.

Writes these keys (see [Configuration](configuration.md#git-configuration)): `filter.zippy.clean`, `filter.zippy.smudge`, `filter.zippy.process`, `filter.zippy.required`, `zippy.python`.

Run inside a repository, it also sets that repository up immediately (hooks and fetch refspecs) and prints what it did. Otherwise each repository sets itself up on the first filter run.

In a repository that uses zippygit, it also lists the files that still hold pointer text instead of a document (a clone made before zippygit was installed) and suggests [`git zippy checkout`](#checkout).

Prints a note when the fallback helper or `git-lfs` is not found.

## uninstall

```
git zippy uninstall [--local]
```

Removes the `filter.zippy` section and `zippy.python` from `~/.gitconfig`, or from the repository config with `--local`. Inside a repository it also removes zippygit's hooks and the container fetch refspecs. Documents, pointers and `refs/zippy/parts` are kept.

## track

```
git zippy track [PATTERN...] [--lfs | --lfs=EXT,EXT,... | --no-lfs]
```

For each pattern, adds or replaces one line in the repository's top-level `.gitattributes`:

```
PATTERN filter=zippy merge=binary -text [zippy-lfs=EXTS]
```

| Option | `zippy-lfs` value written |
|---|---|
| none, or `--no-lfs` | none: no parts go to LFS |
| `--lfs` | `jpg,jpeg,png` |
| `--lfs=gif,png` | the listed extensions, lowercased, leading dots removed |

- Spaces in a pattern are written as `[[:space:]]`; a leading `#` is escaped.
- Duplicate lines for the same pattern are collapsed into one. Other lines are left as they are.
- If files matching a pattern are already committed, prints the `git add --renormalize` command that converts them.

Without patterns, lists every `filter=zippy` line and flags lines missing `merge=binary` or `-text`.

Exits with status 1 outside a repository and 2 for an unknown option.

## untrack

```
git zippy untrack PATTERN...
```

Removes the `filter=zippy` line for each pattern from `.gitattributes`. Committed documents are not changed. Exits with status 2 without a pattern.

## checkout

```
git zippy checkout [PATH...]
```

Replaces files that still hold pointer text with the documents they describe, like `git lfs checkout`. Use it after a checkout that reported documents it could not rebuild, once the cause is fixed, or in a clone made before zippygit was installed.

It picks the files that `.gitattributes` gives `filter=zippy` and whose content is exactly the pointer in the index, deletes them and checks them out again, so the smudge filter rebuilds each one. Files you changed, including a pointer edited by hand, and your staged changes are left alone. Without paths it checks the whole repository; paths are relative to the current folder, as in git.

Prints `restored N of M document(s)`, or `no pointer files to restore`. Exit status 1 if a document could not be rebuilt (the filter prints why) or the zippy filter is not configured.

## env

```
git zippy env
```

Prints, one item per line:

- zippygit version and extension folder
- Python, `pygit2` and libgit2 versions
- `zlib-ng` version, or `MISSING`
- fallback helper version and path, or `MISSING`
- `git-lfs` version, or `MISSING`
- zippygit configuration in the global and local config

Inside a repository, also:

- each tracked pattern, `ok` or which attributes are missing
- the state of the `post-commit` and `pre-push` hooks
- for each remote, whether the container fetch refspec is present
- the number of parts trees in `refs/zippy/parts`, `refs/zippy/local`, `refs/zippy/staged` and each `refs/zippy-remotes/<remote>/parts`

## verify

```
git zippy verify [REV]
```

Checks every pointer in the tree of `REV` (default `HEAD`). For each problem it prints one line:

| Line | Meaning |
|---|---|
| `MISSING OBJECT  <path>  <tree>` | The parts tree is not in the object store. |
| `NOT IN CONTAINER  <path>  <tree>` | The tree exists, but neither the container, a remote's container, `refs/zippy/local` nor `refs/zippy/staged` holds it. |
| `NOT PUBLISHED  <path>  <tree>` | `REV` is on a remote branch, but its tree is only in `refs/zippy/local`: it was pushed without the hooks, usually with `git push --no-verify`. `verify` then prints a note with the likely causes and the fix, `git zippy sync <remote>`. |
| `POINTER TEXT  <path>` | Only without `REV`: the working-tree file holds its pointer text instead of the document. A checkout could not rebuild it, or the clone was made before zippygit was installed. Fix: [`git zippy checkout`](#checkout). |

A tree only in `refs/zippy/local` is fine while `REV` is on no remote branch: it is a version not pushed yet. Ends with `N pointer(s) at REV: X ok, Y problem(s)`, with `, Z not pushed yet (refs/zippy/local)` when there are such trees. Exit status 0 when there are no problems, so CI can run `git zippy verify` after a checkout.

`verify` doesn't detect tracked documents committed as plain files (without zippygit).

## sync

```
git zippy sync [REMOTE]
```

First adds to `refs/zippy/parts` the trees in `refs/zippy/local` whose commits are already on `REMOTE`'s branches (pushed with `--no-verify`, or by a tool that runs no hooks). Then pushes `refs/zippy/parts` to `REMOTE` (default `origin`). If the remote's container has moved, fetches it, merges the two (a union; it can't conflict) and pushes again, up to 3 attempts. The `pre-push` hook runs the same push steps.

## prune

```
git zippy prune
```

Drops from `refs/zippy/local` the parts trees that no branch, tag, remote branch, stash or reflog entry names any more: versions amended or rebased away, and deleted branches, once git has expired their reflog entries. Prints how many were dropped and kept. Dropped trees are removed by the next `git gc` (after `gc.pruneExpire`, two weeks by default).

## version

```
git zippy version
```

Prints `git-zippy <version>`. `--version` is an alias.

## hook

```
git zippy hook post-commit
git zippy hook pre-push REMOTE URL
```

Called by the hooks zippygit installs; not meant to be run by hand.

- `post-commit` adds the parts trees of the documents the commit changed to `refs/zippy/local`, then keeps in `refs/zippy/staged` only the versions not committed yet that the staging area or a stash still holds.
- `pre-push` reads the refs being pushed from standard input. It refuses the push if a pushed pointer names a parts tree this repository doesn't have, adds the trees of the pushed commits to `refs/zippy/parts`, then pushes the container as `sync` does, and drops the published trees from `refs/zippy/local`. If the container push fails, the hook fails, so git doesn't push the branch.
