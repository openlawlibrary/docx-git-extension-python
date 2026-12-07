# Configuration, environment variables and files

## Requirements

| Component | Version | Needed for |
|---|---|---|
| git | 2.11 or newer for the long-running filter | everything |
| Python | 3 | everything |
| `pygit2` | | everything |
| `zlib-ng` (Python package) | 2.2.x | reproducing Word for the web parts; without it they go to the fallback |
| `zippy-preflate` helper | built from `preflate-helper/`, preflate-rs 0.7.6, Rust 1.89 or newer | fallback compression; without it, parts no profile or deduced model reproduces get a residual |
| Git LFS | | `zippy-lfs` |

A shared system zlib is also needed for the `msword` profile.

## Git configuration

`git zippy install` writes these keys, to `~/.gitconfig` or, with `--local`, to the repository:

| Key | Value |
|---|---|
| `filter.zippy.process` | `"<python>" "<ext>/filter_process.py"`: one filter process per git command (git 2.11+). Git prefers it to `clean` and `smudge`. |
| `filter.zippy.clean` | `"<python>" "<ext>/clean_filter.py" %f`: one process per document, for older git |
| `filter.zippy.smudge` | `"<python>" "<ext>/smudge_filter.py" %f` |
| `filter.zippy.required` | `true`: a filter failure fails the git command for that file |
| `zippy.python` | the Python the launcher runs |

Each repository gets these on its first filter run:

| Key | Value |
|---|---|
| `remote.<name>.fetch` | an added `+refs/zippy/parts:refs/zippy-remotes/<name>/parts` for each remote (also added for a new remote at its first push) |
| `zippy.setup` | the setup version; when it changes, the repository's hooks are rewritten on the next filter run |

## Environment variables

| Variable | Default | Effect |
|---|---|---|
| `ZIPPY_FULL_CLEAN` | unset | When set, clean always unpacks the document, instead of keeping the index's pointer for unchanged bytes. |
| `ZIPPY_LOG` | unset (warnings and errors only) | `info` or `debug`: write detail to the log files. |
| `ZIPPY_PREFLATE` | unset | Path of the `zippy-preflate` helper. Searched first; then `preflate-helper/target/release/` in the extension, then `PATH`. |
| `ZIPPY_JOBS` | `1` | Experimental. With N > 1, checkout rebuilds large documents in parallel with N workers (git's delayed checkout). With threads this is usually slower than serial. |
| `ZIPPY_POOL` | `thread` | Experimental. `process`: use worker processes for `ZIPPY_JOBS`, which does run in parallel but uses more memory. |
| `ZIPPY_DELAY_MIN` | `65536` | Bytes of parts below which a document is never rebuilt in parallel. |
| `ZIPPY_DELAY_MEMORY` | 256 MiB | Memory for finished parallel rebuilds; past it they wait in `.git/zippy-delayed-*`. |

`ZIPPY_PARTS_SYNC` is set internally while the container is pushed; don't set it.

## Refs

| Ref | Content |
|---|---|
| `refs/zippy/parts` | The parts container: a commit whose tree holds every parts tree at `<2 hex>/<2 hex>/<tree id>`. Pushed by the `pre-push` hook. |
| `refs/zippy/local` | Parts trees of commits not pushed yet, in the same layout: one commit with no parent, replaced on every change. Never pushed or fetched. |
| `refs/zippy/staged` | Parts trees of versions cleaned but not committed yet (staged or stashed), at `<2 hex>/<2 hex>/<pointer blob id>`, each entry pointing at its parts tree. Written by clean, tidied by `post-commit`. Never pushed or fetched. |
| `refs/zippy-remotes/<remote>/parts` | A remote's container, as last fetched. |

## Hooks

| Hook | Runs |
|---|---|
| `post-commit` | `git-zippy hook post-commit`, then git-lfs's `post-commit` if git-lfs is installed |
| `pre-push` | `git-zippy hook pre-push`, then git-lfs's `pre-push` |

Hooks call the launcher by its absolute path. A hook written by something other than zippygit or git-lfs is left alone, and `install` says what to add to it. When `core.hooksPath` is set, `git zippy env` reports that instead of the hook state.

## Files

| Path | Content |
|---|---|
| `zippy_clean.log`, `zippy_smudge.log` | In the working tree. Warnings and errors, or more with `ZIPPY_LOG`. Created only when there is something to write. |
| `.git/lfs/objects/` | LFS parts, written there directly by clean. |
| `.git/zippy-delayed-*` | Temporary, only with `ZIPPY_JOBS` > 1; removed when the filter exits. |

## Paths inside a parts tree

A parts tree holds the document's entries at their own names, plus reserved paths under `.zippy/`:

| Path | Content |
|---|---|
| `.zippy/residual/<entry name>` | The patch from a part's closest deduced model to its original stream (`residual=1`) |
| `.zippy/part/<n>[.ext]` | The plain bytes of entry `n` when its name can't be used (`part=<n>`) |
| `.zippy/opaque/<n>` | The stored bytes of entry `n` when it can't be unpacked (`opaque=1`) |
| `.zippy/layout` | The layout patch (`ARCHIVE layout=1`) |
| `.zippy/raw/<entry name>` | Read but no longer written: original compressed bytes (`raw=1`) |
| `.zippy/original` | The whole document, for `PROFILE original` |
