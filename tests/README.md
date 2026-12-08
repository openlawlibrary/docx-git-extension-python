# git-zippy tests

Black-box tests: they drive `git` and `git zippy` on the command line and read
results back the same way. Nothing imports the extension, so the same suite
tests the Python extension today and the Rust binary later (`--zippy DIR`).
When behaviour has to change, change the extension (or one test's
expectation), not the framework.

```bash
pip install pytest pytest-xdist            # in the Python that has pygit2 and zlib-ng
pytest tests -n auto                        # everything (about a minute on 8 cores)
pytest tests -m "not slow"                  # without the random scenarios
pytest tests/scenarios --seeds 40 --steps 30
pytest tests --corpus ~/documents           # also every real document in that folder
pytest tests --zippy /path/to/rust/build --zippy-install=""
```

| Option | Default | |
|---|---|---|
| `--zippy DIR` | this checkout | where `git-zippy` (launcher or binary) is |
| `--zippy-install ARGS` | `--python <this python>` | extra arguments for `git zippy install` |
| `--corpus DIR` | `$ZIPPY_CORPUS` | real documents; never commit them (the repository is public) |
| `--autocrlf` | `false` | `core.autocrlf` everywhere (`true` to mimic Windows) |
| `--seeds N`, `--steps N` | 3, 15 | random scenarios |

Every test runs in an isolated HOME (`GIT_CONFIG_NOSYSTEM=1`, own global config,
`git lfs install`, `git zippy install`), under pytest's temporary directory. The
origin is a bare repository reached over `file://`; Git LFS uses its built-in
file transfer (objects land in `origin/repo.git/lfs/objects`), so no server is
needed.

## Layout

```
tests/
  conftest.py              options, isolated environment, fixtures
  framework/
    git_repo.py            GitRepo: git commands, pointers, checkout without touching the tree
    documents.py           generated .docx/.odt/.epub (Document values, presets, edits)
    scenario.py            Scenario (bare origin + clients), Client, pushed-bytes counter
    setup_manager.py       SetupManager + Task (taf's pattern)
    tasks.py               what users do: edit, commit, branch, merge, push, pull, gc, ...
    checks.py              what must hold: identical checkouts, verify, gc, push size, ...
  integration/
    test_roundtrip.py      layer 1: one repository - kinds, producers, LFS, paths, versions
    test_clean.py          the clean fast path: an unchanged document keeps its pointer,
                           ZIPPY_FULL_CLEAN=1, a zippy-lfs change still re-splits
    test_branches.py       switching branches, delete, re-add, rename
    test_collaboration.py  layer 2: several users - races, conflicts, held-back push, push size,
                           clone before install, container overwritten on the origin
    test_history.py        amend, rebase, cherry-pick, merge, reset, force-push, gc, history
    test_filter_process.py the long-running filter in every mode (delayed, spilled, serial,
                           single-file filters); a failed document holds its
                           pointer text and doesn't stop the others
    test_install.py        `git zippy install` sets up the current repository only if it uses
                           zippy (conftest also fails the run if it changes the extension's
                           own checkout or the repository pytest was started in)
    test_known_gaps.py     strict xfails for known problems (CLAUDE.md §4 fetch size, local-path
                           clone)
  perf/
    bench_filter.py        not a test: single-file vs long-running filter timings
                           (python tests/perf/bench_filter.py --corpus DIR)
    bench_container.py     not a test: container storage under gc --auto, push size per
                           pack setting (writes refs/zippy/parts directly)
  scenarios/
    test_random_operations.py   layer 3: random user actions, checked against the invariants
```

## Writing a test

Fixtures follow taf (`taf/tests/test_updater/conftest.py`) and platform's
integration tests: per-test origin and client directories, one indirect-
parametrized fixture that builds the starting state, and SetupManager tasks for
what happens next.

```python
@pytest.mark.parametrize("pushed_repo", [{
    "documents": {"a.docx": "with_image", "b.odt": "text"},   # presets in documents.PRESETS
    "lfs": True, "versions": 2, "branches": ["feature"],
}], indirect=True)
def test_something(pushed_repo):
    alice = pushed_repo.publisher              # made and pushed the documents
    bob = pushed_repo.clone("bob")
    SetupManager(pushed_repo, repo=bob) \
        .add_task(tasks.edit_document, {"path": "a.docx", "message": "edit", "repetitions": 3}) \
        .add_task(tasks.push) \
        .execute_tasks()
    checks.check_fresh_clone(pushed_repo)      # every pushed version, in a new clone
```

- `scenario` is the bare fixture (empty origin) when a test builds everything itself.
- Every document a task writes is registered by sha256, so checks compare a
  checkout with the exact bytes that went in, not only with the pointer's HASH.
- `tasks.push` returns the bytes sent to the origin, container push included
  (a `receivepack` wrapper counts them; LFS uploads are not counted);
  `tasks.fetch` returns the bytes the origin sent back (an `uploadpack` wrapper).
- A task that rewrites a document in place stages it with `tasks.stage`, which
  checks that the index pointer's HASH is the bytes just written (see its
  docstring: a same-size edit can hit git's stat cache).
- A new kind of user action goes into `tasks.py`; a new property into
  `checks.py`, and, if it should always hold, into the random scenarios.
- A known problem is a strict `xfail` in `test_known_gaps.py`, so a fix shows up
  as XPASS.

## The invariants

1. A document in the working tree is the exact bytes that went in, and
   `git status` stays clean (clean is deterministic).
2. Every version of every document on a pushed branch checks out
   byte-identical in a fresh clone, and `git zippy verify` passes there.
3. A failed container push holds the branch back.
4. gc never loses a committed version (checked with the origin unreachable).
5. A one-character edit pushes a few KB, not the document (budget 12 KB,
   measured ~4.1 KB; a sparse push sends 67 KB-1.3 MB and fails it). The same
   holds for the fetch when the server has `pack.useSparse=false` (measured
   4.2 KB; a default server sends 1.27 MB: `test_known_gaps`).
6. A pointer whose parts tree is not on the origin never checks out as a wrong
   or empty file: the checkout fails and names the document.

## The cases (the user's list) and their tests

| # | Case | Tests |
|---|---|---|
| 1 | Happy path | `test_roundtrip::test_happy_path` |
| 2 | Git commands: reset, commit --amend, checkout -b, merge, rebase | `test_history`: `test_reset_and_redo`, `test_reset_mixed_and_soft`, `test_stash`, `test_amend_before_push`, `test_amend_after_push_force`, `test_merge_branch_with_new_document`, `test_rebase_onto_updated_main`, `test_cherry_pick`; `checkout -b` throughout; all of them in the random scenarios |
| 3 | Same name, different extensions | `test_roundtrip::test_same_name_different_extensions` |
| 4 | Multiple files in one checkout | `test_roundtrip::test_multiple_documents_in_one_checkout` |
| 5 | Overriding an existing ref | `test_history::test_overriding_a_branch` (reset + force-push, `branch -f`); `test_collaboration::test_container_overwritten_on_origin` (the origin's container set back) |
| 6 | Deleting a document | `test_branches::test_delete_document` |
| 7 | Switching branches with different documents | `test_branches::test_switch_branches_with_different_documents` |
| 8 | Switching branches, same documents, modified | `test_branches::test_switch_branches_with_same_documents_modified` |
| 9 | Hashes through historical versions | `test_history::test_multi_version_history_after_gc`; `checks.check_all_versions` in every `check_fresh_clone` |
| 10 | v1/v2/v3, gc --prune=now, check out each revision | `test_history::test_multi_version_history_after_gc` |
| 11 | Clone round trip over file://: push, clone, install, fetch, checkout tip and history | `test_collaboration::test_clone_before_install`; `checks.check_fresh_clone` everywhere; the pointer's own instructions: `test_known_gaps::test_pointer_notice_instructions_work` (fails) |
| 12 | Odd filenames: spaces, .lock, report.docx beside report.odt | `test_roundtrip::test_odd_filenames` |
| 13 | Renaming | `test_branches::test_rename_keeps_content_and_history` |
| 13 | Committing but not pushing | `test_history::test_commit_without_push`; what a later push sends: `test_local_ref::test_unpushed_versions_stay_local` |
| 14 | Clean clone | `test_roundtrip::test_clean_clone` |
| 15 | Deleting a document and adding it again | `test_branches::test_delete_and_add_again` |
| 16 | Adding another extension | `test_roundtrip::test_adding_another_extension` |
| 17 | Images, LFS | `test_roundtrip::test_images_and_lfs`, `test_roundtrip::test_shared_image_stored_once`, `test_collaboration::test_one_char_edit_push_size`, `test_one_char_edit_fetch_size` |
| 18 | Zip structures (from the playground suite): comment, data descriptors, directory entries, non-ASCII part names, level 9, a raw part, zip64, LZMA, encryption, trailing bytes, not a zip | `test_roundtrip::test_zip_structure` (duplicate part names included) |
| 19 | A push that skipped the hooks (`--no-verify`) | `test_collaboration::test_push_without_hooks_is_caught_and_repaired` |
