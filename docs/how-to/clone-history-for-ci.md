# How to clone only the commit history for CI

This guide shows you how to clone a zippygit repository with its commits but without any document data. Use it in CI jobs that check history and never open a document, for example a job that validates the commit chain of a branch or of a custom ref.

A normal clone downloads `refs/zippy/parts`, which holds every version of every document. This clone downloads commits only, so it stays small and fast however many documents the repository has.

## Before you start

- The git server must allow partial clone. GitHub and GitLab do. On a self-hosted server, set `uploadpack.allowFilter` in the server's repository:

  ```bash
  git config uploadpack.allowFilter true
  ```

- The job must read commits only: messages, authors, dates, parents, signatures, and the commit hashes. It must not read files, diffs, or trees. See [What the job can read](#what-the-job-can-read).

- zippygit does not need to be installed on the CI machine. No document is checked out, so the zippy filter never runs.

## Clone the branches

```bash
git clone --filter=tree:0 --no-checkout <url> repo
cd repo
```

- `--filter=tree:0` downloads commits without their trees and files.
- `--no-checkout` leaves the working folder empty. Without it, git would download the files of the default branch and run the zippy filter on every document.

The clone holds every branch's commits under `refs/remotes/origin/*`. git also downloads one object you didn't ask for: the root tree of the default branch, a few hundred bytes, without its files or subfolders.

## Fetch the parts container's commits too

Skip this step if the job checks only branches. To check the commit chain of `refs/zippy/parts` as well, fetch it with the same filter:

```bash
git fetch --filter=tree:0 origin +refs/zippy/parts:refs/zippy-remotes/origin/parts
```

A plain `git fetch` doesn't bring `refs/zippy/parts`. zippygit adds that fetch rule to a repository the first time its filter runs, and in this clone it never runs.

## Check the result

The clone should hold commits and at most one tree:

```bash
git cat-file --batch-all-objects --batch-check='%(objecttype)' | sort | uniq -c
```

```
    27 commit
     1 tree
```

## What the job can read

These read commits only and work offline:

```bash
git log --format='%H %P %an %s' origin/main
git rev-list --parents origin/main
git cat-file commit <commit>
git verify-commit <commit>
```

Anything that reads a commit's files or tree makes git download the missing objects from the server, one request at a time: `git log --stat`, `git log -p`, `git diff`, `git show` without `--no-patch`, `git ls-tree`, `git checkout`. Avoid them in this clone. A tool built on libgit2 or pygit2 can't download missing objects at all and fails with "object not found".

> **Caution:** Don't check out a branch in this clone. If zippygit is installed, the checkout fails with a missing-object error for every document, because zippygit can't download parts on demand in a partial clone. Make a normal clone for jobs that need the documents.
