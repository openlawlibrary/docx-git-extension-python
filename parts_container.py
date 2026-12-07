#!/usr/bin/env python3
"""
parts_container.py - one ref that keeps every document's parts tree reachable.

WHY

A pointer names its parts tree by oid (TREE line). Git only keeps, fetches and
pushes objects that a ref reaches, so something has to reach every parts tree
ever committed - with one ref, however many documents there are:

    refs/zippy/parts  ->  commit  ->  tree
                                      ab/
                                        cd/
                                          abcd1234...   (a parts tree)

Each parts tree sits at <first 2 hex>/<next 2 hex>/<its full oid>.

  * Fixed two levels (65,536 buckets): a tree's path depends only on its oid,
    so every clone and branch puts it in the same place. ~5 trees per bucket
    at 300k document versions, so adding one rewrites three small trees.
  * Keyed by the tree's own oid: the name is self-checking, identical part
    sets share one entry, and smudge needs no lookup - it resolves TREE by oid.
  * Append-only. Containers merge by union, which never conflicts: the same
    name always holds the same tree.

LIFECYCLE

  clean         records every parts tree it writes in refs/zippy/staged,
                once per git command: a version is kept from gc from the
                moment it exists - staged, stashed, or committed without
                hooks. Keyed by the pointer's blob oid: ab/cd/<pointer oid>
                -> the parts tree.
  post-commit   adds the parts trees of the pointers the commit added or
                changed to refs/zippy/local, then rebuilds refs/zippy/staged
                with only what is still uncommitted: entries whose tree is
                not in local or published, and whose pointer the index or a
                stash still holds (no history walk: the index's blob oids
                and the stash commits).
                Neither ref is pushed or fetched: versions of branches never
                pushed, amended and squashed commits stay on this machine.
                Each is a set, not a history: one parentless commit, replaced
                on every change. Local keeps trees until they are published
                or no ref or reflog names their commits (`git zippy prune`).
                Amend and rebase reuse pointers clean already recorded.
  pre-push      before a branch goes out: adds the parts trees of the pushed
                commits (and only those) to refs/zippy/parts, then pushes the
                container. Only when that push is rejected (the remote
                container moved) does it fetch, merge (union, never a
                conflict) and push again. Only then does the branch go - so a
                remote never has a pointer without its tree. If the container
                cannot be pushed, the branch push is stopped. Trees now in the
                container are dropped from refs/zippy/local.
  fetch         +refs/zippy/parts:refs/zippy-remotes/<remote>/parts (set up per
                repository by zippy_setup.py). Fetching never overwrites the
                local container; pre-push merges the two.

Objects fetched with the remote container stay reachable from the tracking
ref, so smudge finds trees committed elsewhere before any merge happens.

COMMANDS (through git zippy, see zippy_cli.py)

    git zippy verify [<rev>]      every pointer at <rev> has its tree
    git zippy sync [<remote>]     publish the trees of commits already on the
                                  remote (a push with --no-verify), merge
                                  with and push to the remote
    git zippy prune               drop from refs/zippy/local the trees no
                                  branch, tag, stash or reflog entry names
                                  any more
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Tuple

import pygit2

import pointer_format
from utils.utils import repo_from_cwd

REF = "refs/zippy/parts"
LOCAL = "refs/zippy/local"            # committed here, not published yet: never pushed
STAGED = "refs/zippy/staged"          # cleaned here, not committed yet: never pushed
ZERO_OID = "0" * 40
TRACKING = "refs/zippy-remotes/{remote}/parts"
SYNC_ENV = "ZIPPY_PARTS_SYNC"         # set while the container itself is being pushed
MAX_POINTER_BYTES = 1 << 20          # a pointer is a few KB; never read assets to find out
PUSH_ATTEMPTS = 3
ZERO = re.compile(r"0+")
# What git says when the remote ref moved, or we are behind it: fetch, merge, retry.
RACE = re.compile(r"non-fast-forward|fetch first|stale info|cannot lock ref|failed to update ref")


def log(msg: str) -> None:
    sys.stderr.write(f"[zippy] {msg}\n")


def key_path(oid: str) -> str:
    return f"{oid[:2]}/{oid[2:4]}/{oid}"


def tracking_ref(remote: str) -> str:
    # A push to a bare URL has no remote name; give it a stable, legal one.
    if not re.fullmatch(r"[A-Za-z0-9._-]+", remote):
        remote = "url-" + hashlib.sha1(remote.encode()).hexdigest()[:12]
    return TRACKING.format(remote=remote)


def _commit_at(repo, ref: str) -> Optional[pygit2.Commit]:
    try:
        return repo.references[ref].peel(pygit2.Commit)
    except (KeyError, ValueError):
        return None


def contains(tree: Optional[pygit2.Tree], oid: str) -> bool:
    return tree is not None and key_path(oid) in tree


def _signature(repo) -> pygit2.Signature:
    try:
        return repo.default_signature
    except (KeyError, pygit2.GitError):
        return pygit2.Signature("git-zippy", "git-zippy@localhost")


# --- building container trees ----------------------------------------------------

def with_trees(repo, base: Optional[pygit2.Tree], oids: Iterable[str]) -> Optional[pygit2.Oid]:
    """`base` plus every tree in `oids`; None when all of them are already there."""
    groups: Dict[str, Dict[str, List[str]]] = {}
    for oid in sorted(set(oids)):
        if not contains(base, oid):
            groups.setdefault(oid[:2], {}).setdefault(oid[2:4], []).append(oid)
    if not groups:
        return None

    def sub(tree, name):
        return repo[tree[name].id] if tree is not None and name in tree else None

    root = repo.TreeBuilder(base) if base is not None else repo.TreeBuilder()
    for ab, cds in groups.items():
        ab_tree = sub(base, ab)
        ab_b = repo.TreeBuilder(ab_tree) if ab_tree is not None else repo.TreeBuilder()
        for cd, leaves in cds.items():
            cd_tree = sub(ab_tree, cd)
            cd_b = repo.TreeBuilder(cd_tree) if cd_tree is not None else repo.TreeBuilder()
            for oid in leaves:
                cd_b.insert(oid, pygit2.Oid(hex=oid), pygit2.GIT_FILEMODE_TREE)
            ab_b.insert(cd, cd_b.write(), pygit2.GIT_FILEMODE_TREE)
        root.insert(ab, ab_b.write(), pygit2.GIT_FILEMODE_TREE)
    return root.write()


def union(repo, a: pygit2.Tree, b: pygit2.Tree, depth: int = 0) -> pygit2.Oid:
    """Every entry of both containers. Only differing buckets are visited."""
    if a.id == b.id:
        return a.id
    builder = repo.TreeBuilder(a)
    for entry in b:
        if entry.name not in a:
            builder.insert(entry.name, entry.id, entry.filemode)
            continue
        mine = a[entry.name]
        if mine.id == entry.id:
            continue
        if depth >= 2:
            # A leaf's name IS its oid, so two different trees under one name
            # can only mean a damaged container. Refuse rather than pick one.
            raise RuntimeError(f"container entry {entry.name} holds two different objects")
        builder.insert(entry.name, union(repo, repo[mine.id], repo[entry.id], depth + 1),
                       pygit2.GIT_FILEMODE_TREE)
    return builder.write()


def _set_ref(repo, oid) -> None:
    repo.references.create(REF, oid, force=True)


def _cas(repo, ref: str, new: Optional[str], old: Optional[str]) -> bool:
    """Move `ref` from `old` to `new` only if it still is `old` (None: absent /
    delete). Hooks of two git commands can run at once; neither may drop the
    other's trees."""
    args = ["-d", ref, old] if new is None else [ref, new, old or ZERO_OID]
    r = subprocess.run(["git", "--git-dir", repo.path, "update-ref", "-m", "git-zippy", *args],
                       capture_output=True, text=True)
    return r.returncode == 0


def leaves(repo, tree: Optional[pygit2.Tree]) -> List[str]:
    """The parts tree oids a container tree holds."""
    if tree is None:
        return []
    return [leaf.name for ab in tree for cd in repo[ab.id] for leaf in repo[cd.id]]


def local_trees(repo) -> List[str]:
    c = _commit_at(repo, LOCAL)
    return leaves(repo, c.tree) if c is not None else []


def published(repo, oid: str) -> bool:
    """In refs/zippy/parts or in a fetched remote container."""
    c = _commit_at(repo, REF)
    return (c is not None and contains(c.tree, oid)) or \
        any(contains(t.tree, oid) for t in _tracking_commits(repo))


def update_local(repo, add: Iterable[str] = (), keep=None, message: str = "zippy local") -> int:
    """
    refs/zippy/local := (its trees + `add`) minus published ones, minus those
    `keep` rejects. One parentless commit, rebuilt from the set (it only holds
    unpublished trees, so it stays small); compare-and-swap, retried if another
    hook moved it. Returns how many trees it holds.
    """
    add = [o for o in add if o in repo]
    for _ in range(PUSH_ATTEMPTS * 2):
        cur = _commit_at(repo, LOCAL)
        have = set(leaves(repo, cur.tree) if cur is not None else [])
        want = {o for o in have | set(add)
                if not published(repo, o) and (keep is None or keep(o))}
        if want == have and cur is not None:
            return len(want)
        old = str(cur.id) if cur is not None else None
        if not want:
            if cur is None or _cas(repo, LOCAL, None, old):
                return 0
            continue
        tree = with_trees(repo, None, want)
        sig = _signature(repo)
        commit = repo.create_commit(None, sig, sig, f"{message}\n", tree, [])
        if _cas(repo, LOCAL, str(commit), old):
            return len(want)
    raise RuntimeError(f"could not update {LOCAL}: it kept changing")


def _staged_entries(repo) -> Dict[str, str]:
    """refs/zippy/staged as {pointer blob oid: parts tree oid}."""
    c = _commit_at(repo, STAGED)
    if c is None:
        return {}
    return {leaf.name: str(leaf.id) for ab in c.tree for cd in repo[ab.id] for leaf in repo[cd.id]}


def _staged_tree(repo, entries: Dict[str, str], base: Optional[pygit2.Tree] = None):
    """A container tree holding `entries` (pointer oid -> parts tree) on top of `base`."""
    groups: Dict[str, Dict[str, Dict[str, str]]] = {}
    for ptr, tree in entries.items():
        groups.setdefault(ptr[:2], {}).setdefault(ptr[2:4], {})[ptr] = tree

    def sub(t, name):
        return repo[t[name].id] if t is not None and name in t else None

    root = repo.TreeBuilder(base) if base is not None else repo.TreeBuilder()
    for ab, cds in groups.items():
        ab_tree = sub(base, ab)
        ab_b = repo.TreeBuilder(ab_tree) if ab_tree is not None else repo.TreeBuilder()
        for cd, items in cds.items():
            cd_tree = sub(ab_tree, cd)
            cd_b = repo.TreeBuilder(cd_tree) if cd_tree is not None else repo.TreeBuilder()
            for ptr, tree in items.items():
                cd_b.insert(ptr, pygit2.Oid(hex=tree), pygit2.GIT_FILEMODE_TREE)
            ab_b.insert(cd, cd_b.write(), pygit2.GIT_FILEMODE_TREE)
        root.insert(ab, ab_b.write(), pygit2.GIT_FILEMODE_TREE)
    return root.write()


def record_staged(repo, pairs: Iterable[Tuple[str, str]]) -> int:
    """
    Add (pointer blob oid, parts tree oid) pairs clean just wrote to
    refs/zippy/staged. Only the buckets they go in are rewritten, so the cost
    does not grow with the set. Compare-and-swap, retried. Returns how many
    were added.
    """
    pairs = dict(pairs)
    for _ in range(PUSH_ATTEMPTS * 2):
        cur = _commit_at(repo, STAGED)
        base = cur.tree if cur is not None else None
        new = {p: t for p, t in pairs.items() if t in repo and not contains(base, p)}
        if not new:
            return 0
        sig = _signature(repo)
        commit = repo.create_commit(None, sig, sig, "zippy staged: clean\n",
                                    _staged_tree(repo, new, base), [])
        if _cas(repo, STAGED, str(commit), str(cur.id) if cur is not None else None):
            return len(new)
    raise RuntimeError(f"could not update {STAGED}: it kept changing")


def _uncommitted_pointers(repo) -> set:
    """Blob oids of the pointers the index (every stage) and the stashes hold
    beyond HEAD: what an uncommitted version can still be found by."""
    found = set()
    repo.index.read()
    for entry in repo.index:
        found.add(str(entry.id))
    try:
        stash = repo.references["refs/stash"]
        commits = [repo[e.oid_new] for e in stash.log()]
    except (KeyError, ValueError, pygit2.GitError):
        commits = []
    for w in commits:                      # stash: W (worktree), parents HEAD, I (index), U
        for c in [w] + list(w.parents[1:]):
            for delta in repo.diff(w.parents[0].tree, c.tree).deltas:
                found.add(str(delta.new_file.id))
    return found


def tidy_staged(repo) -> int:
    """Rebuild refs/zippy/staged with the entries still uncommitted: tree not
    in local or published, pointer still in the index or a stash. After a
    plain commit nothing is left, and the index is not even read. Returns how
    many entries remain."""
    for _ in range(PUSH_ATTEMPTS * 2):
        cur = _commit_at(repo, STAGED)
        if cur is None:
            return 0
        entries = _staged_entries(repo)
        local = _commit_at(repo, LOCAL)
        keep = {p: t for p, t in entries.items()
                if not (local is not None and contains(local.tree, t)) and not published(repo, t)}
        if keep:
            held = _uncommitted_pointers(repo)
            keep = {p: t for p, t in keep.items() if p in held}
        if keep == entries:
            return len(keep)
        if not keep:
            if _cas(repo, STAGED, None, str(cur.id)):
                return 0
            continue
        sig = _signature(repo)
        commit = repo.create_commit(None, sig, sig, "zippy staged: after commit\n",
                                    _staged_tree(repo, keep), [])
        if _cas(repo, STAGED, str(commit), str(cur.id)):
            return len(keep)
    raise RuntimeError(f"could not update {STAGED}: it kept changing")


def _tracking_commits(repo) -> List[pygit2.Commit]:
    """Remote containers fetched into refs/zippy-remotes/*/parts, origin first."""
    refs = sorted((r for r in repo.references
                   if r.startswith("refs/zippy-remotes/") and r.endswith("/parts")),
                  key=lambda r: (r != tracking_ref("origin"), r))
    return [c for c in (_commit_at(repo, r) for r in refs) if c is not None]




def add(repo, oids: Iterable[str], message: str) -> int:
    """Add parts trees to the local container; returns how many were new."""
    oids = list(oids)
    for oid in oids:
        try:
            obj = repo[oid]
        except (KeyError, ValueError):
            raise LookupError(f"parts tree {oid} is not in this repository")
        if obj.type != pygit2.GIT_OBJECT_TREE:
            raise TypeError(f"{oid} is a {obj.type_str}, not a parts tree")
    for _ in range(PUSH_ATTEMPTS * 2):
        current = _commit_at(repo, REF)
        head = current
        if head is None:
            # First container in this clone: build on the fetched remote one, so
            # the next push is a fast-forward rather than a merge of two histories.
            tracked = _tracking_commits(repo)
            head = tracked[0] if tracked else None
        base = head.tree if head is not None else None
        new_tree = with_trees(repo, base, oids)
        if new_tree is None:
            return 0
        n = sum(1 for o in set(oids) if not contains(base, o))
        sig = _signature(repo)
        commit = repo.create_commit(None, sig, sig, f"{message}\n", new_tree,
                                    [head.id] if head is not None else [])
        if _cas(repo, REF, str(commit), str(current.id) if current is not None else None):
            return n
    raise RuntimeError(f"could not update {REF}: it kept changing")


def fetch_for_tree(repo, oid: str) -> bool:
    """
    Fetch the remote containers when a parts tree is missing; True if it is
    there afterwards. `git pull origin master` names its refspec, so git skips
    the configured container refspec - smudge then lands here instead of
    failing. One fetch per remote that carries the container refspec (origin
    when none does).
    """
    remotes = []
    for remote in repo.remotes:
        if any(REF in spec for spec in remote.fetch_refspecs):
            remotes.append(remote.name)
    for name in remotes or ["origin"]:
        r = _git("fetch", "--quiet", "--no-tags", name, f"+{REF}:{tracking_ref(name)}", check=False)
        if r.returncode != 0:
            log(f"fetching {REF} from {name} failed: {r.stderr.strip()[:200]}")
        if oid in pygit2.Repository(repo.path):      # fresh handle: new packs
            log(f"parts tree {oid[:12]} fetched with the {name} container")
            return True
    return False


# --- finding pointers ----------------------------------------------------------------

def tree_of_pointer(data: bytes) -> Optional[str]:
    if len(data) > MAX_POINTER_BYTES or not pointer_format.is_pointer(data):
        return None
    for line in data.decode("utf-8", "replace").splitlines()[:8]:
        if line.startswith("TREE "):
            return line[5:].strip()
    return None


def pointers_in_commit(repo, commit: pygit2.Commit) -> List[Tuple[str, str]]:
    """(path, parts tree oid) for each pointer the commit adds or changes
    against its first parent (all of them for a root commit)."""
    if commit.parents:
        diff = repo.diff(commit.parents[0].tree, commit.tree)
    else:
        diff = commit.tree.diff_to_tree(swap=True)
    found = []
    for delta in diff.deltas:
        if delta.status_char() not in ("A", "M", "C", "R", "T"):
            continue
        f = delta.new_file
        if f.mode not in (pygit2.GIT_FILEMODE_BLOB, pygit2.GIT_FILEMODE_BLOB_EXECUTABLE):
            continue
        blob = repo[f.id]
        if blob.size > MAX_POINTER_BYTES:
            continue
        tree = tree_of_pointer(blob.data)
        if tree:
            found.append((f.path, tree))
    return found


def pointers_at(repo, tree: pygit2.Tree, prefix: str = "") -> Iterable[Tuple[str, str]]:
    """Every pointer in a whole tree (for verify)."""
    for entry in tree:
        path = prefix + entry.name
        if entry.type_str == "tree":
            yield from pointers_at(repo, repo[entry.id], path + "/")
        elif entry.type_str == "blob" and repo[entry.id].size <= MAX_POINTER_BYTES:
            t = tree_of_pointer(repo[entry.id].data)
            if t:
                yield path, t


# --- hooks ------------------------------------------------------------------------------

def keep_commits(repo, commits: Iterable[pygit2.Commit], message: str) -> None:
    """Record the parts trees of these commits in refs/zippy/local (not
    published: pre-push does that for the commits it pushes)."""
    found = [pt for c in commits for pt in pointers_in_commit(repo, c)]
    if not found:
        return
    for p, t in found:
        if t not in repo:
            log(f"{p}: parts tree {t} is missing; the document was not cleaned in this "
                f"repository. Re-add it with 'git add --renormalize {p}'")
    update_local(repo, [t for p, t in found], message=message)


def post_commit() -> None:
    repo = repo_from_cwd()
    commit = repo.head.peel(pygit2.Commit)
    keep_commits(repo, [commit], f"zippy local: after commit {commit.id}")
    tidy_staged(repo)


def _git(*args, env=None, check=True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=check,
                          env={**os.environ, **(env or {})})


def sync(repo, remote: str) -> None:
    """
    Push the local container; only when the remote one moved (the push is
    rejected), fetch it, merge it in (union, never a conflict) and push again.
    Most pushes are therefore one round trip: no ls-remote, no fetch.
    """
    track = tracking_ref(remote)
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        mine = _commit_at(repo, REF)
        if mine is None:
            return                                   # nothing of ours to publish
        # Not sparse. git's default (pack.useSparse, since 2.27) treats an object
        # as already on the remote only if the remote has it at the same path.
        # Here a document's unchanged parts move to a new path with every
        # version (ab/cd/<new tree oid>/...), so a sparse push re-sends all of
        # them - 3 MB instead of 8.7 KB for a one-character edit of a document
        # with images. The full walk costs ~1 s per 100k parts trees.
        push = _git("-c", "pack.useSparse=false", "push", "--quiet", remote, f"{REF}:{REF}",
                    env={SYNC_ENV: "1"}, check=False)
        if push.returncode == 0:
            repo.references.create(track, mine.id, force=True)
            update_local(repo, message="zippy local: after push")   # drop what is published
            return
        if not RACE.search(push.stderr):
            # Not someone else's push in between (LFS upload, permissions,
            # network): another round cannot fix it, so say exactly what failed.
            raise RuntimeError(f"pushing {REF} to {remote} failed, so the branch was not "
                               f"pushed either:\n{push.stderr.strip()}")
        fetch = _git("fetch", "--quiet", "--no-tags", remote, f"+{REF}:{track}", check=False)
        if fetch.returncode != 0:
            raise RuntimeError(f"the remote {REF} moved, and fetching it failed, so the branch "
                               f"was not pushed:\n{fetch.stderr.strip()}")
        # A fresh handle sees the fetched objects. Every object used below must
        # come from it: an object read through the old handle keeps using that
        # handle, which may not find what the fetch just added.
        repo = pygit2.Repository(repo.path)
        mine = repo[mine.id]
        theirs = _commit_at(repo, track)
        if theirs is None:
            continue
        if theirs.id == mine.id or repo.descendant_of(theirs.id, mine.id):
            _set_ref(repo, theirs.id)                # the remote already has all of ours
            update_local(repo, message="zippy local: after push")
            return
        if not repo.descendant_of(mine.id, theirs.id):
            merged = union(repo, mine.tree, theirs.tree)
            sig = _signature(repo)
            c = repo.create_commit(None, sig, sig, "zippy parts: merge remote container\n",
                                   merged, [mine.id, theirs.id])
            _set_ref(repo, c)
            log(f"merged the remote container into {REF} (attempt {attempt})")
    raise RuntimeError(f"could not update {REF} on {remote} after {PUSH_ATTEMPTS} attempts; "
                       f"the branch was not pushed. Try again, or run "
                       f"'git zippy sync {remote}'")


def pre_push(remote: str, lines: Iterable[str]) -> None:
    """
    Runs before git sends the branch. `lines` is the hook's stdin:
    <local ref> <local oid> <remote ref> <remote oid> per pushed ref.
    """
    if os.environ.get(SYNC_ENV):
        return                                      # this is our own container push
    repo = repo_from_cwd()
    import zippy_setup                              # a remote added after setup gets its refspec
    zippy_setup.add_refspecs(repo.workdir or os.getcwd())
    tips, hide = [], []
    for line in lines:
        parts = line.split()
        if len(parts) != 4 or ZERO.fullmatch(parts[1]) or parts[2] == REF:
            continue                                # deletion, or the container itself
        tips.append(parts[1])
        if not ZERO.fullmatch(parts[3]) and parts[3] in repo:
            hide.append(parts[3])
    if tips:
        walker = repo.walk(pygit2.Oid(hex=tips[0]), pygit2.GIT_SORT_NONE)
        for t in tips[1:]:
            walker.push(pygit2.Oid(hex=t))
        for h in hide:
            walker.hide(pygit2.Oid(hex=h))
        for ref in repo.references:
            if ref.startswith(f"refs/remotes/{remote}/"):
                try:
                    walker.hide(repo.references[ref].peel(pygit2.Commit).id)
                except (ValueError, KeyError):
                    pass
        found: Dict[str, str] = {}
        for commit in walker:
            for path, tree in pointers_in_commit(repo, commit):
                found.setdefault(tree, path)
        missing = [(p, t) for t, p in found.items() if t not in repo]
        if missing:
            raise LookupError("not pushing: these pointers name parts trees this repository "
                              "does not have, so nobody could check them out: " +
                              ", ".join(f"{p} ({t[:12]})" for p, t in missing[:10]))
        # Trees committed here are already in by post-commit; trees that came
        # with a fetch are in the remote container, which sync merges if needed.
        # Anything else (hooks off, a commit made by plumbing) is added now.
        extra = [t for t in found if not published(repo, t)]
        add(repo, extra, f"zippy parts: before push to {remote}")
    sync(repo, remote)


# --- maintenance -------------------------------------------------------------------------

def _remote_tips(repo, remote: Optional[str] = None) -> List[pygit2.Oid]:
    prefix = f"refs/remotes/{remote}/" if remote else "refs/remotes/"
    tips = []
    for name in repo.references:
        if name.startswith(prefix) and not name.endswith("/HEAD"):
            try:
                tips.append(repo.references[name].peel(pygit2.Commit).id)
            except (ValueError, KeyError):
                pass
    return tips


def _named_trees(repo, tips: Iterable[pygit2.Oid], wanted: set) -> set:
    """Which of `wanted` the commits reachable from `tips` name (stops as soon
    as all are found)."""
    tips = list(tips)
    found: set = set()
    if not tips or not wanted:
        return found
    walker = repo.walk(tips[0], pygit2.GIT_SORT_NONE)
    for t in tips[1:]:
        walker.push(t)
    for commit in walker:
        for _, t in pointers_in_commit(repo, commit):
            if t in wanted:
                found.add(t)
        if found == wanted:
            break
    return found


def publish_remote_commits(repo, remote: str) -> int:
    """Trees in refs/zippy/local whose commits are already on `remote` (pushed
    with --no-verify, or by a tool that runs no hooks): add them to the
    container, so the next container push publishes them."""
    pending = set(local_trees(repo))
    on_remote = _named_trees(repo, _remote_tips(repo, remote), pending)
    return add(repo, sorted(on_remote), f"zippy parts: commits already on {remote}") if on_remote else 0


def sync_command(repo, remote: str) -> None:
    n = publish_remote_commits(repo, remote)
    if n:
        log(f"{n} parts tree(s) of commits already on {remote} added to {REF}")
    sync(repo, remote)


def prune(repo) -> Tuple[int, int]:
    """Drop from refs/zippy/local the trees that no branch, tag, remote branch,
    stash or reflog entry names any more (amended or rebased away, deleted
    branches - after git has expired their reflog entries, so `git reflog`
    recovery keeps its documents). Returns (kept, dropped)."""
    pending = set(local_trees(repo))
    if not pending:
        return 0, 0
    tips = set()
    for name in list(repo.references) + ["HEAD"]:
        try:
            ref = repo.references[name] if name != "HEAD" else repo.lookup_reference("HEAD")
        except (KeyError, ValueError):
            continue
        if name.startswith("refs/zippy"):
            continue
        try:
            tips.add(ref.peel(pygit2.Commit).id)
        except (ValueError, KeyError, pygit2.GitError):
            pass
        try:
            for entry in ref.log():
                for oid in (entry.oid_new, entry.oid_old):
                    if oid in repo and repo[oid].type == pygit2.GIT_OBJECT_COMMIT:
                        tips.add(oid)
        except (KeyError, ValueError, pygit2.GitError):
            pass
    named = _named_trees(repo, tips, pending)
    kept = update_local(repo, keep=lambda o: o in named, message="zippy local: prune")
    return kept, len(pending) - kept


NOT_PUBLISHED_HELP = """
NOT PUBLISHED: the commit is on a remote branch, but these parts are only in
this clone (refs/zippy/local). Nobody else can check these documents out.
The branch was most likely pushed without zippy's pre-push hook: with
'git push --no-verify', with hooks turned off (core.hooksPath), or by a tool
that does not run hooks.
To fix it, run in this clone:
    git zippy sync origin      (or the remote the branch was pushed to)
It publishes the parts of commits that are already on the remote. Then run
'git zippy verify' again. Other clones that failed to check these documents
out: 'git fetch', then 'git checkout HEAD -- <path>'."""


def verify(repo, rev: str = "HEAD") -> int:
    """Every pointer at `rev` has its parts tree, kept from gc: in the
    container, or - while `rev` is on no remote branch - in refs/zippy/local."""
    commit = repo.revparse_single(rev).peel(pygit2.Commit)
    tree = commit.tree
    containers = [c.tree for c in [_commit_at(repo, REF)] + _tracking_commits(repo) if c is not None]
    local = _commit_at(repo, LOCAL)
    staged = set(_staged_entries(repo).values())       # committed without hooks, say

    def kept_here(t):
        return (local is not None and contains(local.tree, t)) or t in staged
    pushed = any(t == commit.id or repo.descendant_of(t, commit.id) for t in _remote_tips(repo))
    bad = 0
    total = 0
    unpublished = 0
    not_published = 0
    for path, t in pointers_at(repo, tree):
        total += 1
        if t not in repo:
            print(f"MISSING OBJECT  {path}  {t}")
            bad += 1
        elif any(contains(c, t) for c in containers):
            continue
        elif kept_here(t) and not pushed:
            unpublished += 1
        elif kept_here(t):
            print(f"NOT PUBLISHED  {path}  {t}")
            not_published += 1
            bad += 1
        else:
            print(f"NOT IN CONTAINER  {path}  {t}")
            bad += 1
    note = f", {unpublished} not pushed yet ({LOCAL})" if unpublished else ""
    print(f"{total} pointer(s) at {rev}: {total - bad} ok{note}, {bad} problem(s)")
    if not_published:
        print(NOT_PUBLISHED_HELP)
    return 1 if bad else 0
