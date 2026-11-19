"""
Layer 3: random sequences of what users do, checked against the invariants.

Three users share one origin. Each step one of them edits, adds, renames or
deletes a document, branches, switches, amends, merges, rebases, cherry-picks,
pulls, pushes, runs `git zippy sync` or gc. After
every push the pushed branch must verify; at the end everyone pushes
everything and every version of every document must check out in a fresh
clone. A failure prints the seed and the steps so it can be replayed:

    pytest tests/scenarios --seeds 20 --steps 40
    pytest "tests/scenarios/test_random_operations.py::test_random_operations[7]"
"""

import random

import pytest

from tests.framework import checks, tasks
from tests.framework.documents import Document

PRESETS = ("small", "text", "with_image")


def _documents(user):
    return [p for p in user.documents("HEAD") if isinstance(user.document(p), Document)]


def _unpushed(user) -> bool:
    return not user.git("branch", "-r", "--contains", "HEAD")


def _push(user, rnd):
    branch = user.current_branch()
    if tasks.push(user, branch, expect="any").ok:
        checks.check_verify(user, branch)
        return "pushed"
    tasks.pull(user, resolve_with=rnd.choice(["ours", "theirs"]))
    tasks.push(user, branch)
    checks.check_verify(user, branch)
    return "rejected, pulled, pushed"


def _step(user, op, rnd, step):
    docs = _documents(user)
    if op == "edit" and docs:
        path = rnd.choice(docs)
        tasks.edit_document(user, path, f"{user.name} edits {path}")
        return path
    if op == "grow" and docs:
        path = rnd.choice(docs)
        (tasks.add_image if rnd.random() < 0.3 else tasks.add_paragraph)(user, path, message=f"grow {path}")
        return path
    if op == "add" or (op in ("edit", "grow") and not docs):
        path = f"{user.name}/doc-{step}.{rnd.choice(['docx', 'docx', 'odt', 'epub'])}"
        tasks.add_documents(user, {path: rnd.choice(PRESETS)}, f"add {path}", seed=step)
        return path
    if op == "rename" and docs:
        old = rnd.choice(docs)
        new = f"renamed/{step}-{old.rsplit('/', 1)[-1]}"
        tasks.rename_document(user, old, new, f"rename {old}")
        return f"{old} -> {new}"
    if op == "branch":
        name = f"{user.name}-b{step}"
        tasks.create_branch(user, name)
        return name
    if op == "switch":
        names = sorted(set(user.branches()) | {b.split("/", 1)[1] for b in checks.remote_branches(user)})
        name = rnd.choice(names)
        tasks.checkout(user, name)
        return name
    if op == "amend" and docs and _unpushed(user):
        path = rnd.choice(docs)
        tasks.amend(user, path)
        return path
    if op == "merge":
        others = [b for b in user.branches() if b != user.current_branch()]
        if others:
            other = rnd.choice(others)
            conflict = tasks.merge(user, other, resolve_with=rnd.choice(["ours", "theirs"]))
            return f"{other}{' (conflict resolved)' if conflict else ''}"
    if op == "delete" and len(docs) > 1:
        path = rnd.choice(docs)
        tasks.delete_document(user, path, f"delete {path}")
        return path
    if op in ("rebase", "cherry-pick"):
        others = [b for b in user.branches() if b != user.current_branch()]
        if not others:
            return "skipped (no other branch)"
        other = rnd.choice(others)
        if op == "cherry-pick":
            if user.rev_parse(other) == user.head() or user.ok("merge-base", "--is-ancestor", other, "HEAD"):
                return f"skipped ({other} already in)"
            proc = user.run("cherry-pick", other, check=False)
            if proc.returncode != 0:            # a conflict, or nothing left to pick
                user.run("cherry-pick", "--abort", check=False)
                return f"{other}: aborted"
            return other
        if not _unpushed(user):                  # never rewrite what others have
            return "skipped (pushed)"
        proc = user.run("rebase", "-q", other, check=False)
        if proc.returncode != 0:
            user.run("rebase", "--abort", check=False)
            return f"onto {other}: aborted (conflict)"
        return f"onto {other}"
    if op == "sync":
        tasks.sync(user)
        return "ok"
    if op == "pull":
        return "conflict resolved" if tasks.pull(user, rnd.choice(["ours", "theirs"])) else "ok"
    if op == "push":
        return _push(user, rnd)
    if op == "gc":
        tasks.gc_prune(user)
        return "ok"
    return "skipped"


OPS = {"edit": 5, "grow": 1, "add": 1, "rename": 1, "delete": 1, "branch": 2, "switch": 2,
       "amend": 1, "merge": 1, "rebase": 1, "cherry-pick": 1, "pull": 2, "push": 3, "sync": 1,
       "gc": 1}


@pytest.mark.slow
@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "with_image", "b.odt": "text"}}],
                         indirect=True)
def test_random_operations(pushed_repo, seed, request):
    rnd = random.Random(seed)
    users = [pushed_repo.publisher, pushed_repo.clone("bob"), pushed_repo.clone("carol")]
    log = []
    try:
        for step in range(request.config.getoption("steps")):
            user = rnd.choice(users)
            op = rnd.choices(list(OPS), weights=list(OPS.values()))[0]
            log.append(f"{step:3} {user.name:<9} on {user.current_branch():<16} {op:<11}")
            log[-1] += f" {_step(user, op, rnd, step)}"
            checks.check_worktree(user)

        # converge: everyone pushes every branch
        for user in users:
            for branch in user.branches():
                tasks.checkout(user, branch)
                log.append(f"end {user.name:<9} push {branch}: {_push(user, rnd)}")
            checks.check_worktree(user)
        checks.check_fresh_clone(pushed_repo)
    except Exception as e:
        raise AssertionError(f"seed {seed}, steps:\n" + "\n".join(log)
                             + f"\n\n{type(e).__name__}: {e}") from e
