"""
Layer 2: several users, one origin. Pushes race, branches diverge, and
whatever reaches the origin must check out for everyone.
"""

import hashlib
import os
import re

import pytest

from tests.framework import checks, tasks
from tests.framework.git_repo import GitRepo
from tests.framework.setup_manager import SetupManager

TWO_DOCS = {"documents": {"a.docx": "with_image", "b.docx": "text"}}


def test_second_user_edits_first_pulls(pushed_repo):
    alice = pushed_repo.publisher
    bob = pushed_repo.clone("bob")
    checks.check_worktree(bob)

    SetupManager(pushed_repo, repo=bob) \
        .add_task(tasks.edit_document, {"path": "a.docx", "message": "bob edits a"}) \
        .add_task(tasks.push) \
        .execute_tasks()

    tasks.pull(alice)
    checks.check_worktree(alice)
    assert alice.read("a.docx") == bob.read("a.docx")
    checks.check_verify(alice)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_push_race_different_branches(pushed_repo):
    """Bob pushes after Alice: the container push is rejected first, merged,
    and goes through on the retry; both branches stay complete."""
    alice = pushed_repo.publisher
    bob = pushed_repo.clone("bob")
    tasks.create_branch(bob, "feature")
    tasks.edit_document(bob, "b.docx", "bob edits b")

    tasks.edit_document(alice, "a.docx", "alice edits a")
    tasks.push(alice, "main")
    tasks.push(bob, "feature")

    checks.check_on_origin(pushed_repo, "feature", bob.head())
    tasks.fetch(bob)
    checks.check_verify(bob, "origin/main", "origin/feature")
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_push_race_same_branch_different_documents(pushed_repo):
    alice = pushed_repo.publisher
    bob = pushed_repo.clone("bob")
    tasks.edit_document(alice, "a.docx", "alice edits a")
    tasks.edit_document(bob, "b.docx", "bob edits b")
    tasks.push(alice)

    tasks.push(bob, expect="rejected")                      # git's own non-fast-forward
    assert not tasks.pull(bob), "different documents must merge without a conflict"
    tasks.push(bob)

    checks.check_worktree(bob)
    tasks.pull(alice)
    checks.check_worktree(alice)
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("side", ["ours", "theirs"])
def test_push_race_same_document_conflicts(pushed_repo, side):
    """Two edits of one document conflict (merge=binary), as any binary file
    would; either side resolves it and checks out everywhere."""
    alice = pushed_repo.publisher
    bob = pushed_repo.clone("bob")
    tasks.edit_document(alice, "a.docx", "alice edits a")
    tasks.edit_document(bob, "a.docx", "bob edits a")
    tasks.push(alice)

    rejected = tasks.push(bob, expect="rejected")
    assert "fetch first" in rejected.stderr or "non-fast-forward" in rejected.stderr, rejected.stderr
    tasks.fetch(bob)
    proc = bob.run("merge", "--no-edit", "origin/main", check=False)
    assert proc.returncode != 0 and tasks.conflicts(bob) == ["a.docx"]
    tasks.resolve(bob, side)
    tasks.push(bob)

    tasks.pull(alice)
    checks.check_worktree(alice)
    checks.check_worktree(bob)
    assert alice.read("a.docx") == bob.read("a.docx")
    checks.check_fresh_clone(pushed_repo)


def test_three_users_three_branches(pushed_repo):
    users = [pushed_repo.publisher, pushed_repo.clone("bob"), pushed_repo.clone("carol")]
    for user in users:
        tasks.create_branch(user, f"work-{user.name}")
        tasks.edit_document(user, "a.docx", f"{user.name} edits a")
    for user in users:
        tasks.push(user)
    fresh = checks.check_fresh_clone(pushed_repo)
    assert len(checks.remote_branches(fresh)) == 4


def test_branch_held_back_when_container_push_fails(pushed_repo):
    """pre-push pushes the container first; if that fails the branch must not
    be pushed, or the origin would have pointers nobody can check out."""
    publisher = pushed_repo.publisher
    before = publisher.head()
    tasks.install_origin_hook(pushed_repo.origin, "pre-receive",
                              'while read old new ref; do case "$ref" in refs/zippy/*) '
                              'echo "container refused" >&2; exit 1;; esac; done\n')
    tasks.edit_document(publisher, "a.docx", "edit")
    tasks.push(publisher, expect="rejected")
    checks.check_on_origin(pushed_repo, "main", before)

    (pushed_repo.origin.path / "hooks" / "pre-receive").unlink()
    tasks.push(publisher)
    checks.check_on_origin(pushed_repo, "main", publisher.head())
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"big.docx": "large"}, "lfs": False}, id="images-in-git"),
    pytest.param({"documents": {"big.docx": "large"}, "lfs": True}, id="images-in-lfs",
                 marks=pytest.mark.lfs),
], indirect=True)
def test_one_char_edit_push_size(pushed_repo):
    """A one-character edit sends the changed part and a few trees, not the
    document's unchanged parts (CLAUDE.md §4: the non-sparse container push)."""
    publisher = pushed_repo.publisher
    assert len(publisher.read("big.docx")) > 1_000_000
    tasks.edit_document(publisher, "big.docx", "one character")
    result = tasks.push(publisher)
    checks.check_pushed_at_most(result, 12_000)   # measured ~4.1 KB
    checks.check_fresh_clone(pushed_repo)


def one_char_edit_fetch(scenario) -> int:
    """Bob has the large document; Alice changes one character and pushes;
    returns what Bob's next fetch brings."""
    alice = scenario.publisher
    bob = scenario.clone("bob")
    tasks.edit_document(alice, "big.docx", "one character")
    tasks.push(alice)
    sent = tasks.fetch(bob)
    tasks.pull(bob)
    checks.check_worktree(bob)
    return sent


@pytest.mark.parametrize("pushed_repo", [{"documents": {"big.docx": "large"}, "lfs": False}],
                         indirect=True)
def test_one_char_edit_fetch_size(pushed_repo):
    """The fetch side of the push-size budget. The server's pack-objects walks
    sparsely by default, like the client's (CLAUDE.md §4), so the origin is set
    up as recommended for a self-hosted server: pack.useSparse=false. The
    default server is test_known_gaps::test_fetch_size_default_server."""
    pushed_repo.origin.run("config", "pack.useSparse", "false")
    sent = one_char_edit_fetch(pushed_repo)
    assert sent <= 12_000, f"fetch brought {sent} bytes, budget 12000"


def test_push_without_hooks_is_caught_and_repaired(pushed_repo):
    """A push that skips the hooks (--no-verify) leaves pointers on the origin
    whose parts trees are not there. A fresh clone must not write a wrong or
    empty document: it finishes, the document holds its pointer text and is
    reported. `git zippy sync` from the clone that has the trees repairs the
    origin, and `git zippy checkout` then rebuilds the document."""
    p = pushed_repo.publisher
    tasks.add_documents(p, {"new.docx": "small"}, "added, pushed without hooks", seed=9)
    p.run("push", "-q", "--no-verify", "origin", "main")
    proc = GitRepo(pushed_repo.client_dir).run("clone", "-q", pushed_repo.url, "broken", check=False)
    assert proc.returncode == 0, proc.stderr
    assert "new.docx" in proc.stderr and "git zippy checkout" in proc.stderr, proc.stderr
    broken = GitRepo(pushed_repo.client_dir / "broken")
    assert broken.read("new.docx") == broken.pointer_text("HEAD", "new.docx")
    report = p.run("zippy", "verify", check=False)
    assert report.returncode != 0 and "NOT PUBLISHED  new.docx" in report.stdout, report.stdout
    assert "--no-verify" in report.stdout and "git zippy sync" in report.stdout, report.stdout
    tasks.sync(p)
    checks.check_verify(p)
    checks.check_fresh_clone(pushed_repo)
    broken.run("zippy", "checkout")
    assert broken.read("new.docx") == p.read("new.docx")


def clone_without_zippy(scenario, name):
    """A clone made where the extension is not installed: pointers on disk."""
    config = scenario.root / f"{name}-no-zippy.gitconfig"
    config.write_text("[user]\n\tname = Test\n\temail = test@example.invalid\n")
    client = scenario.clone(name, env={"GIT_CONFIG_GLOBAL": str(config)})
    assert client.read("a.docx").startswith(b"ZIPPY-POINTER")
    return client


def test_pointer_notice_instructions_work(pushed_repo):
    """Case 11, the way the pointer itself says: run the commands quoted in its
    first line, in order, and every document is back with nothing modified."""
    late = clone_without_zippy(pushed_repo, "late")
    notice = late.read("a.docx").split(b"\n", 1)[0].decode()
    commands = re.findall(r"'git ([^']+)'", notice)
    assert commands and commands[0] == "zippy install", notice
    for command in commands:
        late.run(*command.split())
    checks.check_worktree(late)
    checks.check_status_clean(late)


@pytest.mark.parametrize("pushed_repo", [TWO_DOCS], indirect=True)
def test_zippy_checkout_keeps_other_changes(pushed_repo):
    """`git zippy install` in a clone made before it lists the pointer files;
    `git zippy checkout` restores exactly those: a pointer edited by hand and
    a staged new file are left as they are."""
    late = clone_without_zippy(pushed_repo, "late")
    no_zippy = {"GIT_CONFIG_GLOBAL": str(pushed_repo.root / "late-no-zippy.gitconfig")}
    edited = late.read("b.docx") + b"my note\n"
    late.write("b.docx", edited)
    late.write("notes.txt", b"staged, not committed\n")
    late.run("add", "notes.txt", env=no_zippy)               # done before installing
    installed = late.run("zippy", "install").stdout
    assert "a.docx" in installed and "git zippy checkout" in installed, installed
    assert "b.docx" not in installed, installed
    out = late.run("zippy", "checkout").stdout
    assert "restored 1 of 1" in out, out
    assert hashlib.sha256(late.read("a.docx")).hexdigest() == late.pointer("HEAD", "a.docx")["HASH"]
    assert late.read("b.docx") == edited
    assert "A  notes.txt" in late.git("status", "--short")
    assert "restored" not in late.run("zippy", "checkout").stdout   # nothing left to do


def test_pointer_text_is_kept_only_when_unchanged(pushed_repo):
    """Files that still hold their pointer text don't break other commands:
    after a touch, `git add -A` and `git status` run clean on them and get the
    same pointer back. A pointer edited by hand is still refused."""
    late = clone_without_zippy(pushed_repo, "late")
    late.run("zippy", "install")
    for path in late.documents("HEAD"):
        os.utime(late.path / path, (1_000_000_000, 1_000_000_000))
    late.write("notes.txt", b"new\n")
    late.run("add", "-A")
    assert late.git("status", "--short") == "A  notes.txt"
    doc = late.documents("HEAD")[0]
    late.write(doc, late.read(doc) + b"my note\n")
    proc = late.run("add", doc, check=False)
    assert proc.returncode != 0 and "not the pointer stored" in proc.stderr, proc.stderr


def test_clone_before_install(pushed_repo):
    """Case 11: someone clones without the extension (pointers in the working
    tree), installs it, and restores the documents the way the clean filter's
    error message says: remove them, check them out again. (The pointer's own
    notice: test_pointer_notice_instructions_work.)"""
    late = clone_without_zippy(pushed_repo, "late")
    late.run("zippy", "install")
    for path in late.documents("HEAD"):
        (late.path / path).unlink()
    late.run("checkout", "--", ".")
    checks.check_worktree(late)
    tasks.fetch(late)
    checks.check_all_versions(late, "origin/main")
    tasks.edit_document(late, "a.docx", "edit after a late install")
    tasks.push(late)
    checks.check_fresh_clone(pushed_repo)


def test_container_overwritten_on_origin(pushed_repo):
    """Case 5 (container): the origin's container is set back to an older
    commit (a force-push from a stale clone). Any clone that still has the
    newer container restores it with its next push or `git zippy sync`."""
    p = pushed_repo.publisher
    container = "refs/zippy/parts"
    old = pushed_repo.origin.rev_parse(container)
    tasks.edit_document(p, "a.docx", "v2")
    tasks.push(p)
    assert pushed_repo.origin.rev_parse(container) != old
    pushed_repo.origin.run("update-ref", container, old)

    p.run("zippy", "sync", "origin")
    checks.check_fresh_clone(pushed_repo)

    pushed_repo.origin.run("update-ref", container, old)
    tasks.edit_document(p, "a.docx", "v3")
    tasks.push(p)
    checks.check_fresh_clone(pushed_repo)
