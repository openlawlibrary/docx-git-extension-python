"""
Layer 1: one document, one repository. A document goes in, is stored as a
pointer, and comes back byte-identical - in the same clone and in a new one.
"""

import pytest

from tests.framework import checks, tasks
from tests.framework.documents import KINDS, PRODUCERS, ZIP_STRUCTURES, make_document, not_a_zip
from tests.framework.git_repo import POINTER_PREFIX
from tests.framework.setup_manager import SetupManager


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {f"doc.{kind}": make_document(kind, images=1, producer=producer)}},
                 id=f"{kind}-{producer}")
    for kind in KINDS for producer in PRODUCERS
], indirect=True)
def test_document_checks_out_identical(pushed_repo):
    publisher = pushed_repo.publisher
    checks.check_worktree(publisher)
    checks.check_verify(publisher)
    checks.check_fresh_clone(pushed_repo)


def test_pointer_is_what_git_stores(pushed_repo):
    publisher = pushed_repo.publisher
    assert publisher.index_blob("a.docx").startswith(POINTER_PREFIX)
    assert publisher.pointer_text("HEAD", "a.docx").startswith(POINTER_PREFIX)
    assert publisher.read("a.docx")[:2] == b"PK"


ODD_NAMES = {
    "with space/a b.docx": "small",
    "ünïcödé/čćžšđ.docx": "small",
    "deep/er/still/c.odt": "small",
    "UPPER.DOCX": "small",
    "x.lock.docx": "small",
    "dir.lock/y.docx": "small",
    "report.docx": "small",
    "report.odt": "small",
    "-dash #hash [brackets] (parens) 'quote'.docx": "small",
    ".hidden.docx": "small",
    "long/" + "n" * 150 + ".docx": "small",          # over Windows' MAX_PATH with the clone path
}


@pytest.mark.parametrize("pushed_repo", [{"documents": ODD_NAMES,
                                          "patterns": ["*.docx", "*.DOCX", "*.odt"]}], indirect=True)
def test_odd_filenames(pushed_repo):
    """Case 12: spaces, non-ASCII, .lock, report.docx beside report.odt, shell
    metacharacters, a hidden file, an upper-case extension, a long name."""
    assert pushed_repo.publisher.documents() == sorted(ODD_NAMES)
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [{"documents": {
    "report.docx": "with_image", "report.odt": "with_image", "report.epub": "with_image"}}],
    indirect=True)
def test_same_name_different_extensions(pushed_repo):
    """Case 3: three documents that differ only in extension stay three."""
    trees = checks.trees_at(pushed_repo.publisher, "HEAD")
    assert len(set(trees.values())) == 3
    tasks.edit_document(pushed_repo.publisher, "report.odt", "edit only the odt")
    tasks.push(pushed_repo.publisher)
    after = checks.trees_at(pushed_repo.publisher, "HEAD")
    assert [p for p in trees if trees[p] != after[p]] == ["report.odt"]
    checks.check_fresh_clone(pushed_repo)


MANY = {f"folder{i % 3}/doc{i}.{['docx', 'odt', 'epub'][i % 3]}": "with_image" for i in range(12)}


@pytest.mark.parametrize("pushed_repo", [{"documents": MANY}], indirect=True)
def test_multiple_documents_in_one_checkout(pushed_repo):
    """Case 4: one clone checks out twelve documents; one branch switch
    rewrites all of them."""
    p = pushed_repo.publisher
    tasks.create_branch(p, "all-edited")
    for path in MANY:
        tasks.edit_document(p, path)
    tasks.commit(p, "edit all twelve")
    tasks.push(p, "all-edited")
    fresh = checks.check_fresh_clone(pushed_repo)
    assert len(fresh.documents()) == 12
    tasks.checkout(fresh, "all-edited")
    checks.check_worktree(fresh)
    assert all(fresh.read(d) == p.read(d) for d in MANY)


def test_happy_path(scenario):
    """Case 1: track, add, commit, push; a second user clones, edits, pushes;
    the first pulls."""
    alice = scenario.clone("alice")
    tasks.track(alice)
    tasks.add_documents(alice, {"a.docx": "with_image", "b.odt": "text", "c.epub": "small"}, "add")
    tasks.push(alice)
    bob = scenario.clone("bob")
    checks.check_worktree(bob)
    tasks.edit_document(bob, "a.docx", "bob edits a")
    tasks.push(bob)
    tasks.pull(alice)
    checks.check_worktree(alice)
    assert alice.read("a.docx") == bob.read("a.docx")
    checks.check_verify(alice)
    checks.check_fresh_clone(scenario)


def test_clean_clone(pushed_repo):
    """Case 14: a plain `git clone` gives real documents, a clean status, the
    hooks, and a container that verifies - with no further command."""
    fresh = pushed_repo.fresh_clone()
    checks.check_worktree(fresh)
    checks.check_status_clean(fresh)
    checks.check_hooks_installed(fresh)
    checks.check_verify(fresh, "HEAD", "origin/main")
    assert fresh.read("a.docx") == pushed_repo.publisher.read("a.docx")


def test_adding_another_extension(scenario):
    """Case 16: start with .docx only; an .odt committed before it was tracked
    is a plain file; once tracked it is converted with `git add --renormalize`."""
    p = scenario.clone("publisher")
    tasks.track(p, ["*.docx"])
    tasks.add_documents(p, {"a.docx": "text", "notes.odt": "with_image"}, "add")
    assert p.documents() == ["a.docx"]
    tasks.push(p)
    tasks.track(p, ["*.odt"], message=None)
    p.run("add", "--renormalize", ".")
    tasks.commit(p, "track odt")
    assert p.documents() == ["a.docx", "notes.odt"]
    tasks.add_documents(p, {"new.odt": "small"}, "add another odt")
    tasks.push(p)
    fresh = checks.check_fresh_clone(scenario)
    assert fresh.documents() == ["a.docx", "new.odt", "notes.odt"]
    assert fresh.read("notes.odt") == p.read("notes.odt")


@pytest.mark.lfs
@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"a.docx": "with_image", "b.odt": "with_image"}, "lfs": True}, id="lfs"),
    pytest.param({"documents": {"a.docx": "with_image", "b.odt": "with_image"}, "lfs": False},
                 id="no-lfs"),
], indirect=True)
def test_images_and_lfs(pushed_repo):
    """Case 17: with --lfs the images are on the LFS store, not in git; without
    it they are git blobs. Both check out, and adding an image works."""
    in_lfs = pushed_repo.config["lfs"]
    p = pushed_repo.publisher
    for path in ("a.docx", "b.odt"):
        for _, image in p.document(path).images:
            checks.check_lfs_on_origin(pushed_repo, image, in_lfs)
    doc = tasks.add_image(p, "a.docx", message="another image")
    tasks.push(p)
    checks.check_lfs_on_origin(pushed_repo, doc.images[-1][1], in_lfs)
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [{"documents": {
    "a.docx": make_document(seed=7), "copy/a.docx": make_document(seed=7)}}], indirect=True)
def test_identical_documents_share_parts(pushed_repo):
    trees = checks.trees_at(pushed_repo.publisher, "HEAD")
    assert trees["a.docx"] == trees["copy/a.docx"]
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"a.docx": make_document(seed=1).add_image(42),
                                "b.odt": make_document("odt", seed=2).add_image(42)}, "lfs": lfs},
                 id="lfs" if lfs else "no-lfs") for lfs in (True, False)], indirect=True)
def test_shared_image_stored_once(pushed_repo):
    """Two different documents holding the same image: one blob (or one LFS
    object), whatever the document kind or part name."""
    p = pushed_repo.publisher
    trees = checks.trees_at(p, "HEAD")
    assert trees["a.docx"] != trees["b.odt"]
    a = p.git("rev-parse", f"{trees['a.docx']}:word/media/image1.png")
    b = p.git("rev-parse", f"{trees['b.odt']}:Pictures/image1.png")
    assert a == b
    checks.check_fresh_clone(pushed_repo)


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"broken.docx": not_a_zip()}}, id="not_a_zip"),
    pytest.param({"documents": {"empty.docx": b""}}, id="empty"),
], indirect=True)
def test_not_a_zip_still_checks_out(pushed_repo):
    """Not a zip, including a 0-byte file: stored whole, checks out as it was."""
    name = pushed_repo.publisher.documents()[0]
    assert pushed_repo.publisher.pointer("HEAD", name)["PROFILE"] == "original"
    fresh = checks.check_fresh_clone(pushed_repo)
    assert fresh.read(name) == pushed_repo.publisher.read(name)


@pytest.mark.parametrize("pushed_repo", [
    pytest.param({"documents": {"odd.docx": build()}, "expect": expect}, id=name)
    for name, (build, expect) in sorted(ZIP_STRUCTURES.items())
], indirect=True)
def test_zip_structure(pushed_repo):
    """Every zip checks out byte-identical, stored the way the pointer spec
    says: described by the pointer (a profile, a deduced compressor model,
    preflate, or a model plus a residual; odd layouts by the layout patch,
    unusable names under .zippy/part/), or whole only when it is not a
    readable zip (CLAUDE.md §4, "Fallback and last resort"). Only a part that
    cannot be unpacked at all is kept as its stored bytes."""
    expect = set(pushed_repo.config["expect"].split())
    text = pushed_repo.publisher.pointer_text("HEAD", "odd.docx").decode()
    profile = pushed_repo.publisher.pointer("HEAD", "odd.docx")["PROFILE"]
    assert (profile == "original") == ("original" in expect), f"PROFILE {profile}, expected {expect}"
    assert " raw=1" not in text, text
    marks = {"residual": " residual=1", "part": " part=", "codec": " codec=",
             "opaque": " opaque=1", "layout": "layout=1"}
    for what, mark in marks.items():
        assert (mark in text) == (what in expect), f"{what}: {text}"
    if "deduced" in expect:
        assert " deflate=" in text and " preflate=" not in text, text
    checks.check_fresh_clone(pushed_repo)


def test_status_clean_after_mtime_change(pushed_repo):
    """clean is deterministic: re-cleaning an unchanged document gives the
    same pointer, so git sees no change."""
    publisher = pushed_repo.publisher
    tasks.touch_documents(publisher)
    checks.check_status_clean(publisher)


@pytest.mark.parametrize("pushed_repo", [{"documents": {"a.docx": "text", "b.odt": "with_image"}}],
                         indirect=True)
def test_every_version_checks_out(pushed_repo):
    publisher = pushed_repo.publisher
    setup = SetupManager(pushed_repo, repo=publisher)
    setup.add_task(tasks.edit_document, {"path": "a.docx", "message": "edit a", "repetitions": 3})
    setup.add_task(tasks.add_paragraph, {"path": "b.odt", "message": "grow b"})
    setup.add_task(tasks.add_image, {"path": "b.odt", "message": "image in b"})
    setup.add_task(tasks.push)
    setup.execute_tasks()
    fresh = checks.check_fresh_clone(pushed_repo)
    assert checks.check_all_versions(fresh, "origin/main") == 2 + 3 + 2


def test_checkout_old_revision(pushed_repo):
    publisher = pushed_repo.publisher
    first = publisher.head()
    tasks.edit_document(publisher, "a.docx", "edit")
    tasks.checkout(publisher, first)
    checks.check_worktree(publisher)
    tasks.checkout(publisher, "main")
    checks.check_worktree(publisher)


@pytest.mark.corpus
def test_corpus_document(scenario, corpus_document):
    """A real document (--corpus DIR): stored, pushed, checked out anew."""
    data = corpus_document.read_bytes()
    publisher = scenario.clone("publisher")
    tasks.track(publisher)
    name = "doc" + corpus_document.suffix.lower()
    tasks.add_documents(publisher, {name: data}, "add")
    tasks.push(publisher, "main")
    checks.check_worktree(publisher)
    fresh = checks.check_fresh_clone(scenario)
    # clean is deterministic for this producer too: re-cleaning the checked-out
    # copy gives the same pointer (a profile or preflate choice that depends on
    # the run shows up here as a modified document)
    tasks.touch_documents(fresh)
    checks.check_status_clean(fresh)
    fresh.run("add", "--renormalize", ".")
    checks.check_status_clean(fresh)


def test_track_ignores_office_lock_files(scenario):
    """`git zippy track` adds Word's and LibreOffice's lock files to .gitignore
    once, so `git add -A` next to an open document does not commit them."""
    p = scenario.clone("publisher")
    tasks.track(p, ["*.docx"], message=None)
    tasks.track(p, ["*.odt"], message=None)
    ignore = p.read(".gitignore").decode().splitlines()
    assert ignore.count("~$*") == 1 and ignore.count(".~lock.*#") == 1
    p.write("~$a.docx", b"\x05owner lock file")
    p.write(".~lock.a.docx#", b"lock")
    p.run("add", "-A")
    assert p.git("ls-files").split() == [".gitattributes", ".gitignore"]
