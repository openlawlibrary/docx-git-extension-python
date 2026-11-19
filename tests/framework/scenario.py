"""
A test's world: one bare origin (the "server") and the clients that clone it,
in the layout of taf's and platform's tests:

    <test dir>/origin/repo.git      bare remote, cloned over file://
    <test dir>/client/<name>/       one working clone per user
    <test dir>/push.log             every byte any client pushed (see below)

Every document version the test writes is recorded (`known`, by sha256), so
checks can compare a checkout with the bytes that went in, not only with the
HASH line the clean filter computed.

Pushed bytes: each client's `remote.origin.receivepack` is a wrapper that
appends what it receives to push.log before handing it to git receive-pack.
That counts the branch push and the hook's nested container push alike (LFS
uploads go elsewhere and are not counted). `remote.origin.uploadpack` does the
same for fetches (fetch.log); the clone itself is not counted.
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Dict, Optional, Union

from .documents import Document
from .git_repo import GitRepo, sha256


class Client(GitRepo):
    def __init__(self, path, scenario: "Scenario", name: Optional[str] = None):
        super().__init__(path, name)
        self.scenario = scenario

    def document(self, path: str) -> Union[Document, bytes]:
        """The test's own object for the document now in the working tree."""
        data = self.read(path)
        return self.scenario.known.get(sha256(data), data)


class Scenario:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.origin_dir = self.root / "origin"
        self.client_dir = self.root / "client"
        self.origin_dir.mkdir(parents=True, exist_ok=True)
        self.client_dir.mkdir(parents=True, exist_ok=True)
        self.origin = GitRepo(self.origin_dir / "repo.git", "origin")
        self.origin.path.mkdir()
        self.origin.run("init", "-q", "--bare")
        self.url = self.origin.path.as_uri()
        self.clients: Dict[str, Client] = {}
        self.known: Dict[str, Union[Document, bytes]] = {}
        self.push_log = self.root / "push.log"
        self.push_log.touch()
        self._receive_pack = self.root / "receive-pack.sh"
        self._receive_pack.write_text(
            "#!/bin/sh\n"
            f"tee -a {shlex.quote(self.push_log.as_posix())} | git receive-pack \"$@\"\n")
        # the same for fetches: what the origin sends (refs and pack), smudge's
        # on-demand container fetch included
        self.fetch_log = self.root / "fetch.log"
        self.fetch_log.touch()
        self._upload_pack = self.root / "upload-pack.sh"
        self._upload_pack.write_text(
            "#!/bin/sh\n"
            f"git upload-pack \"$@\" | tee -a {shlex.quote(self.fetch_log.as_posix())}\n")
        self.publisher: Optional[Client] = None

    def __repr__(self) -> str:
        return f"<Scenario {self.root}>"

    def register(self, doc: Union[Document, bytes]) -> bytes:
        data = doc.to_bytes() if isinstance(doc, Document) else doc
        self.known[sha256(data)] = doc
        return data

    def pushed_bytes(self) -> int:
        return self.push_log.stat().st_size

    def fetched_bytes(self) -> int:
        return self.fetch_log.stat().st_size

    def clone(self, name: str, *args: str, url: Optional[str] = None,
              env: Optional[Dict[str, str]] = None) -> Client:
        """`git clone` the origin into client/<name> (extra args go to clone)."""
        path = self.client_dir / name
        GitRepo(self.client_dir).run("clone", "-q", *args, url or self.url, name, env=env)
        client = Client(path, self, name)
        client.run("config", "remote.origin.receivepack",
                   f"sh {shlex.quote(self._receive_pack.as_posix())}")
        client.run("config", "remote.origin.uploadpack",
                   f"sh {shlex.quote(self._upload_pack.as_posix())}")
        self.clients[name] = client
        return client

    def fresh_clone(self, name: str = "fresh", *args: str) -> Client:
        """A new clone with a unique name: what a new user (or CI) gets."""
        n, i = name, 1
        while (self.client_dir / n).exists():
            i += 1
            n = f"{name}{i}"
        return self.clone(n, *args)
