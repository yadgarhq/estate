"""Shared fixtures for `scripts/tests/`: the subject on the path, and a fake GitHub.

The fake answers only the URLs a test declares. An undeclared URL raises rather
than answering 404, because a 404 is itself a case under test (the token arm)
and a fake that invents one would let a wrong URL pass as a refusal.

THE FIELD NAMES ARE GITHUB'S, measured 2026-10-03 on a real pair from
`yadgarhq/actions` (artifact 11256977198, run 37076269754): an artifact's
`workflow_run` carries `id`, `repository_id`, `head_repository_id` and
`head_branch`; a run carries `path` as `.github/workflows/<file>.yaml`,
`head_branch` and `head_repository.id`. A wrong name here would filter out
every real verdict and leave smoke "waiting" forever, green and silent.
"""

from __future__ import annotations

import io
import json
import sys
import urllib.parse
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import verdict  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "argocd"
SHA_13A = "13a2db639209016b7e77d98c9a84c8529c11b5ae"
SHA_D41 = "d41c07f8c7b870d45b8925c3c0dc57e29af492b1"
SHA_EB4 = "eb43ea90f2b037cab8b9fc4f9dd6f4f641a952be"
VERIFY_ID = 1001
ESTATE_ID = 2002
FORK_ID = 3003
VERIFY_TOKEN = "verify-token-under-test"
OWN_TOKEN = "own-token-under-test"
# Ten minutes after d41c07f, the real anchor: inside the gate's deadline, so "no
# verdict" is still "waiting". Tests of the deadline pass their own `now`.
NOW = datetime(2026, 10, 2, 22, 41, 27, tzinfo=timezone.utc)


def fixture_files(sha: str) -> dict[str, bytes]:
    d = FIXTURES / sha
    return {
        verdict.TABLE_PATH: (d / "yadgar_render.sha256").read_bytes(),
        verdict.APP_PATH: (d / "yadgar.yaml").read_bytes(),
        verdict.PIN_PATH: (d / "chart_pin.json").read_bytes(),
    }


def verdict_zip(payload) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(verdict.VERDICT_FILE, payload if isinstance(payload, str) else json.dumps(payload))
    return buf.getvalue()


def commit(sha: str, date: str, parents: int = 1) -> dict:
    return {"sha": sha, "parents": [{"sha": "p"}] * parents, "commit": {"committer": {"date": date}}}


class FakeGitHub:
    """A declared world: argocd history and files, argocd-verify, estate."""

    def __init__(self):
        self.routes: dict[str, verdict.Response] = {}
        self.calls: list[tuple[str, str | None]] = []
        self.head = SHA_D41
        self.mainline: list[dict] = []
        self.verify_artifacts: list[dict] = []
        self.estate_artifacts: dict[str, list[dict]] = {}
        self.statuses: dict[str, int] = {}

    # declaring the world
    def route(self, path: str, body, status: int = 200, location: str | None = None):
        url = path if path.startswith("https://") else verdict.API + path
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.routes[url] = verdict.Response(status, raw, location)

    def argocd(self, head: str, history: dict[str, list[dict]], files: dict[tuple[str, str], bytes],
               mainline: list[dict] | None = None):
        """`mainline` is argocd main from `head` down, newest first, served through
        the compare API; by default the union of the path lists, every commit with
        one parent."""
        self.head = head
        if mainline is None:
            seen = {it["sha"]: it for items in history.values() for it in items}
            mainline = sorted(seen.values(), key=lambda it: it["commit"]["committer"]["date"], reverse=True)
        self.mainline = mainline
        self.route(f"/repos/{verdict.ARGOCD}/branches/main", {"commit": {"sha": head}})
        for path, items in history.items():
            q = urllib.parse.urlencode({"sha": head, "path": path, "per_page": 100})
            self.route(f"/repos/{verdict.ARGOCD}/commits?{q}", items)
        for (path, ref), data in files.items():
            self.route(f"/repos/{verdict.ARGOCD}/contents/{path}?ref={ref}", data)

    def real_argocd(self):
        """argocd main as measured: eb43ea9 created both files, d41c07f changed both."""
        history = [commit(SHA_D41, "2026-10-02T22:31:27Z"), commit(SHA_EB4, "2026-10-01T17:15:57Z")]
        d41, old = fixture_files(SHA_D41), fixture_files(SHA_13A)
        files = {(p, SHA_D41): d41[p] for p in d41}
        files.update({(p, SHA_EB4): old[p] for p in old})
        self.argocd(SHA_D41, {verdict.TABLE_PATH: history, verdict.APP_PATH: history}, files)

    def add_verdict(self, art_id: int, payload, *, name=verdict.VERDICT_ARTIFACT, branch="main",
                    head_repo=VERIFY_ID, path=verdict.VERDICT_WORKFLOW, expired=False,
                    run_branch=None, run_head_repo=None, event="schedule"):
        """`run_branch`/`run_head_repo` let the run record disagree with the listing."""
        run_id = 50000 + art_id
        self.verify_artifacts.append({
            "id": art_id, "name": name, "expired": expired,
            "workflow_run": {"id": run_id, "repository_id": VERIFY_ID,
                             "head_repository_id": head_repo, "head_branch": branch},
        })
        self.route(f"/repos/{verdict.VERIFY}/actions/runs/{run_id}",
                   {"path": path, "event": event, "head_branch": run_branch or branch,
                    "head_repository": {"id": run_head_repo or head_repo}})
        blob = f"https://blob.example/{art_id}.zip"
        self.route(f"/repos/{verdict.VERIFY}/actions/artifacts/{art_id}/zip", b"", 302, blob)
        self.route(blob, verdict_zip(payload))

    def add_cert(self, epoch: str, art_id: int, *, branch="main", head_repo=ESTATE_ID,
                 path=verdict.SMOKE_WORKFLOW, run_branch=None, run_head_repo=None):
        run_id = 70000 + art_id
        self.estate_artifacts.setdefault(epoch, []).append({
            "id": art_id, "name": verdict.CERT_PREFIX + epoch, "expired": False,
            "workflow_run": {"id": run_id, "repository_id": ESTATE_ID,
                             "head_repository_id": head_repo, "head_branch": branch},
        })
        self.route(f"/repos/yadgarhq/estate/actions/runs/{run_id}",
                   {"path": path, "head_branch": run_branch or branch,
                    "head_repository": {"id": run_head_repo or head_repo}})

    def _compare(self, rest: str) -> verdict.Response:
        """GitHub's compare: base...head, commits OLDEST first, base excluded, paged.

        A base that is not in `mainline` is not an ancestor of the head: GitHub
        answers 200 with status "diverged".
        """
        spec, _, query = rest.partition("?")
        base, _, head = spec.partition("...")
        qs = urllib.parse.parse_qs(query)
        per_page, page = int(qs.get("per_page", ["30"])[0]), int(qs.get("page", ["1"])[0])
        assert head == self.head, f"compare asked for {head}, the world's head is {self.head}"
        shas = [c["sha"] for c in self.mainline]
        if base not in shas:
            body = {"status": "diverged", "total_commits": 0, "commits": []}
        else:
            newer = self.mainline[: shas.index(base)][::-1]
            body = {"status": "ahead" if newer else "identical", "total_commits": len(newer),
                    "commits": newer[(page - 1) * per_page : page * per_page]}
        return verdict.Response(200, json.dumps(body).encode())

    def __call__(self, url: str, token):
        self.calls.append((url, token))
        for prefix, status in self.statuses.items():
            if url.startswith(verdict.API + prefix):
                return verdict.Response(status, b'{"message":"no"}')
        listing = f"{verdict.API}/repos/{verdict.VERIFY}/actions/artifacts?"
        if url.startswith(listing):
            return verdict.Response(200, json.dumps({"artifacts": self.verify_artifacts}).encode())
        est = f"{verdict.API}/repos/yadgarhq/estate/actions/artifacts?"
        if url.startswith(est):
            name = urllib.parse.parse_qs(url[len(est):])["name"][0]
            epoch = name[len(verdict.CERT_PREFIX):]
            return verdict.Response(200, json.dumps({"artifacts": self.estate_artifacts.get(epoch, [])}).encode())
        compare = f"{verdict.API}/repos/{verdict.ARGOCD}/compare/"
        if url.startswith(compare):
            return self._compare(url[len(compare):])
        if url not in self.routes:
            raise AssertionError(f"the fake was asked for an undeclared URL: {url}")
        return self.routes[url]


# SERVICES argocd main renders that d41c07f did not, BY NAME (a literal, so a
# drift test cannot be hidden by a set derived from the render it mutates).
# Tag P6 (argocd#294, parent 0.55.9) added the tag pair and its MariaDB.
# Yaadgaar #1474 (argocd#395, parent 0.86.82) added the agent-prompt, audit and
# block pairs, `heat-db` and `memory`, and the four MariaDB CRs with their
# `-internal` twins. Yaadgaar #1475 added `memory-db` and the three Services
# CloudNativePG makes for its Cluster `memory-db-pg`. Yaadgaar #1474 again
# (argocd#430, parent 0.102.25; still at 0.104.69) added `queue`, `queue-db`,
# `write`, and the MariaDB CR `queue-db-mariadb` with its `-internal` twin.
# Yaadgaar #1572 (argocd#441, parent 0.105.13) added `recall`.
SERVICES_ADDED_AFTER_D41 = frozenset({
    "tag", "tag-db", "tag-db-mariadb", "tag-db-mariadb-internal",
    "agent-prompt", "agent-prompt-db", "audit", "audit-db", "block", "block-db", "heat-db", "memory",
    "agent-prompt-db-mariadb", "agent-prompt-db-mariadb-internal",
    "audit-db-mariadb", "audit-db-mariadb-internal",
    "block-db-mariadb", "block-db-mariadb-internal",
    "heat-db-mariadb", "heat-db-mariadb-internal",
    "memory-db", "memory-db-pg-r", "memory-db-pg-ro", "memory-db-pg-rw",
    "queue", "queue-db", "write", "queue-db-mariadb", "queue-db-mariadb-internal",
    "recall",
})


def d41_reference() -> bytes:
    """`reference.toml`'s real inventory with d41c07f's render lines pinned.

    The world below is argocd at d41c07f, where the frozen key vectors live;
    `reference.toml` pins a later argocd main, whose nats and valkey Services
    differ. Only `rendered` is swapped: the inventory is the committed one.
    """
    table = (FIXTURES / SHA_D41 / "yadgar_render.sha256").read_text()
    lines = [ln for ln in table.splitlines() if "/Service//" in ln or "/MariaDB//" in ln]
    inventory = [
        entry
        for entry in verdict.tomllib.loads(verdict.REFERENCE_PATH.read_text())["confinement"]["inventory"]
        if entry.split(".", 1)[0] not in SERVICES_ADDED_AFTER_D41
    ]
    return f"[confinement]\ninventory = {json.dumps(inventory)}\nrendered = {json.dumps(lines)}\n".encode()


_D41_REFERENCE = object()


def run(gh: FakeGitHub, *, verify_token=VERIFY_TOKEN, recertify=False, now=NOW,
        reference=_D41_REFERENCE) -> verdict.Decision:
    """`reference=None` reads the committed `reference.toml`, as the job does."""
    return verdict.decide(
        verdict.GitHub(gh, OWN_TOKEN, "argocd (public)"),
        verdict.GitHub(gh, verify_token, "argocd-verify"),
        verdict.GitHub(gh, OWN_TOKEN, "estate's own artifact listing"),
        verdict.Inputs("yadgarhq/estate", ESTATE_ID, "main", recertify, now,
                       d41_reference() if reference is _D41_REFERENCE else reference),
    )


@pytest.fixture
def world() -> FakeGitHub:
    gh = FakeGitHub()
    gh.real_argocd()
    return gh
