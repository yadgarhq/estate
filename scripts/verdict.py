#!/usr/bin/env python3
"""Decide whether estate smoke may run the rows, from argocd-verify's verdict.

LEDGER 675, STAGE 5 of `plans/settled-state-smoke-gate.md` (yadgarhq/docs).
`smoke.yaml`'s `verdict` job runs this on `ubuntu-latest`. It answers one
question: is there a GREEN settled-state verdict for the epoch argocd `main`
renders now, which no smoke run has certified yet? Only then is `run=true`.

THE EPOCH `E = (K, A)`. `K` is the render key: sha256 of the reviewed table
`T` (`scripts/gates/yadgar_render.sha256`) followed by the canonical JSON of
`spec.source` of `applications/yadgar.yaml`. `A` is the anchor: the oldest
commit, walking newest-first through the commits that touched either file,
whose `K` still equals the current `K`. The argocd gate (`settled_gate.py`)
computes the same `E` from a checkout. The two MUST agree byte for byte, so
the encoding below is pinned and `scripts/tests/test_verdict_key.py` holds
frozen vectors that argocd's tests assert too (ruling 4, ADR-0844).

THREE OUTCOMES, kept apart on purpose:
  * `Red` — the job FAILS and `run=false`: a token argocd-verify rejects
    (401/403/404, never "waiting", or smoke goes silent when the token
    expires), an empty token, a consistency mismatch on argocd `main`, a
    verdict whose `A` matches but whose `K` does not, a malformed verdict,
    an Application whose values nest without end (a self-referencing YAML
    alias, yaadgaar #559),
    estate's own token unable to list its `smoke-certified-` artifacts, an
    inventory input that cannot be read (before any token is used), or
    C-18's inventory drift on any outcome that would run no rows.
  * a quiet `run=false` — no verdict for `E` yet, a red verdict, or `E`
    already certified. The job succeeds; the summary says which.
  * `run=true` — a green verdict for `E` and no certificate for `E`. With
    C-18's inventory in `reference.toml` disagreeing with the Services the
    table at argocd `main` renders (`inventory_problems`, yaadgaar #538 and
    #549) it also outputs `inventory=drift`: the other rows run, and the C-18
    step is red and writes no certificate (ruling, Max 2026-11-03).

Tokens never reach stdout, an exception message, or a redirect target.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import yaml

API = "https://api.github.com"
ARGOCD = "yadgarhq/argocd"
VERIFY = "yadgarhq/argocd-verify"
TABLE_PATH = "scripts/gates/yadgar_render.sha256"
APP_PATH = "applications/yadgar.yaml"
PIN_PATH = "scripts/chart_pin.json"
REFERENCE_PATH = Path(__file__).resolve().parents[1] / "reference.toml"
ALLOWED_REPO_URL = "ghcr.io/yadgarhq/charts"
ALLOWED_CHART = "yadgar"
FORBIDDEN_SOURCE_KEYS = ("path", "kustomize", "plugin")
VERDICT_ARTIFACT = "settled-verdict"
# argocd-verify's default branch. ADR-0844: the gate runs main's copy only.
VERIFY_BRANCH = "main"
# `settled.yaml` judges on its cron or on a hand re-judge; nothing else writes a verdict.
VERDICT_EVENTS = ("schedule", "workflow_dispatch")
VERDICT_WORKFLOW = ".github/workflows/settled.yaml"
VERDICT_FILE = "verdict.json"
SMOKE_WORKFLOW = ".github/workflows/smoke.yaml"
CERT_PREFIX = "smoke-certified-"
# A walk that needs more file reads than this refuses rather than guesses: the
# argocd gate walks a checkout without limit, so a truncated walk here could
# name a different anchor. Fail closed; a person reads why.
MAX_FILE_READS = 8
# Verdicts are uploaded once per epoch (plus re-judges), so the current
# epoch's verdict is among the newest few or it does not exist yet.
MAX_VERDICT_CANDIDATES = 5
# The gate's budget: a verdict is due by A's committer date + 3900 s
# (`settled_gate.BUDGET_SECONDS`). Past that plus a margin of three gate polls,
# "no verdict" stops meaning "waiting" and means the gate and estate disagree.
GATE_BUDGET = timedelta(seconds=3900)
DEADLINE_MARGIN = timedelta(minutes=30)
# The commits API's page size. A full page means history may continue on the
# next page, and the walk would then call "the oldest listed" an anchor it is not.
PAGE = 100
TOKEN_PROBES = ("real", "own-github-token", "bogus")
BOGUS_TOKEN = "bogus-token-for-the-401-arm"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class Red(Exception):
    """A refusal: the job fails, and the rows do not run."""


@dataclass
class Response:
    status: int
    body: bytes
    location: str | None = None


# (url, token or None) -> Response. Injected so the decision table is tested
# against fixtures rather than against GitHub.
Transport = Callable[[str, "str | None"], Response]


@dataclass
class Decision:
    run: bool
    epoch: str
    summary: str
    verdict_url: str = ""
    # `ok`, or `drift`: the rows run, and `smoke.yaml`'s C-18 step is red on it.
    inventory: str = "ok"


# ── the render key ──────────────────────────────────────────────────────────


# A YAML alias is not copied at load, so `a1: [*a0, *a0]` doubled level after
# level is a few hundred bytes that a tree walk visits 2**N times (yaadgaar
# #599). MEASURED 2026-12-31 on argocd `applications/yadgar.yaml` at main: the
# largest walk is 711 nodes, 9 levels deep. The budget is 14x that and the
# depth cap 7x. Both are refusals when exceeded, never a pass.
MAX_NODES = 10_000
MAX_DEPTH = 64


class _Budget:
    """Visits and depth left for ONE walk. `visit` raises Red when either runs out."""

    def __init__(self, field: str):
        self.field, self.nodes = field, 0

    def visit(self, depth: int) -> None:
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise Red(
                f"{self.field} expands past {MAX_NODES} nodes: a YAML alias fan-out "
                "or an oversized value in argocd; refused"
            )
        if depth > MAX_DEPTH:
            raise Red(
                f"{self.field} nests without end (RecursionError): deeper than "
                f"{MAX_DEPTH} levels, a self-referencing YAML alias or runaway nesting "
                "in argocd; refused"
            )


def _refuse_unencodable(node, where: str, budget: "_Budget | None" = None, depth: int = 1) -> None:
    """Refuse what YAML 1.1 can produce and canonical JSON cannot carry.

    PyYAML reads `on:`/`yes:` keys as booleans and `1:` as an int; mixed key
    types make `sort_keys` raise, and a lone bool key would encode as "true".
    An unquoted date is a `datetime.date`, which json cannot serialise. Each
    is a red naming the field, never a traceback and never a silent coercion.
    Every visit counts against `budget`, so an alias fan-out is a red too.
    """
    if budget is None:
        budget = _Budget("spec.source")
    budget.visit(depth)
    if isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise Red(
                    f"spec.source{where} has a key {key!r} that YAML read as "
                    f"{type(key).__name__}, not a string; quote it in argocd"
                )
            _refuse_unencodable(value, f"{where}.{key}", budget, depth + 1)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _refuse_unencodable(value, f"{where}[{i}]", budget, depth + 1)
    elif not (node is None or isinstance(node, (str, int, float, bool))):
        raise Red(
            f"spec.source{where} is a {type(node).__name__} ({node!r}), which "
            "canonical JSON cannot carry; quote it in argocd"
        )


def _endless(where: str) -> Red:
    """yaadgaar #559: a self-referencing YAML alias (`a: &x [*x]`) loads as a
    node that contains itself, and walking it raises RecursionError. The class
    only, as in `audit.load_mapping`: the message must not quote the value."""
    return Red(
        f"{where} nests without end (RecursionError): a self-referencing YAML alias "
        "or runaway nesting in argocd; refused"
    )


def canonical(source) -> bytes:
    """The pinned encoding argocd's gate uses. Change both or neither."""
    try:
        _refuse_unencodable(source, "")
    except RecursionError:
        raise _endless("spec.source") from None
    return json.dumps(
        source, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _load(data, where: str):
    """`yaml.safe_load`, with runaway nesting a named refusal.

    PyYAML itself raises RecursionError on about 3000 levels of plain nesting
    (yaadgaar #599). A YAMLError is left to each caller, which words it.
    """
    try:
        return yaml.safe_load(data)
    except RecursionError:
        raise _endless(where) from None


def spec_source(app_bytes: bytes) -> dict:
    try:
        doc = _load(app_bytes, APP_PATH)
    except yaml.YAMLError as err:
        raise Red(f"{APP_PATH} does not parse: {err}") from None
    source = (doc or {}).get("spec", {}).get("source") if isinstance(doc, dict) else None
    if not isinstance(source, dict):
        raise Red(f"{APP_PATH} has no mapping at spec.source")
    return source


def render_key(table_bytes: bytes, app_bytes: bytes) -> str:
    return hashlib.sha256(table_bytes + canonical(spec_source(app_bytes))).hexdigest()


# ── the public checks the gate also runs on every poll ─────────────────────


def check_consistency(app_bytes: bytes, table_bytes: bytes, pin_bytes: bytes) -> str:
    """Step 0 (allow-list) and step 1 (one pin in three places). Returns P."""
    source = spec_source(app_bytes)
    if source.get("repoURL") != ALLOWED_REPO_URL or source.get("chart") != ALLOWED_CHART:
        raise Red(
            f"spec.source is repoURL {source.get('repoURL')!r} chart "
            f"{source.get('chart')!r}; only {ALLOWED_REPO_URL!r} / {ALLOWED_CHART!r} is allowed"
        )
    extra = [k for k in FORBIDDEN_SOURCE_KEYS if k in source]
    if extra:
        raise Red(f"spec.source carries {extra}, which the allow-list refuses")
    pin = source.get("targetRevision")
    if not isinstance(pin, str) or not pin:
        raise Red(f"spec.source.targetRevision is {pin!r}, not a version string")
    lines = [
        ln for ln in table_bytes.decode("utf-8", "replace").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    if not lines or lines[0].split() != ["targetRevision", pin]:
        found = lines[0] if lines else "nothing"
        raise Red(f"{TABLE_PATH}'s first data line is {found!r}, not 'targetRevision  {pin}'")
    try:
        tag = json.loads(pin_bytes).get("chart_tag")
    except (ValueError, AttributeError):
        raise Red(f"{PIN_PATH} does not parse as a JSON object") from None
    if tag != f"v{pin}":
        raise Red(f"{PIN_PATH} chart_tag is {tag!r}, but the pin is {pin!r} (want 'v{pin}')")
    return pin


# ── C-18's inventory against the render (yaadgaar #538) ────────────────────

# The render-table objects whose names and ports make up the `yadgar`
# namespace's Services: a Service directly, a MariaDB CR through the two
# Services the mariadb-operator creates for it, `<name>` and `<name>-internal`,
# and a CloudNativePG Cluster through the three CloudNativePG creates for it,
# `<name>-r`, `<name>-ro` and `<name>-rw` (no Service has the bare name).
INVENTORY_OBJECTS = ("/Service/", "k8s.mariadb.com/MariaDB/", "postgresql.cnpg.io/Cluster/")
OPERATOR_SERVICES = {"Service": ("",), "MariaDB": ("", "-internal"), "Cluster": ("-r", "-ro", "-rw")}
# THE `-db` CLASSES (yaadgaar #1475). A `-db` tier Service `<tier>` is backed by
# exactly one engine object, named `<tier>` plus the class suffix. A Cluster is
# never named `<tier>` itself: the memory-db chart refuses that, because the
# chart's ServiceAccount has the tier's name and CloudNativePG adopts a
# ServiceAccount named after its Cluster.
DB_TIER = "-db"
DB_CLASSES = {"MariaDB": "-mariadb", "Cluster": "-pg"}
# The CloudNativePG kinds this file knows. A Database makes no Service. Every
# other kind is refused until measured: a Pooler, for one, creates a Service
# named after itself that the inventory would not count.
CNPG_GROUP = "postgresql.cnpg.io"
CNPG_KINDS = ("Cluster", "Database")
# A MariaDB spec key that makes mariadb-operator create MORE Services than
# OPERATOR_SERVICES counts: `-primary` and `-secondary` (replication, galera)
# and `-metrics` (metrics). yaadgaar #549: the inventory cannot name them, so
# any of these is a refusal until someone measures and extends both.
OPERATOR_EXTRA_KEYS = ("replication", "galera", "metrics")
# THE CLOUDNATIVEPG COUNTERPART (yaadgaar #1475). `-ro` selects replicas, and at
# one instance there are none, so its EndpointSlice is empty and C-18 excludes it
# rather than dial a Service kube-proxy refuses before any NetworkPolicy is read.
# The chart default (`database.instance.replicas: 1`, rendered as the Cluster's
# `spec.instances`) is pinned by the Cluster's digest; these keys are where the
# Application can override it, or make CloudNativePG add or drop Services
# (`managed.services`). An instance count must be exactly the integer 1.
INSTANCE_KEYS = ("replicas", "instances")
CNPG_SERVICE_KEYS = ("managed",)
INVENTORY_DRIFT = "the C-18 inventory in reference.toml is not what argocd main renders"


def _digest_lines(lines, where: str) -> dict[str, str]:
    """`{object: digest}` from `<sha256>  <object>` lines. A repeat is a refusal."""
    out: dict[str, str] = {}
    for line in lines:
        digest, _, key = line.partition("  ")
        if not HEX64.match(digest) or not key:
            raise Red(f"{where}: `{line}` is not `<sha256>  <object>`")
        if key in out:
            raise Red(f"{where}: `{key}` listed twice")
        out[key] = digest
    return out


def _destination_namespace(app_bytes: bytes) -> str:
    doc = _load(app_bytes, APP_PATH)
    ns = (((doc or {}).get("spec") or {}).get("destination") or {}).get("namespace") if isinstance(doc, dict) else None
    if not isinstance(ns, str) or not ns:
        raise Red(f"{APP_PATH} has no spec.destination.namespace, so its Services have no host name")
    return ns


def _keys_under(node, wanted, budget: "_Budget | None" = None, depth: int = 1):
    """Every key in `wanted` found anywhere in a parsed YAML tree, sorted.

    Every visit counts against `budget` (a Red when exceeded), so an alias
    fan-out under `database` ends in a refusal and not a hang.
    """
    if budget is None:
        budget = _Budget("spec.source.helm")
    budget.visit(depth)
    found = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key in wanted:
                found.add(key)
            found |= _keys_under(value, wanted, budget, depth + 1)
    elif isinstance(node, list):
        for value in node:
            found |= _keys_under(value, wanted, budget, depth + 1)
    return found


def _pairs_under(node, wanted, budget: "_Budget", depth: int = 1) -> list[tuple[str, object]]:
    """Every `(key, value)` with a key in `wanted` anywhere in a parsed YAML tree.

    The sibling of `_keys_under` for checks that read the value; the same budget
    turns an alias fan-out into a refusal rather than a hang.
    """
    budget.visit(depth)
    found = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in wanted:
                found.append((key, value))
            found += _pairs_under(value, wanted, budget, depth + 1)
    elif isinstance(node, list):
        for value in node:
            found += _pairs_under(value, wanted, budget, depth + 1)
    return found


def _helm_value_trees(helm: dict, what: str) -> tuple[list[tuple[str, object]], list[str]]:
    """`[(where, tree)]` for `valuesObject` and parsed `values`, and parse problems."""
    trees, problems = [("valuesObject", helm.get("valuesObject"))], []
    text = helm.get("values")
    if text is not None:
        try:
            trees.append(("values", _load(text, "spec.source.helm.values") if isinstance(text, str) else text))
        except yaml.YAMLError:
            problems.append(f"spec.source.helm.values does not parse, so the {what} spec cannot be read")
    return trees, problems


def database_instance_problems(app_bytes: bytes) -> list[str]:
    """Why a module's database may run more than one instance, or other Services.

    Read where `mariadb_extra_services` reads, under every module's `database`
    (not only the CloudNativePG ones, which is the stricter reading): an
    `INSTANCE_KEYS` value that is not the integer 1, any `CNPG_SERVICE_KEYS` key,
    and the same in `parameters` names. `valueFiles` and unparseable `values`
    are already problems there.
    """
    helm = spec_source(app_bytes).get("helm") or {}
    if not isinstance(helm, dict):
        return []
    problems = []
    trees, _ = _helm_value_trees(helm, "database")
    for where, tree in trees:
        for module, body in (tree or {}).items() if isinstance(tree, dict) else ():
            db = body.get("database") if isinstance(body, dict) else None
            try:
                pairs = _pairs_under(db, INSTANCE_KEYS + CNPG_SERVICE_KEYS, _Budget(f"spec.source.helm.{where}"))
            except RecursionError:
                raise _endless(f"spec.source.helm.{where}") from None
            for key, value in pairs:
                if key in CNPG_SERVICE_KEYS:
                    problems.append(
                        f"`{module}.database` sets `{key}` in spec.source.helm.{where}: CloudNativePG then "
                        "adds or drops Services the inventory does not count"
                    )
                elif type(value) is not int or value != 1:
                    problems.append(
                        f"`{module}.database` sets `{key}` to {value!r} in spec.source.helm.{where}: C-18 models "
                        "one database instance; a CloudNativePG Cluster with more gives `-ro` endpoints "
                        "its exclusion does not dial"
                    )
    for param in helm.get("parameters") or []:
        name = str(param.get("name", "")) if isinstance(param, dict) else str(param)
        value = param.get("value") if isinstance(param, dict) else None
        parts = name.split(".")
        tail = set(parts[parts.index("database"):]) if "database" in parts else set()
        if tail & set(CNPG_SERVICE_KEYS):
            problems.append(f"Helm parameter `{name}` sets `managed`: CloudNativePG then adds or drops Services")
        elif tail & set(INSTANCE_KEYS) and str(value).strip() != "1":
            problems.append(
                f"Helm parameter `{name}` sets it to {value!r}: C-18 models one database instance "
                "(a CloudNativePG `-ro` with no endpoint)"
            )
    return problems


def database_tier_problems(rendered: dict[str, str]) -> list[str]:
    """Why a `-db` tier, a MariaDB CR or a CloudNativePG object does not fit a class.

    `rendered` is every object of the table. Each MariaDB CR must be named
    `<tier>-mariadb` and each Cluster `<tier>-pg`, where `/Service/<ns>/<tier>`
    renders and `<tier>` ends in `-db`. Each such tier is backed by exactly one
    of them. A CloudNativePG kind other than Cluster and Database is refused.
    """
    problems = []
    tiers = set()
    for key in rendered:
        group, kind, ns, name = key.split("/", 3) if key.count("/") >= 3 else (key, "", "", "")
        if group == "" and kind == "Service" and name.endswith(DB_TIER):
            tiers.add((ns, name))
        if group == CNPG_GROUP and kind not in CNPG_KINDS:
            problems.append(
                f"`{key}` is a CloudNativePG kind C-18 does not model (only {' and '.join(CNPG_KINDS)} are "
                "known; a Pooler, for one, creates a Service the inventory would not count)"
            )
    backing: dict[tuple[str, str], list[str]] = {}
    for key in sorted(rendered):
        if not key.startswith(INVENTORY_OBJECTS) or key.startswith("/Service/"):
            continue
        _group, kind, ns, name = key.split("/", 3)
        suffix = DB_CLASSES[kind]
        tier = name.removesuffix(suffix)
        if tier == name or not tier:
            problems.append(f"`{key}` is not named `<tier>{suffix}`")
        elif not tier.endswith(DB_TIER):
            problems.append(f"`{key}` backs `{tier}`, which is not a `{DB_TIER}` tier")
        elif (ns, tier) not in tiers:
            problems.append(f"`{key}` backs `/Service/{ns}/{tier}`, which argocd main does not render")
        else:
            backing.setdefault((ns, tier), []).append(kind)
    for ns, tier in sorted(tiers):
        kinds = backing.get((ns, tier), [])
        maria, pg = f"{tier}{DB_CLASSES['MariaDB']}", f"{tier}{DB_CLASSES['Cluster']}"
        if not kinds:
            problems.append(
                f"`/Service/{ns}/{tier}` is a `{DB_TIER}` tier with neither a MariaDB `{maria}` "
                f"nor a CloudNativePG Cluster `{pg}`"
            )
        elif len(kinds) > 1:
            problems.append(
                f"`/Service/{ns}/{tier}` is a `{DB_TIER}` tier with both a MariaDB `{maria}` "
                f"and a CloudNativePG Cluster `{pg}`"
            )
    return problems


def mariadb_extra_services(app_bytes: bytes) -> list[str]:
    """Why a module's MariaDB CR may render Services OPERATOR_SERVICES omits.

    Estate sees no rendered CR: the table is digests. So this reads where the
    spec is SET, the Application's Helm values: `valuesObject` and `values`
    under each module's `database`, and every `parameters` name. `valueFiles`
    cannot be read from here at all, so it is a problem too. A chart release
    that turns one of these on by DEFAULT shows only as a changed MariaDB
    digest, which the pin comparison already refuses.
    """
    source = spec_source(app_bytes)
    helm = source.get("helm") or {}
    if not isinstance(helm, dict):
        return ["spec.source.helm is not a mapping, so the MariaDB spec cannot be read"]
    trees, problems = _helm_value_trees(helm, "MariaDB")
    for where, tree in trees:
        for module, body in (tree or {}).items() if isinstance(tree, dict) else ():
            db = body.get("database") if isinstance(body, dict) else None
            try:
                keys = _keys_under(db, OPERATOR_EXTRA_KEYS, _Budget(f"spec.source.helm.{where}"))
            except RecursionError:
                # A refusal, not a returned problem: drift still runs the rows
                # (ruling (b)), and nothing else would stop a loop in `values`.
                raise _endless(f"spec.source.helm.{where}") from None
            for key in sorted(keys):
                problems.append(
                    f"`{module}.database` sets `{key}` in spec.source.helm.{where}: mariadb-operator then "
                    "creates `-primary`/`-secondary`/`-metrics` Services the inventory does not count"
                )
    for param in helm.get("parameters") or []:
        name = str(param.get("name", "")) if isinstance(param, dict) else str(param)
        parts = name.split(".")
        if "database" in parts and set(parts[parts.index("database"):]) & set(OPERATOR_EXTRA_KEYS):
            problems.append(f"Helm parameter `{name}` sets a MariaDB spec key that adds operator Services")
    if helm.get("valueFiles"):
        problems.append("spec.source.helm carries `valueFiles`, which estate cannot read, so the MariaDB spec is unknown")
    return problems


def check_inventory(table_bytes: bytes, app_bytes: bytes, reference_bytes: bytes) -> None:
    """Refuse when `inventory_problems` names any: drift is a Red here."""
    problems = inventory_problems(table_bytes, app_bytes, reference_bytes)
    if problems:
        raise Red(drift_message(problems))


def drift_message(problems: list[str]) -> str:
    return (
        f"{INVENTORY_DRIFT}; re-measure "
        "(`kubectl -n yadgar get svc`), correct `inventory` and the targets, and re-pin "
        "`rendered`: " + "; ".join(problems)
    )


def inventory_problems(table_bytes: bytes, app_bytes: bytes, reference_bytes: bytes) -> list[str]:
    """Every way C-18's inventory differs from the Services argocd main renders.

    Two comparisons, each both ways. (1) Every Service and MariaDB CR line of
    the render table equals, digest and all, a line in `[confinement] rendered`:
    the table carries no ports, so a pinned digest is what catches a port that
    moved on a Service whose name did not. (2) The host names derived from the
    render equal the host names in `[confinement] inventory`. A re-measure
    re-pastes the lines and corrects the inventory; nothing else clears it.
    (3) No module's MariaDB values make the operator create Services those two
    comparisons cannot see (`mariadb_extra_services`, yaadgaar #549). (4) Every
    `-db` tier is backed by exactly one engine of a known class, and no unknown
    CloudNativePG kind renders (`database_tier_problems`). (5) No module's
    database values run more than one instance or change CloudNativePG's
    Services (`database_instance_problems`, yaadgaar #1475).

    The DIFFERENCES are returned, because drift reds only C-18 (ruling, Max
    2026-11-03). Input that cannot be read at all, a malformed
    `reference.toml` or table line or no destination namespace, is still a Red.
    """
    try:
        conf = tomllib.loads(reference_bytes.decode("utf-8")).get("confinement") or {}
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise Red(f"reference.toml does not parse: {err}") from None
    inventory, pinned_lines = conf.get("inventory"), conf.get("rendered")
    for name, value in (("inventory", inventory), ("rendered", pinned_lines)):
        if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
            raise Red(f"reference.toml [confinement] {name} is absent, empty or not a list of strings")
    namespace = _destination_namespace(app_bytes)
    table_lines = [
        ln for ln in table_bytes.decode("utf-8", "replace").splitlines()
        if ln.strip() and not ln.startswith("#") and not ln.startswith("targetRevision")
    ]
    every = _digest_lines(table_lines, TABLE_PATH)
    live = {k: d for k, d in every.items() if k.startswith(INVENTORY_OBJECTS)}
    pinned = _digest_lines(pinned_lines, "reference.toml [confinement] rendered")

    problems = [f"`{k}` renders at argocd main but is not pinned in reference.toml" for k in sorted(live.keys() - pinned.keys())]
    problems += [
        f"`{k}` is pinned in reference.toml but argocd main no longer renders it" for k in sorted(pinned.keys() - live.keys())
    ]
    problems += [
        f"`{k}` changed at argocd main ({pinned[k][:12]} pinned, {live[k][:12]} rendered): its ports may have moved"
        for k in sorted(live.keys() & pinned.keys()) if live[k] != pinned[k]
    ]

    rendered_hosts = set()
    for key in live:
        _group, kind, ns, name = key.split("/", 3)
        for suffix in OPERATOR_SERVICES[kind]:
            rendered_hosts.add(f"{name}{suffix}.{ns or namespace}.svc.cluster.local")
    declared_hosts = set()
    for entry in inventory:
        host, sep, port = entry.rpartition(":")
        if not sep or not host or not port.isdigit():
            problems.append(f"inventory entry `{entry}` is not `host:port`")
            continue
        declared_hosts.add(host)
    problems += [
        f"argocd main renders Service `{h}` but the inventory has no entry for it" for h in sorted(rendered_hosts - declared_hosts)
    ]
    problems += [
        f"the inventory names `{h}` but argocd main renders no such Service" for h in sorted(declared_hosts - rendered_hosts)
    ]
    problems += database_tier_problems(every)
    return problems + mariadb_extra_services(app_bytes) + database_instance_problems(app_bytes)


# ── GitHub ──────────────────────────────────────────────────────────────────


class GitHub:
    """One token, one transport. Every non-2xx is a red naming the status."""

    def __init__(self, transport: Transport, token: str | None, who: str):
        self.transport = transport
        self.token = token
        self.who = who

    def _get(self, path: str) -> Response:
        url = path if path.startswith("https://") else API + path
        resp = self.transport(url, self.token)
        if resp.status in (401, 403, 404):
            raise Red(
                f"{self.who} answered {resp.status} to GET {url}: the token is "
                "expired, rejected, or has no access. This is a refusal, not 'waiting'."
            )
        if resp.status in (301, 302, 303, 307, 308) and resp.location:
            return resp
        if not 200 <= resp.status < 300:
            raise Red(f"{self.who} answered {resp.status} to GET {url}")
        return resp

    def json(self, path: str):
        try:
            return json.loads(self._get(path).body)
        except ValueError:
            raise Red(f"{self.who} answered non-JSON to GET {path}") from None

    def raw(self, path: str) -> bytes:
        return self._get(path).body

    def download(self, path: str) -> bytes:
        """Follow the artifact redirect WITHOUT the token (it must stay on the API host)."""
        resp = self._get(path)
        if resp.location:
            hop = self.transport(resp.location, None)
            if not 200 <= hop.status < 300:
                raise Red(f"the artifact store answered {hop.status} for {path}")
            return hop.body
        return resp.body


def contents(gh: GitHub, path: str, ref: str) -> bytes:
    return gh.raw(f"/repos/{ARGOCD}/contents/{path}?ref={ref}")


# ── the anchor ──────────────────────────────────────────────────────────────


def _parent_count(item) -> int:
    """Parents of a commits-API item, or a refusal: a missing key is not 'one parent'."""
    parents = item.get("parents") if isinstance(item, dict) else None
    if not isinstance(parents, list):
        raise Red(f"an argocd commit answer carries no parents list: {item!r:.200}")
    return len(parents)


def _commit_list(gh: GitHub, path: str, head: str) -> list[dict]:
    q = urllib.parse.urlencode({"sha": head, "path": path, "per_page": PAGE})
    items = gh.json(f"/repos/{ARGOCD}/commits?{q}")
    if len(items) >= PAGE:
        raise Red(f"argocd lists {len(items)} commits touching {path}, a full page; refusing to guess A from a truncated history")
    out = []
    for item in items:
        sha = item["sha"]
        if _parent_count(item) > 1:
            raise Red(f"commit {sha} touching {path} has two parents; argocd main is squash-only")
        date = datetime.fromisoformat(item["commit"]["committer"]["date"].replace("Z", "+00:00"))
        out.append({"sha": sha, "date": date})
    return out


def merge_history(lists: dict[str, list[dict]]) -> list[str]:
    """Merge path-filtered lists into one newest-first order, or refuse.

    The commits API filters on one path, so two lists are merged by committer
    date. That is only an order when it is unambiguous: two distinct commits
    at one instant, or a merged order contradicting either list's own API
    order, is a red rather than a guess.
    """
    dates: dict[str, datetime] = {}
    for items in lists.values():
        for it in items:
            dates[it["sha"]] = it["date"]
    merged = sorted(dates, key=lambda s: dates[s], reverse=True)
    for i in range(1, len(merged)):
        if dates[merged[i]] == dates[merged[i - 1]]:
            raise Red(f"commits {merged[i - 1]} and {merged[i]} share a committer date; order is ambiguous")
    pos = {s: i for i, s in enumerate(merged)}
    for path, items in lists.items():
        idx = [pos[it["sha"]] for it in items]
        if idx != sorted(idx):
            raise Red(f"the commit order for {path} contradicts committer dates; order is ambiguous")
    return merged


# The compare API pages at 100 commits. Argocd merges that touch neither gate
# file pile up on top of an old epoch's anchor, so the range grows without
# bound; a cap on PAGES keeps the walk finite and fails closed past it.
MAX_COMPARE_PAGES = 50


def check_no_hidden_merge(gh: GitHub, head: str, oldest: str) -> None:
    """Refuse when a merge commit sits in the walked range, whatever the path filter showed.

    The path-filtered commits API simplifies history: a merge commit TREESAME to
    one parent is hidden (measured on octocat/Hello-World 7fd1a60, path README:
    only the side commit is listed), while argocd's `git log --full-history`
    walk lists it. The two sides could then name different anchors, and estate
    would wait for a verdict that never comes. So the whole range `oldest..head`
    is read through the compare API, which is unfiltered and says whether
    `oldest` is an ancestor of `head` at all; any commit with two parents is red.
    A fixed window of newest commits is wrong here: the epoch's anchor ages out
    of it while the epoch is still current.
    """
    total = None
    seen = 0
    for page in range(1, MAX_COMPARE_PAGES + 1):
        q = urllib.parse.urlencode({"per_page": PAGE, "page": page})
        body = gh.json(f"/repos/{ARGOCD}/compare/{oldest}...{head}?{q}")
        if not isinstance(body, dict) or not isinstance(body.get("commits", []), list):
            raise Red(f"argocd's compare of {oldest}...{head} answered an unexpected shape; cannot rule out a merge commit")
        if body.get("status") not in ("ahead", "identical"):
            raise Red(f"{oldest} is not an ancestor of argocd {head} (compare says {body.get('status')!r}); cannot rule out a merge commit")
        total = body.get("total_commits")
        commits = body.get("commits", [])
        if not isinstance(total, int):
            raise Red(f"argocd's compare of {oldest}...{head} carries no total_commits; cannot rule out a merge commit")
        for item in commits:
            if _parent_count(item) > 1:
                raise Red(f"merge commit {item['sha']} on argocd main at or after {oldest}; argocd main is squash-only")
        seen += len(commits)
        if seen >= total:
            return
        if not commits:
            break
    raise Red(f"argocd's compare of {oldest}...{head} lists {seen} of {total} commits; cannot rule out a merge commit")


def find_anchor(gh: GitHub, head: str, now: dict[str, bytes], key_now: str) -> tuple[str, datetime, list[str]]:
    """A, its committer date, and the merged newest-first history the walk used."""
    lists = {p: _commit_list(gh, p, head) for p in (TABLE_PATH, APP_PATH)}
    merged = merge_history(lists)
    if not merged:
        raise Red(f"argocd lists no commit touching {TABLE_PATH} or {APP_PATH} at {head}")
    check_no_hidden_merge(gh, head, merged[-1])
    pos = {s: i for i, s in enumerate(merged)}
    dates = {it["sha"]: it["date"] for items in lists.values() for it in items}
    cache: dict[tuple[str, str], bytes] = {}
    for p, items in lists.items():
        if items:  # the newest version of each file is the file at `head`
            cache[(p, items[0]["sha"])] = now[p]
    reads = 0

    def version_at(path: str, commit: str) -> bytes | None:
        nonlocal reads
        older = [it["sha"] for it in lists[path] if pos[it["sha"]] >= pos[commit]]
        if not older:
            return None  # the file did not exist yet
        v = older[0]
        if (path, v) not in cache:
            reads += 1
            if reads > MAX_FILE_READS:
                raise Red(f"the anchor walk needs more than {MAX_FILE_READS} file reads; refusing to guess A")
            cache[(path, v)] = contents(gh, path, v)
        return cache[(path, v)]

    anchor = merged[0]
    for commit in merged[1:]:
        table, app = version_at(TABLE_PATH, commit), version_at(APP_PATH, commit)
        if table is None or app is None:
            break
        try:
            key = render_key(table, app)
        except Red:
            break  # an older version that does not encode is not this epoch
        if key != key_now:
            break
        anchor = commit
    return anchor, dates[anchor], merged


# ── artifacts ───────────────────────────────────────────────────────────────


def _artifacts(gh: GitHub, repo: str, name: str, repo_id: int | None, branch: str) -> list[dict]:
    """Unexpired artifacts called exactly `name`, uploaded by `repo` itself on `branch`.

    `head_branch` alone is spoofable (a fork can name a branch `main`), so the
    run's head repository must be the repository itself. `repo_id` None means
    "the repository the listing answered for", read from each artifact.
    """
    q = urllib.parse.urlencode({"name": name, "per_page": 100})
    keep = []
    for art in gh.json(f"/repos/{repo}/actions/artifacts?{q}").get("artifacts", []):
        run = art.get("workflow_run") or {}
        if (
            art.get("name") == name
            and not art.get("expired")
            and run.get("head_branch") == branch
            and run.get("repository_id") is not None
            and run.get("head_repository_id") == run.get("repository_id")
            and (repo_id is None or run.get("repository_id") == repo_id)
        ):
            keep.append(art)
    return sorted(keep, key=lambda a: a.get("id", 0), reverse=True)


def _run_is(gh: GitHub, repo: str, run_id: int, workflow: str, repo_id: int, branch: str,
            events: tuple[str, ...] | None = None) -> bool:
    """The run record, re-checked: the listing's fields are repeated on purpose, so a
    disagreement between the two layers drops the artifact rather than trusting either."""
    run = gh.json(f"/repos/{repo}/actions/runs/{run_id}")
    return (
        (events is None or run.get("event") in events)
        and run.get("path") == workflow
        and run.get("head_branch") == branch
        and (run.get("head_repository") or {}).get("id") == repo_id
    )


def read_verdict(blob: bytes, where: str) -> dict:
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            v = json.loads(zf.read(VERDICT_FILE))
    except (zipfile.BadZipFile, KeyError, ValueError):
        raise Red(f"the verdict at {where} has no readable {VERDICT_FILE}") from None
    if (
        isinstance(v, dict) and "K" in v and "A" in v and v["K"] is None and v["A"] is None
        and v.get("result") == "red" and isinstance(v.get("clause"), str)
        and isinstance(v.get("S"), str) and HEX40.match(v["S"])
    ):
        return v  # the gate refused the key: a red with no epoch, named by find_verdict
    ok = (
        isinstance(v, dict)
        and isinstance(v.get("K"), str) and HEX64.match(v["K"])
        and isinstance(v.get("A"), str) and HEX40.match(v["A"])
        and isinstance(v.get("S"), str) and HEX40.match(v["S"])
        and isinstance(v.get("P"), str)
        and v.get("result") in ("green", "red")
        and (v["result"] == "green" or isinstance(v.get("clause"), str))
    )
    if not ok:
        raise Red(f"the verdict at {where} is malformed: want S, P, K, A, result (and clause when red)")
    return v


def find_verdict(gh: GitHub, key: str, anchor: str, newer: tuple[str, ...] = ()) -> tuple[dict, str] | None:
    """`newer`: the commits the walk passed before reaching `anchor` (same K, newer)."""
    candidates = _artifacts(gh, VERIFY, VERDICT_ARTIFACT, None, VERIFY_BRANCH)
    for art in candidates[:MAX_VERDICT_CANDIDATES]:
        run_id, repo_id = art["workflow_run"]["id"], art["workflow_run"]["repository_id"]
        if not _run_is(gh, VERIFY, run_id, VERDICT_WORKFLOW, repo_id, VERIFY_BRANCH, VERDICT_EVENTS):
            continue
        url = f"https://github.com/{VERIFY}/actions/runs/{run_id}"
        v = read_verdict(gh.download(f"/repos/{VERIFY}/actions/artifacts/{art['id']}/zip"), url)
        if v["K"] is None:
            # DEFENSIVE: argocd does not write this shape (a refused key exits 1 with
            # no verdict). Kept so a refusal that does arrive is named, not "malformed".
            # Newer than any verdict for this epoch: the gate's latest word is a refusal.
            raise Red(f"the gate refused the key at S {v['S']}: {v['clause']} ({url})")
        if v["A"] == anchor and v["K"] != key:
            raise Red(
                f"key computation disagrees: the verdict at {url} names anchor {anchor} "
                f"with K {v['K']}, estate computes K {key}"
            )
        if v["K"] == key and v["A"] != anchor and v["A"] in newer:
            raise Red(
                f"anchor computation disagrees: the verdict at {url} names anchor {v['A']} for K {key}, "
                f"estate walks past it to {anchor}"
            )
        if v["A"] == anchor and v["K"] == key:
            return v, url
    return None


def certified(gh: GitHub, repo: str, repo_id: int, branch: str, epoch: str) -> bool:
    for art in _artifacts(gh, repo, CERT_PREFIX + epoch, repo_id, branch):
        if _run_is(gh, repo, art["workflow_run"]["id"], SMOKE_WORKFLOW, repo_id, branch):
            return True
    return False


# ── the decision ────────────────────────────────────────────────────────────


@dataclass
class Inputs:
    estate_repo: str
    estate_repo_id: int
    estate_branch: str
    recertify: bool = False
    now: datetime | None = None
    # `reference.toml`'s bytes; None reads the checkout's own file.
    reference: bytes | None = None


def decide(public: GitHub, verify: GitHub, estate: GitHub, inp: Inputs) -> Decision:
    head = public.json(f"/repos/{ARGOCD}/branches/main")["commit"]["sha"]
    now = {p: contents(public, p, head) for p in (TABLE_PATH, APP_PATH, PIN_PATH)}
    pin = check_consistency(now[APP_PATH], now[TABLE_PATH], now[PIN_PATH])
    drift = inventory_problems(
        now[TABLE_PATH], now[APP_PATH], inp.reference if inp.reference is not None else REFERENCE_PATH.read_bytes()
    )
    try:
        d = _decide_rows(public, verify, estate, inp, head, now, pin)
    except Red as err:
        if drift:
            raise Red(f"{err}; and {drift_message(drift)}") from None
        raise
    if not drift:
        return d
    # yaadgaar #549, ruling (b): drift reds C-18 only. It rides on a run that
    # reaches the rows; on any outcome that runs no rows it stays a whole-job
    # red, or it would read as a quiet `run=false`.
    if not d.run:
        raise Red(f"{drift_message(drift)} (and no rows run: {d.summary})")
    return Decision(True, d.epoch, f"{d.summary}. C-18 IS RED: {drift_message(drift)}", d.verdict_url, "drift")


def _decide_rows(public: GitHub, verify: GitHub, estate: GitHub, inp: Inputs, head: str,
                 now: dict[str, bytes], pin: str) -> Decision:
    key = render_key(now[TABLE_PATH], now[APP_PATH])
    anchor, anchored_at, merged = find_anchor(public, head, now, key)
    epoch = f"{key}-{anchor}"
    where = f"render `{key}` at `{anchor}` (pin {pin}, argocd main `{head}`)"
    if not verify.token:
        raise Red(
            "the argocd-verify read token is empty: the `verdict-reader` environment "
            "or its ARGOCD_VERIFY_READ_TOKEN secret is missing (MIGRATION_NOTES item 8)"
        )
    found = find_verdict(verify, key, anchor, tuple(merged[: merged.index(anchor)]))
    if found is None:
        due = anchored_at + GATE_BUDGET + DEADLINE_MARGIN
        if (inp.now or datetime.now(timezone.utc)) > due:
            raise Red(
                f"no verdict for epoch {epoch} past the gate's deadline ({due.isoformat()}); "
                "the gate and estate may disagree on A"
            )
        return Decision(False, epoch, f"waiting for a verdict on {where}")
    v, url = found
    if v["result"] == "red":
        return Decision(False, epoch, f"the verdict on {where} is RED: {v['clause']}", url)
    if not inp.recertify and certified(estate, inp.estate_repo, inp.estate_repo_id, inp.estate_branch, epoch):
        return Decision(False, epoch, f"already certified: {where}", url)
    return Decision(True, epoch, f"green verdict on {where}; running the rows", url)


# ── the job ─────────────────────────────────────────────────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def build_request(url: str, token: str | None) -> urllib.request.Request:
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    if url.startswith(API + "/") and "/contents/" in url:
        req.add_header("Accept", "application/vnd.github.raw")
    if token and url.startswith(API + "/"):
        # Unredirected: the artifact redirect leaves api.github.com, the token must not.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
        req.add_unredirected_header("X-GitHub-Api-Version", "2022-11-28")
    return req


def http_transport(url: str, token: str | None) -> Response:
    req = build_request(url, token)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=30) as r:
            return Response(r.status, r.read())
    except urllib.error.HTTPError as err:
        return Response(err.code, err.read() or b"", err.headers.get("Location"))


def choose_token(probe: str, env: dict) -> str:
    probe = probe or "real"
    if probe not in TOKEN_PROBES:
        raise Red(f"token_probe is {probe!r}; want one of {TOKEN_PROBES}")
    if probe == "own-github-token":
        return env.get("GITHUB_TOKEN", "")
    if probe == "bogus":
        return BOGUS_TOKEN
    return env.get("VERDICT_TOKEN", "")


def _emit(env: dict, run: bool, epoch: str, url: str, summary: str, inventory: str = "") -> None:
    if env.get("GITHUB_OUTPUT"):
        with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"run={'true' if run else 'false'}\nepoch={epoch}\nverdict_url={url}\ninventory={inventory}\n")
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(f"### settled-state verdict\n\n{summary}\n")


def main(env: dict | None = None, transport: Transport = http_transport) -> int:
    env = dict(os.environ) if env is None else env
    try:
        own = env.get("GITHUB_TOKEN", "")
        inp = Inputs(
            estate_repo=env["GITHUB_REPOSITORY"],
            estate_repo_id=int(env["GITHUB_REPOSITORY_ID"]),
            estate_branch=env.get("ESTATE_DEFAULT_BRANCH") or "main",
            recertify=env.get("RECERTIFY", "") == "true",
        )
        verify = GitHub(transport, choose_token(env.get("TOKEN_PROBE", ""), env), "argocd-verify")
        d = decide(
            GitHub(transport, own, "argocd (public)"),
            verify,
            GitHub(transport, own, "estate's own artifact listing (needs actions: read)"),
            inp,
        )
    except (Red, KeyError, ValueError, TypeError, AttributeError, RecursionError) as err:
        if isinstance(err, Red):
            msg = str(err)
        elif isinstance(err, RecursionError):
            msg = "an input nests without end (RecursionError)"
        else:
            msg = f"an input or an API answer has an unexpected shape: {err!r}"
        print(f"::error title=verdict refused::{msg}")
        _emit(env, False, "", "", f"**REFUSED** — {msg}")
        return 1
    print(d.summary)
    if d.inventory != "ok":
        print("::error title=C-18 inventory drift::the rows run; the C-18 step is red on this drift")
    _emit(env, d.run, d.epoch, d.verdict_url,
          d.summary + (f"\n\nVerdict run: {d.verdict_url}" if d.verdict_url else ""), d.inventory)
    return 0


if __name__ == "__main__":
    sys.exit(main())
