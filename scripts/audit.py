#!/usr/bin/env python3
"""The ADR-0561 parity auditor: the nightly backstop over the whole estate.

yaadgaar 224 (ledger 784). Two predicates, each a pure function over a
SNAPSHOT — the facts read from GitHub, recorded as JSON — so the tests run on
recorded estates and never on the network:

  P1  PIN PARITY. Every consumer pins the LATEST released tag of every in-org
      shared contract (ADR-0561: latest only, no exceptions file). Three pin
      surfaces:
        - `PROTO_VERSION`, against `proto`'s greatest tag;
        - every `[[package]]` in `Cargo.lock` whose `source` is a git URL in the
          organisation, keyed on the SOURCE-URL `?tag=` — never on the crate's
          Cargo `version`, which can lag its tag. `Cargo.lock` rather than
          `Cargo.toml` because it covers workspace members and transitive pins.
          A git source with no `tag=` (a `rev=` or `branch=`) is a finding;
        - the `rev:` of the `https://github.com/<owner>/actions` block in
          `.pre-commit-config.yaml`.
      P1 also asks who ADVANCES those pins (ruling, Max 2026-10-30): a
      repository with any in-org git package in `Cargo.lock` must carry
      `.github/workflows/repin.yaml` with a job that calls
      `<owner>/actions/.github/workflows/repin.yaml@`. Without that caller
      nothing proposes the adoption, and the pin stays behind until a human
      notices.
  P2  HOOK-SET CONFORMANCE BY CLASS (ruling, Max 2026-10-29). Classes are
      deployable, crate, chart, infra and docs. A hook id is REQUIRED in a class
      when at least 80% of that class's repositories carry it; a repository
      missing a required hook fails. Hook ids are counted across EVERY block of
      `.pre-commit-config.yaml` (pre-commit-hooks, actions, local), because the
      task names local hooks (`pytest-scripts`, `cargo-doc-*`) among the drift.

  P3  RELEASE APP SECRETS (yaadgaar 324, option C; ruling, Max 2026-10-29 and
      2026-10-30). Every repository that USES `RELEASE_APP_CLIENT_ID` or
      `RELEASE_APP_PRIVATE_KEY` must be able to see it, as an organisation
      secret visible to the repository or as a repository secret. Who uses them
      is read from each repository's own `.github/workflows/*.y*ml`, never
      listed here: a `secrets.<name>` or `secrets['<name>']` reference in a
      value (case-insensitive, as Actions expressions are), or `secrets:
      inherit` handed to a `<owner>/actions` workflow (both names). A comment
      or a `workflow_call` declaration key is not a use. A workflow file that
      does not parse is a finding naming the repository and the file. Visibility is read by
      NAME through the read-only App `yadgarhq-audit`; the API returns no
      values. Every failure to read is a finding, never a skip.

  P4  GITLEAKS VERSION PARITY (yaadgaar 1139; ADR-1672). The gitleaks version
      `yadgarhq/actions` installs in CI (`tools.gitleaks.version`
      in `versions.yaml`, the file every workflow's `GITLEAKS_VERSION` step output
      is read from; `accept` is never compared) must equal the `version` in
      `yadgarhq/secret-scan` `rules/SOURCE.toml`, the rule file the crate
      vendors. `gather` records both files as read (None for a 404); `check`
      judges them. A file that is absent, does not parse, holds no version or
      holds a value that is not `X.Y.Z` is a finding, never a pass. A snapshot
      with no `gitleaks` record (one written before P4) is reported as not run.

The class of a repository is derived from GitHub topics, in this order
(ruling, Max 2026-10-30):
  1. an EXPLICIT `estate-class-<class>` topic, where `<class>` is one of the
     five ruling classes, names it outright. Several, or an unknown class, is
     a finding. The prefix is deliberately not `yadgar-class-`: that one is
     `classes.json` `topic_prefix` in `yadgarhq/actions`, whose sweep refuses a
     repository with two topics under it;
  2. otherwise the `yadgar-deployable` topic makes it `deployable`;
  3. otherwise its ONE `yadgar-class-<name>` topic is mapped through CLASS_MAP,
     the legacy fallback. Zero or several is a finding.
An `estate-class-*` topic beside `yadgar-deployable` is a P2 finding against
that repository (ruling, Max 2026-11-03), even when the two agree; the explicit
topic still decides the class, so the repository's other findings stand.
The topics are mutable by any repository admin; the auditor only reads them.

ENUMERATION matches `yadgarhq/actions` `scripts/sweep.py`: public repositories
only (the workflow's GITHUB_TOKEN cannot read a private one, and a local run
with a wider token must see the same estate), not archived, not a fork, not
disabled, not named in `classes.json` `sweep.exclude`. `classes.json` `exempt`
(the producer `actions`) is exempt from P2 only. The auditor includes ITSELF:
this repository is a consumer like any other (ADR-0561).

`classes.json` `hook_exempt` exempts ONE hook id for ONE repository from P2
(ruling, Max 2026-11-25; yaadgaar 707). Its shape is `{repository: {hook id:
reason}}`. An applied exemption removes that id from the repository's missing
hooks only: the repository still counts in its class's 80% threshold, so the
other members are judged as before. The report names every applied exemption
with its reason. An entry is a P2 finding and is not applied when:
  - it names a repository P2 does not judge (absent, outside the sweep, or in
    `exempt`);
  - its reason is empty: every character is whitespace, forbidden, Unicode
    category Mn, Me or Zs, or one of the blank-rendering code points U+115F,
    U+1160, U+3164, U+FFA0 and U+2800 (a reason needs one visible character);
  - its reason holds a forbidden character: any character whose Unicode
    category is C* (Cc, Cf, Co, Cn, Cs: C0, DEL, C1 such as NEL, bidi
    overrides, zero-width space, private use, unassigned, surrogates), Zl
    (LINE SEPARATOR) or Zp (PARAGRAPH SEPARATOR);
  - the repository carries the hook (stale);
  - the repository's class does not require the hook (unneeded; a typo'd id
    lands here).
A value of any other shape, including a hook id that is empty or holds a
forbidden character, is one P2 finding and applies nothing. An absent key, or
`{}`, changes nothing.

Commands:

    audit.py gather --owner O --out snapshot.json      read GitHub, write facts
    audit.py needs   --owner O --out needs.json --outputs PATH   who uses the release App
    audit.py secrets --owner O --needs needs.json --outputs PATH  what each of them sees
    audit.py check   --snapshot snapshot.json [--secrets doc.json] [--summary PATH] [--outputs PATH]

`needs` reads public files with the run's own token and hands the names on
(comma-separated, for the App token's `repositories:`); it refuses an empty
list, because an empty `repositories:` beside `owner:` mints for every
repository. `secrets` reads the two secret listings per repository with the
App token and hands `{"owner", "needs", "visibility"}` on as one JSON line.
`check --secrets` judges P3 from that document; an empty or broken one is a
P3 finding, so a failed or skipped `secrets` job reads RED, not green.
`--secrets-result` (the job's `result`) names why the document is empty.

`check` writes a Markdown report and exits 1 when any predicate fails.
Without `--secrets` (a local run) P3 is reported as not run. With
`--outputs` (the step's $GITHUB_OUTPUT) it also hands `verdict` (green or red)
and `report` to the workflow's `route` job, which keeps one GitHub issue in
step with the result through `scripts/audit_issue.py`. Every command here reads
only: `gather`, `needs` and `secrets` issue GET requests through `gh api` and
nothing else.

Tests: python3 -m pytest scripts/tests -q
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import subprocess
import sys
import tomllib
import unicodedata
import urllib.parse

import yaml

DEPLOYABLE_TOPIC = "yadgar-deployable"
CLASS_PREFIX = "yadgar-class-"
EXPLICIT_PREFIX = "estate-class-"
# The LEGACY fallback: `yadgar-class-*` topic -> ruling class, consulted only
# when no `estate-class-*` topic names the class outright. `yadgar-deployable`
# is checked first, so `service` and `seeder`'s `rust-helm` both land in
# `deployable`. THREE FITS ARE LOOSE, which is why the explicit topics exist:
# `base` holds argocd and proto (and the private docs), `rust-app` holds estate
# and yadgar, and no `yadgar-class-*` topic means docs.
CLASS_MAP = {
    "service": "deployable",
    "rust-lib": "crate",
    "rust-helm": "crate",
    "chart": "chart",
    "base": "infra",
    "verify": "infra",
    "rust-app": "infra",
}
CLASSES = ("deployable", "crate", "chart", "infra", "docs")
# 80%, as integer arithmetic: count / n >= 4 / 5.
THRESHOLD = (4, 5)
PROTO = "proto"
ACTIONS = "actions"
REPIN_PATH = ".github/workflows/repin.yaml"
PRE_COMMIT_PATH = ".pre-commit-config.yaml"
WORKFLOWS = ".github/workflows"
RELEASE_APP_NAMES = ("RELEASE_APP_CLIENT_ID", "RELEASE_APP_PRIVATE_KEY")
# `secrets.NAME` and `secrets['NAME']` / `secrets["NAME"]`; expression contexts
# and secret names are case-insensitive in GitHub Actions.
_NAMES = "|".join(RELEASE_APP_NAMES)
RELEASE_REF = re.compile(r"\bsecrets\s*(?:\.\s*(" + _NAMES + r")\b|\[\s*['\"](" + _NAMES + r")['\"]\s*\])",
                         re.IGNORECASE)
GITLEAKS_CI_REPO, GITLEAKS_CI_PATH = ACTIONS, "versions.yaml"
GITLEAKS_SOURCE_REPO, GITLEAKS_SOURCE_PATH = "secret-scan", "rules/SOURCE.toml"
GITLEAKS_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
GH_TIMEOUT = 60
MAX_PAGES = 10
# The `report` OUTPUT reaches the `route` job as one environment string, and
# Linux refuses an execve whose single string exceeds MAX_ARG_STRLEN (131072
# bytes, `REPORT=` and the NUL included). 64000 bytes is half that, so the
# route step can never fail to exec on the report's size. Bytes, not
# characters: the report carries three-byte em-dashes.
REPORT_OUTPUT_MAX_BYTES = 64_000
SEMVER = re.compile(r"v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})")


# --------------------------------------------------------------------------
# versions — vendored from yadgarhq/actions scripts/repin.py `semver`/`greatest`
# (numeric order, never lexical: "v0.2.9" < "v0.2.10"), fullmatched.
# --------------------------------------------------------------------------


def semver(tag):
    m = SEMVER.fullmatch(tag) if isinstance(tag, str) else None
    return tuple(int(g) for g in m.groups()) if m else None


def greatest(tags):
    """The greatest `vX.Y.Z` tag, or None when there is none."""
    released = [t for t in tags if semver(t)]
    return max(released, key=semver) if released else None


# --------------------------------------------------------------------------
# parsers — raw file text to facts
# --------------------------------------------------------------------------


def lock_sources(text, owner):
    """`[(producer, tag-or-None)]` for every in-org git package in a Cargo.lock."""
    out = set()
    prefix = f"git+https://github.com/{owner}/"
    for pkg in tomllib.loads(text).get("package", []):
        source = pkg.get("source", "")
        if not source.startswith(prefix):
            continue
        url = urllib.parse.urlsplit(source[len("git+"):].split("#", 1)[0])
        name = url.path.strip("/").split("/")[-1].removesuffix(".git")
        tag = urllib.parse.parse_qs(url.query).get("tag", [None])[0]
        out.add((name, tag))
    return sorted(out, key=lambda p: (p[0], p[1] or ""))


class Unparsable(ValueError):
    """One consumer file does not parse, or parses to the wrong shape.

    `gather` records it against that repository and the predicates report it,
    so one bad file is a finding rather than a crash of the whole sweep. The
    message is `parse_error`'s, never `str(yaml_error)`: logs are public.
    """


def load_mapping(text):
    """A YAML document that must be a mapping (an empty one reads as `{}`)."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise Unparsable(parse_error(exc)) from None
    except (ValueError, TypeError, RecursionError) as exc:
        # Valid YAML holding an invalid scalar, e.g. the timestamp `2026-13-45`.
        # The class only: the message can quote the value.
        raise Unparsable(type(exc).__name__) from None
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        raise Unparsable(f"the document is a {type(doc).__name__}, not a mapping")
    return doc


def pre_commit(text, owner):
    """`([actions revs], [hook ids])` of a .pre-commit-config.yaml. Raises Unparsable.

    EVERY `yadgarhq/actions` block's rev, in file order: a second block is
    legal pre-commit, and keeping only one rev would let the other lag unseen.
    """
    doc = load_mapping(text)
    revs, ids = [], set()
    actions_url = f"https://github.com/{owner}/{ACTIONS}"
    blocks = doc.get("repos", [])
    if not isinstance(blocks, list):
        raise Unparsable("`repos` is not a list")
    for block in blocks:
        if not isinstance(block, dict):
            raise Unparsable("a `repos` entry is not a mapping")
        if block.get("repo") == actions_url:
            revs.append(str(block.get("rev")))
        hooks = block.get("hooks", [])
        if not isinstance(hooks, list) or not all(isinstance(h, dict) and "id" in h for h in hooks):
            raise Unparsable("a block's `hooks` is not a list of mappings with an `id`")
        ids.update(str(h["id"]) for h in hooks)
    return revs, sorted(ids)


def repin_callers(text):
    """Every job's `uses:` in a workflow file, sorted. Raises Unparsable."""
    jobs = load_mapping(text).get("jobs") or {}
    if not isinstance(jobs, dict):
        raise Unparsable("`jobs` is not a mapping")
    return sorted(str(j["uses"]) for j in jobs.values() if isinstance(j, dict) and "uses" in j)


def strings(node):
    """Every string VALUE in a parsed YAML document; keys and comments are not values."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)


def release_needs(text, owner):
    """The release App secret names one workflow file uses, sorted.

    Raises yaml.YAMLError, and ValueError, TypeError or RecursionError on valid
    YAML that cannot be read (a timestamp `2026-13-45`, a self-referencing
    alias); `needs` records each against the one file.
    """
    doc = yaml.safe_load(text) or {}
    found = {(dot or index).upper() for s in strings(doc) for dot, index in RELEASE_REF.findall(s)}
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    for job in (jobs or {}).values():
        if (isinstance(job, dict) and job.get("secrets") == "inherit"
                and str(job.get("uses", "")).lower().startswith(f"{owner}/{ACTIONS}/".lower())):
            found.update(RELEASE_APP_NAMES)
    return sorted(found)


def proto_pin(text):
    return text.strip() if text is not None else None


# --------------------------------------------------------------------------
# enumeration and classes
# --------------------------------------------------------------------------


def in_sweep(repo, classes_cfg):
    """sweep.py's R1-R3, minus the class-topic test: that is P2's to report."""
    return (repo.get("visibility") == "public" and repo.get("archived") is False
            and repo.get("fork") is False and repo.get("disabled") is False
            and repo["name"] not in classes_cfg.get("sweep", {}).get("exclude", {}))


def class_of(topics):
    """`(class, None)` or `(None, why)`."""
    explicit = [t[len(EXPLICIT_PREFIX):] for t in topics if t.startswith(EXPLICIT_PREFIX)]
    if len(explicit) > 1:
        return None, f"{len(explicit)} `{EXPLICIT_PREFIX}*` topics, need at most one"
    if explicit:
        if explicit[0] not in CLASSES:
            return None, f"`{EXPLICIT_PREFIX}{explicit[0]}` is not a class ({', '.join(CLASSES)})"
        return explicit[0], None
    if DEPLOYABLE_TOPIC in topics:
        return "deployable", None
    found = [t[len(CLASS_PREFIX):] for t in topics if t.startswith(CLASS_PREFIX)]
    if len(found) != 1:
        return None, f"{len(found)} `{CLASS_PREFIX}*` topics, need exactly one"
    if found[0] not in CLASS_MAP:
        return None, f"`{CLASS_PREFIX}{found[0]}` maps to no class"
    return CLASS_MAP[found[0]], None


def topic_conflict(topics):
    """Why an `estate-class-*` topic beside `yadgar-deployable` is a finding, or None.

    yaadgaar #540 (ruling, Max 2026-11-03): two topics that each name a class
    are a red finding against that repository, even when they agree. The
    explicit topic still decides the class (`class_of`), so the repository
    stays a member and nothing else it is judged on moves.
    """
    explicit = sorted(t for t in topics if t.startswith(EXPLICIT_PREFIX))
    if explicit and DEPLOYABLE_TOPIC in topics:
        return f"`{explicit[0]}` and `{DEPLOYABLE_TOPIC}` both name a class; keep one"
    return None


def finding(predicate, repo, what):
    return {"predicate": predicate, "repo": repo, "what": what}


# --------------------------------------------------------------------------
# P1 — pin parity
# --------------------------------------------------------------------------


def pins_of(repo):
    """Every `(producer, tag-or-None)` one repository pins."""
    pins = [tuple(p) for p in repo.get("lock_sources") or []]
    if repo.get("proto") is not None:
        pins.append((PROTO, repo["proto"]))
    pins += [(ACTIONS, rev) for rev in repo.get("actions_revs") or []]
    return list(dict.fromkeys(pins))


def pin_parity(snap):
    """`(findings, table, latest)`. `table` is producer -> tag -> [repos]."""
    findings, table = [], {}
    # A producer whose tag list could not be read is recorded as None.
    latest = {p: greatest(tags) for p, tags in snap["tags"].items() if tags is not None}
    for repo in sorted(snap["repos"], key=lambda r: r["name"]):
        if not in_sweep(repo, snap["classes"]):
            continue
        for producer, tag in pins_of(repo):
            table.setdefault(producer, {}).setdefault(tag or "(no tag)", []).append(repo["name"])
            want = latest.get(producer)
            if tag is None:
                findings.append(finding("P1", repo["name"], f"`{producer}` is a git source with no `tag=`"))
            elif snap["tags"].get(producer, []) is None:
                findings.append(finding("P1", repo["name"], f"`{producer}`'s tag list is unreadable (404)"))
            elif want is None:
                findings.append(finding("P1", repo["name"], f"`{producer}` has no released `vX.Y.Z` tag"))
            elif tag != want:
                findings.append(finding("P1", repo["name"], f"`{producer}` pinned at `{tag}`, latest `{want}`"))
        bad = (repo.get("unreadable") or {}).get(PRE_COMMIT_PATH)
        if bad is not None:
            findings.append(finding("P1", repo["name"], f"`{PRE_COMMIT_PATH}` does not parse, so its "
                                                        f"`{ACTIONS}` pins are unknown: {bad}"))
        why = repin_gap(repo, snap["owner"])
        if why:
            findings.append(finding("P1", repo["name"], why))
    return findings, table, latest


def repin_gap(repo, owner):
    """Why a repository with an in-org git package lacks the repin caller, or None."""
    if not repo.get("lock_sources"):
        return None
    bad = (repo.get("unreadable") or {}).get(REPIN_PATH)
    if bad is not None:
        return f"`{REPIN_PATH}` does not parse, so whether it calls the shared repin is unknown: {bad}"
    uses = repo.get("repin_uses")
    if uses is None:
        return f"pins in-org git crates but has no `{REPIN_PATH}`"
    caller = f"{owner}/{ACTIONS}/{REPIN_PATH}"
    if not any(u.startswith(caller + "@") for u in uses):
        return f"`{REPIN_PATH}` does not call `{caller}`"
    return None


# --------------------------------------------------------------------------
# P2 — hook-set conformance by class
# --------------------------------------------------------------------------


def required(members):
    """Hook ids carried by at least THRESHOLD of `members` (`{name: [ids]}`)."""
    n = len(members)
    counts = {}
    for ids in members.values():
        for i in set(ids):
            counts[i] = counts.get(i, 0) + 1
    num, den = THRESHOLD
    return {i: c for i, c in counts.items() if c * den >= n * num}


def _forbidden(ch):
    """Invisible or line-breaking: Unicode category C* (Cc, Cf, Co, Cn, Cs), Zl or Zp."""
    cat = unicodedata.category(ch)
    return cat.startswith("C") or cat in ("Zl", "Zp")


# Characters that render blank and are not in a category `_blank` tests: Lo fillers and So braille blank.
BLANK_CODE_POINTS = frozenset("\u115f\u1160\u3164\uffa0\u2800")


def _blank(ch):
    """Renders as nothing: whitespace, forbidden, Mn, Me, Zs, or a known blank code point."""
    return (ch.isspace() or _forbidden(ch) or ch in BLANK_CODE_POINTS
            or unicodedata.category(ch) in ("Mn", "Me", "Zs"))


def _has_forbidden(text):
    return any(_forbidden(ch) for ch in text)


def _well_formed(value):
    """`classes.json` `hook_exempt` is `{repository: {hook id: reason}}` (JSON keys are strings)."""
    return isinstance(value, dict) and all(
        isinstance(hooks, dict) and all(
            isinstance(hook, str) and hook and not _has_forbidden(hook) and isinstance(why, str)
            for hook, why in hooks.items())
        for name, hooks in value.items())


def hook_exemptions(value, judged, members):
    """`(findings, applied)` for `classes.json` `hook_exempt`.

    `judged` names every swept, non-exempt repository; `members` maps each
    class member to `(class, its hook ids, its class's required ids)`.
    `applied` is `{repo: {hook id: reason}}`.
    """
    if not _well_formed(value):
        return [finding("P2", "(estate)", "`hook_exempt` is not a mapping of repository to "
                                          "{hook id: reason}; no exemption applied")], {}
    findings, applied = [], {}
    for name, hooks in sorted(value.items()):
        if name not in judged:
            findings.append(finding("P2", "(estate)", f"`hook_exempt` names `{name}`, "
                                                      "a repository P2 does not judge"))
            continue
        if name not in members:
            continue  # no class or an unparsable config: its own P2 finding stands
        cls, ids, req = members[name]
        for hook, why in sorted(hooks.items()):
            if all(_blank(ch) for ch in why):
                findings.append(finding("P2", name, f"`hook_exempt` `{hook}` has an empty reason"))
            elif _has_forbidden(why):
                findings.append(finding("P2", name, f"`hook_exempt` `{hook}` has a forbidden character "
                                                    "in its reason (Unicode category C*, Zl or Zp)"))
            elif hook in ids:
                findings.append(finding("P2", name, f"`hook_exempt` `{hook}` is stale: `{name}` carries it"))
            elif hook not in req:
                findings.append(finding("P2", "(estate)", f"`hook_exempt` `{hook}` for `{name}` is unneeded: "
                                                          f"class `{cls}` does not require it"))
            else:
                applied.setdefault(name, {})[hook] = why
    return findings, applied


def hook_conformance(snap):
    """`(findings, classes)`. `classes` is class -> {members, required, exempted}."""
    findings, members = [], {c: {} for c in CLASSES}
    exempt = snap["classes"].get("exempt", {})
    judged = set()
    for repo in sorted(snap["repos"], key=lambda r: r["name"]):
        if not in_sweep(repo, snap["classes"]) or repo["name"] in exempt:
            continue
        judged.add(repo["name"])
        cls, why = class_of(repo.get("topics") or [])
        if cls is None:
            findings.append(finding("P2", repo["name"], f"no class: {why}"))
            continue
        conflict = topic_conflict(repo.get("topics") or [])
        if conflict:
            findings.append(finding("P2", repo["name"], conflict))
        bad = (repo.get("unreadable") or {}).get(PRE_COMMIT_PATH)
        if bad is not None:
            # Not a member: an unknown hook set must not move the class threshold.
            findings.append(finding("P2", repo["name"], f"`{PRE_COMMIT_PATH}` does not parse: {bad}"))
            continue
        if repo.get("hooks") is None:
            findings.append(finding("P2", repo["name"], "no `.pre-commit-config.yaml`"))
        members[cls][repo["name"]] = repo.get("hooks") or []
    reqs = {cls: required(members[cls]) for cls in CLASSES}
    refused, applied = hook_exemptions(snap["classes"].get("hook_exempt", {}), judged,
                                       {n: (cls, ids, reqs[cls]) for cls in CLASSES
                                        for n, ids in members[cls].items()})
    findings += refused
    out = {}
    for cls in CLASSES:
        req = reqs[cls]
        out[cls] = {"members": sorted(members[cls]), "required": req,
                    "exempted": {n: applied[n] for n in sorted(members[cls]) if n in applied}}
        for name, ids in sorted(members[cls].items()):
            missing = sorted(set(req) - set(ids) - set(applied.get(name, {})))
            if missing:
                findings.append(finding("P2", name, f"{cls}: missing required {', '.join(f'`{m}`' for m in missing)}"))
    return findings, out


# --------------------------------------------------------------------------
# P4 — gitleaks version parity
# --------------------------------------------------------------------------


def ci_gitleaks_version(text):
    """`(version, None)` or `(None, why)` for `versions.yaml`'s `tools.gitleaks.version`.

    `version` only: `accept` lists versions a consumer may still pin during a
    move, and is never the CI version. `ci-pr.yaml` itself reads the version
    from this file through a step output, so the file is the source.
    """
    where = f"`{GITLEAKS_CI_REPO}` `{GITLEAKS_CI_PATH}`"
    if text is None:
        return None, f"{where} is absent"
    try:
        doc = load_mapping(text)
    except Unparsable as exc:
        return None, f"{where} does not parse: {exc}"
    tools = doc.get("tools")
    tool = tools.get("gitleaks") if isinstance(tools, dict) else None
    if not isinstance(tool, dict) or "version" not in tool:
        return None, f"{where} has no `tools.gitleaks.version`"
    version = tool["version"]
    if not (isinstance(version, str) and GITLEAKS_VERSION_RE.fullmatch(version)):
        return None, (f"{where} has a `tools.gitleaks.version` that is not a string `X.Y.Z` "
                      "(an unquoted `8.30` reads as a number)")
    return version, None


def source_gitleaks_version(text):
    """`(version, None)` or `(None, why)` for `rules/SOURCE.toml`'s `version`."""
    where = f"`{GITLEAKS_SOURCE_REPO}` `{GITLEAKS_SOURCE_PATH}`"
    if text is None:
        return None, f"{where} is absent"
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return None, f"{where} does not parse"
    version = doc.get("version")
    if version is None:
        return None, f"{where} has no `version`"
    if not (isinstance(version, str) and GITLEAKS_VERSION_RE.fullmatch(version)):
        return None, f"{where} has a `version` that is not a string `X.Y.Z`"
    return version, None


def gitleaks_parity(snap):
    """P4 findings. No `gitleaks` record in the snapshot: not judged."""
    record = snap.get("gitleaks")
    if record is None:
        return []
    ci, ci_why = ci_gitleaks_version(record.get("versions") if isinstance(record, dict) else None)
    src, src_why = source_gitleaks_version(record.get("source") if isinstance(record, dict) else None)
    out = [finding("P4", GITLEAKS_CI_REPO, why) for why in (ci_why,) if why]
    out += [finding("P4", GITLEAKS_SOURCE_REPO, why) for why in (src_why,) if why]
    if ci is not None and src is not None and ci != src:
        out.append(finding("P4", GITLEAKS_SOURCE_REPO,
                           f"CI gitleaks is `{ci}` (`{GITLEAKS_CI_REPO}` `{GITLEAKS_CI_PATH}`) but "
                           f"`{GITLEAKS_SOURCE_PATH}` vendors `{src}`: the crate's rule set is "
                           "not the one the estate runs (ADR-1672)"))
    return out


def p4_section(snap):
    out = ["", "## P4 — gitleaks version parity (CI == the crate's vendored rules)", ""]
    if snap.get("gitleaks") is None:
        return out + ["Not run: the snapshot holds no `gitleaks` record."]
    record = snap["gitleaks"]
    ci = ci_gitleaks_version(record.get("versions"))[0]
    src = source_gitleaks_version(record.get("source"))[0]
    out += ["| source | version |", "| --- | --- |",
            f"| `{GITLEAKS_CI_REPO}` `{GITLEAKS_CI_PATH}` | {ci or 'unread'} |",
            f"| `{GITLEAKS_SOURCE_REPO}` `{GITLEAKS_SOURCE_PATH}` | {src or 'unread'} |"]
    return out


# --------------------------------------------------------------------------
# the report
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# P3 — release App secrets
# --------------------------------------------------------------------------


def p3_findings(doc):
    """P3 findings over the `secrets` job's document. Anything unread is a finding."""
    needs = doc.get("needs") if isinstance(doc, dict) else None
    vis = doc.get("visibility") if isinstance(doc, dict) else None
    if not isinstance(needs, dict) or not isinstance(vis, dict):
        result = doc.get("job_result") if isinstance(doc, dict) else None
        if result == "skipped":
            why = "the `secrets` job was skipped: it runs on `main` only, so P3 was not judged"
        else:
            why = (f"the release App secrets were not read: the `secrets` job answered nothing "
                   f"(job result: {result or 'unknown'}), so no repository's visibility is known")
        return [finding("P3", "(estate)", why)]
    unreadable = doc.get("unreadable") or {}
    if not isinstance(unreadable, dict) or not all(
            isinstance(w, list) and all(isinstance(x, str) for x in w) for w in unreadable.values()):
        return [finding("P3", "(estate)", "the `secrets` job's record of unparsable workflows is "
                        "malformed, so P3 cannot be judged")]
    out = []
    for name, whys in sorted(unreadable.items()):
        for why in whys:
            path, _, err = why.partition(": ")
            out.append(finding("P3", name, f"workflow `{path}` does not parse, so whether it uses "
                                           f"the release App secrets is unknown: {err}"))
    for name in sorted(needs):
        seen = vis.get(name)
        if not isinstance(seen, dict):
            out.append(finding("P3", name, "secret visibility was not read"))
        elif "error" in seen:
            out.append(finding("P3", name, f"secret visibility unreadable: {seen['error']}"))
        else:
            have = set(seen.get("org") or []) | set(seen.get("repo") or [])
            out += [finding("P3", name, f"`{s}` is used by its workflows but visible neither as an "
                                        "organisation secret nor as a repository secret")
                    for s in sorted(needs[name]) if s not in have]
    return out


def p3_section(doc):
    out = ["", "## P3 — release App secrets (who uses them sees them)", ""]
    if doc is None:
        return out + ["Not run: `check` was given no `--secrets` document."]
    needs = doc.get("needs") if isinstance(doc, dict) else None
    vis = doc.get("visibility") if isinstance(doc, dict) else None
    if not isinstance(needs, dict) or not isinstance(vis, dict):
        return out + ["Not read: see the findings."]
    out += ["| repository | uses | organisation secrets | repository secrets |", "| --- | --- | --- | --- |"]
    for name in sorted(needs):
        seen = vis.get(name) if isinstance(vis.get(name), dict) else {"error": "not read"}
        if "error" in seen:
            org = repo_level = "unreadable"
        else:
            org = ", ".join(s for s in seen.get("org") or [] if s in RELEASE_APP_NAMES) or "-"
            repo_level = ", ".join(s for s in seen.get("repo") or [] if s in RELEASE_APP_NAMES) or "-"
        out.append(f"| {name} | {', '.join(needs[name])} | {org} | {repo_level} |")
    return out


def report(snap, p3_doc=None):
    """`(markdown, exit code)`. `p3_doc` None: P3 not run (a local check)."""
    p1, table, latest = pin_parity(snap)
    p2, classes = hook_conformance(snap)
    p3 = [] if p3_doc is None else p3_findings(p3_doc)
    p4 = gitleaks_parity(snap)
    red = p1 or p2 or p3 or p4
    swept = sorted(r["name"] for r in snap["repos"] if in_sweep(r, snap["classes"]))
    out = ["# ADR-0561 audit", "",
           f"**{'RED' if red else 'GREEN'}**: {len(p1)} pin finding(s), {len(p2)} hook finding(s), "
           f"{len(p3)} secret finding(s), {len(p4)} gitleaks finding(s). "
           f"Swept {len(swept)} public repositories: {', '.join(swept)}.", "",
           "## P1 — pin parity (latest released tag)", "",
           "| producer | latest | pinned tag | repositories |", "| --- | --- | --- | --- |"]
    for producer in sorted(table):
        for tag in sorted(table[producer], key=lambda t: semver(t) or (-1,)):
            mark = "" if tag == latest.get(producer) else " (behind)"
            out.append(f"| {producer} | {latest.get(producer) or '-'} | {tag}{mark} | {', '.join(table[producer][tag])} |")
    out += ["", "## P2 — hook-set conformance (required: carried by >= 80% of the class)", "",
            "| class | members | required hooks (count/n) |", "| --- | --- | --- |"]
    for cls in CLASSES:
        c = classes[cls]
        n = len(c["members"])
        req = ", ".join(f"{i} ({k}/{n})" for i, k in sorted(c["required"].items())) or "-"
        out.append(f"| {cls} | {', '.join(c['members']) or '(none public)'} | {req} |")
    out += ["", f"Class map: an `{EXPLICIT_PREFIX}<class>` topic names the class outright; "
            "without one, `yadgar-deployable` -> deployable, then "
            + ", ".join(f"`{k}` -> {v}" for k, v in CLASS_MAP.items()) + "."]
    exempted = sorted((n, h, why) for c in CLASSES for n, hooks in classes[c]["exempted"].items()
                      for h, why in hooks.items())
    if exempted:
        out += ["", "Exempted by `classes.json` `hook_exempt` (not judged missing, still counted in the class):"]
        out += [f"- `{n}` `{h}`: {why}" for n, h, why in exempted]
    out += p3_section(p3_doc) + p4_section(snap) + ["", "## Findings", ""]
    out += [f"- {f['predicate']} `{f['repo']}`: {f['what']}" for f in p1 + p2 + p3 + p4] or ["- none"]
    return "\n".join(out) + "\n", 1 if red else 0


# --------------------------------------------------------------------------
# gathering — the only part that touches the network, through `gh api` GETs
# --------------------------------------------------------------------------


def gh_get(path, raw=False):
    """One GET. None on 404. Anything else that fails raises."""
    argv = ["gh", "api", "--method", "GET", path]
    if raw:
        argv[2:2] = ["-H", "Accept: application/vnd.github.raw+json"]
    done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=GH_TIMEOUT)
    if done.returncode != 0:
        if "HTTP 404" in done.stderr:
            return None
        raise SystemExit(f"gh api {path}: {done.stderr.strip()[:300]}")
    return done.stdout if raw else json.loads(done.stdout)


def paged(get, path):
    """Every item of a listing, or None when its first page is a 404."""
    found = []
    for page in range(1, MAX_PAGES + 1):
        got = get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        if got is None and page == 1:
            return None
        if not isinstance(got, list):
            raise SystemExit(f"{path} page {page}: not a listing")
        found += got
        if len(got) < 100:
            return found
    raise SystemExit(f"{path} lists more than {MAX_PAGES * 100}; refused")


def gather(owner, get=gh_get):
    """The snapshot: every public repository's pins and hooks, and every producer's tags."""
    classes_text = get(f"repos/{owner}/{ACTIONS}/contents/classes.json", raw=True)
    if classes_text is None:
        raise SystemExit(f"{owner}/{ACTIONS} has no classes.json; refused")
    classes = json.loads(classes_text)
    snap = {"owner": owner, "classes": {"exempt": classes.get("exempt", {}),
                                        "sweep": {"exclude": classes.get("sweep", {}).get("exclude", {})},
                                        # Verbatim: a malformed value is a P2 finding at `check`.
                                        "hook_exempt": classes.get("hook_exempt", {})},
            "repos": [], "tags": {}}
    listing = paged(get, f"orgs/{owner}/repos?type=public")
    if listing is None:
        raise SystemExit(f"no repository listing for {owner}; refused")
    for meta in listing:
        repo = {k: meta.get(k) for k in ("name", "visibility", "archived", "fork", "disabled", "topics")}
        snap["repos"].append(repo)
        if not in_sweep(repo, snap["classes"]):
            continue
        base = f"repos/{owner}/{repo['name']}/contents"
        cfg = get(f"{base}/{PRE_COMMIT_PATH}", raw=True)
        repo["actions_revs"], repo["hooks"] = None, None
        if cfg is not None:
            try:
                repo["actions_revs"], repo["hooks"] = pre_commit(cfg, owner)
            except Unparsable as exc:
                repo.setdefault("unreadable", {})[PRE_COMMIT_PATH] = str(exc)
        repo["proto"] = proto_pin(get(f"{base}/PROTO_VERSION", raw=True))
        lock = get(f"{base}/Cargo.lock", raw=True)
        repo["lock_sources"] = lock_sources(lock, owner) if lock is not None else None
        if repo["lock_sources"]:
            caller = get(f"{base}/{REPIN_PATH}", raw=True)
            repo["repin_uses"] = None
            if caller is not None:
                try:
                    repo["repin_uses"] = repin_callers(caller)
                except Unparsable as exc:
                    repo.setdefault("unreadable", {})[REPIN_PATH] = str(exc)
    producers = {p for r in snap["repos"] for p, _ in pins_of(r)}
    for producer in sorted(producers):
        tags = paged(get, f"repos/{owner}/{producer}/tags")
        snap["tags"][producer] = None if tags is None else [t["name"] for t in tags]
    snap["repos"].sort(key=lambda r: r["name"])
    return snap


def gather_gitleaks(owner, get=gh_get):
    """P4's record: the two files as read, None for a 404. Anything else raises."""
    return {"versions": get(f"repos/{owner}/{GITLEAKS_CI_REPO}/contents/{GITLEAKS_CI_PATH}", raw=True),
            "source": get(f"repos/{owner}/{GITLEAKS_SOURCE_REPO}/contents/{GITLEAKS_SOURCE_PATH}", raw=True)}


def swept_listing(owner, get):
    """The public repositories the sweep covers, as `gather` enumerates them."""
    classes_text = get(f"repos/{owner}/{ACTIONS}/contents/classes.json", raw=True)
    if classes_text is None:
        raise SystemExit(f"{owner}/{ACTIONS} has no classes.json; refused")
    cfg = {"sweep": {"exclude": json.loads(classes_text).get("sweep", {}).get("exclude", {})}}
    listing = paged(get, f"orgs/{owner}/repos?type=public")
    if listing is None:
        raise SystemExit(f"no repository listing for {owner}; refused")
    return sorted(m["name"] for m in listing if in_sweep(m, cfg))


def parse_error(exc):
    """A YAML error as its class and position only, with no source text.

    Never `str(exc)`: PyYAML quotes the offending source line, which can name a
    secret that is not a release secret, and this reason reaches public logs.
    Not `exc.problem` either: it quotes source tokens too, such as a tag name
    (`'!SECRET_TAG'`) or an alias name (`'SECRETALIAS'`).
    """
    mark = getattr(exc, "problem_mark", None)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
    return f"{type(exc).__name__}{where}"


def needs(owner, get=gh_get):
    """`(found, unreadable)` over every swept repository.

    `found` is `{repo: [release App secret names]}` for each repository that
    uses one. `unreadable` is `{repo: ["<path>: why"]}` for each workflow file
    that does not parse: P3 reports it, and the other repositories are still read.
    """
    found, unreadable = {}, {}
    for name in swept_listing(owner, get):
        files = get(f"repos/{owner}/{name}/contents/{WORKFLOWS}")
        if files is None:
            continue
        if not isinstance(files, list):
            raise SystemExit(f"{owner}/{name} {WORKFLOWS}: not a directory listing")
        used = set()
        for f in files:
            if f.get("type") != "file" or not f["name"].endswith((".yaml", ".yml")):
                continue
            text = get(f"repos/{owner}/{name}/contents/{f['path']}", raw=True)
            if text is None:
                raise SystemExit(f"{owner}/{name} {f['path']}: listed but unreadable; refused")
            try:
                used.update(release_needs(text, owner))
            except yaml.YAMLError as exc:
                why = parse_error(exc)
                unreadable.setdefault(name, []).append(f"{f['path']}: {why}")
            except (ValueError, TypeError, RecursionError) as exc:
                # As in `load_mapping`: the class only, the message can quote the value.
                unreadable.setdefault(name, []).append(f"{f['path']}: {type(exc).__name__}")
        if used:
            found[name] = sorted(used)
    return found, unreadable


def listed_names(get, path):
    """Every secret NAME of a `{total_count, secrets}` listing, sorted. Never a value."""
    names = []
    for page in range(1, MAX_PAGES + 1):
        got = get(f"{path}{'&' if '?' in path else '?'}per_page=100&page={page}")
        if got is None:
            raise SystemExit(f"{path}: HTTP 404 (App not installed there, or no Secrets: read)")
        if not isinstance(got, dict) or not isinstance(got.get("secrets"), list):
            raise SystemExit(f"{path} page {page}: not a secret listing")
        names += [s["name"] for s in got["secrets"]]
        if len(got["secrets"]) < 100 or len(names) >= got.get("total_count", 0):
            return sorted(names)
    raise SystemExit(f"{path} lists more than {MAX_PAGES * 100}; refused")


def visibility(owner, names, get=gh_get):
    """`{repo: {"org": [...], "repo": [...]}}`, or `{"error": why}` for that one repository.

    Only RELEASE_APP_NAMES are kept. The result becomes a job output and a step
    `env:` value, and this repository's run logs are public: the rest of the
    organisation's secret names must not reach them.
    """
    out = {}
    for name in names:
        try:
            org = listed_names(get, f"repos/{owner}/{name}/actions/organization-secrets")
            own = listed_names(get, f"repos/{owner}/{name}/actions/secrets")
            out[name] = {"org": [n for n in org if n in RELEASE_APP_NAMES],
                         "repo": [n for n in own if n in RELEASE_APP_NAMES]}
        except (SystemExit, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            out[name] = {"error": str(exc)[:300]}
    return out


def load_p3_doc(path):
    """The `secrets` job's document; anything unreadable becomes `{}`, which P3 reports."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gather")
    g.add_argument("--owner", required=True)
    g.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("--snapshot", required=True)
    c.add_argument("--summary")
    c.add_argument("--outputs")
    c.add_argument("--secrets", dest="p3_doc")
    c.add_argument("--secrets-result", dest="p3_result")
    n = sub.add_parser("needs")
    n.add_argument("--owner", required=True)
    n.add_argument("--out", required=True)
    n.add_argument("--outputs", required=True)
    v = sub.add_parser("secrets")
    v.add_argument("--owner", required=True)
    v.add_argument("--needs", required=True)
    v.add_argument("--outputs", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "needs":
        found, unreadable = needs(args.owner)
        if not found:
            raise SystemExit("no repository uses the release App secrets; an empty `repositories:` "
                             "would mint for every repository, refused")
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"needs": found, "unreadable": unreadable}, fh, sort_keys=True)
        write_outputs(args.outputs, {"repos": ",".join(sorted(found))})
        return 0
    if args.cmd == "secrets":
        with open(args.needs, encoding="utf-8") as fh:
            read = json.load(fh)
        found = read["needs"]
        doc = {"owner": args.owner, "needs": found, "unreadable": read.get("unreadable") or {},
               "visibility": visibility(args.owner, sorted(found))}
        write_outputs(args.outputs, {"visibility": json.dumps(doc, sort_keys=True)})
        return 0
    if args.cmd == "gather":
        with open(args.out, "w", encoding="utf-8") as fh:
            snap = gather(args.owner)
            snap["gitleaks"] = gather_gitleaks(args.owner)
            json.dump(snap, fh, indent=1, sort_keys=True)
            fh.write("\n")
        return 0
    with open(args.snapshot, encoding="utf-8") as fh:
        snap = json.load(fh)
    p3 = None if args.p3_doc is None else load_p3_doc(args.p3_doc)
    if p3 is not None and args.p3_result and "needs" not in p3:
        p3["job_result"] = args.p3_result
    text, code = report(snap, p3)
    sys.stdout.write(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    if args.outputs:
        write_outputs(args.outputs, {"verdict": "red" if code else "green", "report": cut_for_env(text)})
    return code


def cut_for_env(text, limit=REPORT_OUTPUT_MAX_BYTES):
    """`text`, cut so its UTF-8 encoding is at most `limit` bytes, with a marker."""
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    note = (f"\n\n(report cut at {limit} bytes for the route job's environment; "
            "the run's step summary has all of it)\n")
    keep = limit - len(note.encode("utf-8"))
    return raw[:keep].decode("utf-8", errors="ignore") + note


def write_outputs(path, values):
    """Append to a $GITHUB_OUTPUT file; a multi-line value gets a fresh delimiter."""
    with open(path, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            value = value.rstrip("\n")
            if "\n" not in value:
                fh.write(f"{key}={value}\n")
                continue
            delim = f"EOF_{secrets.token_hex(16)}"
            fh.write(f"{key}<<{delim}\n{value}\n{delim}\n")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
