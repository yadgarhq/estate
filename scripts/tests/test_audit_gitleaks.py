"""P4, gitleaks version parity (yaadgaar 1139, SS4 of plans/the-secret-scan-crate.md).

ADR-1672: the scanner uses the rule set the estate already runs. The estate's CI
gets its gitleaks version from `yadgarhq/actions` `versions.yaml`
(`tools.gitleaks.version`): `ci-pr.yaml` sets `GITLEAKS_VERSION` from the step
output `needs.detect.outputs.gitleaks`, an expression, so `versions.yaml` is the
only place the version is a literal. The `secret-scan` crate vendors the rule
file of one version and records it as `version` in `rules/SOURCE.toml`. P4
compares the two.

The snapshot carries both files as read: `{"gitleaks": {"versions": text|None,
"source": text|None}}`, None for a 404. The cases below are the plan's literal
ones, and each unreadable case must FAIL: P4 never passes on a value it could
not read. `accept` is never compared.
"""

from __future__ import annotations

import copy
import json

import pytest

import audit
from test_audit import pristine

# VERBATIM from yadgarhq/actions `versions.yaml` (main, 2026-12-29), line 73,
# under `tools:`; `LIVE` is that line, `VERSIONS` a file around it.
LIVE = (
    '  gitleaks: { version: "8.30.1", sites: 2, '
    'sha256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" }\n'
)
OTHER = '  hadolint: { version: "2.14.0", sites: 1 }\n'
SOURCE = 'repository = "https://github.com/gitleaks/gitleaks"\nversion = "{v}"\ntag = "v{v}"\n'


def versions(v="8.30.1", accept=None):
    line = LIVE.replace("8.30.1", v)
    if accept is not None:
        line = line.replace(" }\n", f", accept: {accept} }}\n")
    return "# prettier-ignore\ntools:\n" + line + OTHER


def snap_with(ci, source):
    snap = copy.deepcopy(pristine())
    snap["gitleaks"] = {"versions": ci, "source": source}
    return snap


def test_the_verbatim_live_line_reads_as_8_30_1():
    assert audit.ci_gitleaks_version("tools:\n" + LIVE) == ("8.30.1", None)


def test_p4_passes_when_both_say_8_30_1():
    snap = snap_with("tools:\n" + LIVE + OTHER, SOURCE.format(v="8.30.1"))
    assert audit.gitleaks_parity(snap) == []
    text, code = audit.report(snap)
    assert code == 0 and "**GREEN**" in text and "0 gitleaks finding(s)" in text


def test_p4_fails_naming_both_versions_and_source_toml():
    snap = snap_with(versions("8.31.0"), SOURCE.format(v="8.30.1"))
    found = audit.gitleaks_parity(snap)
    assert len(found) == 1 and found[0]["predicate"] == "P4"
    what = found[0]["what"]
    assert "8.31.0" in what and "8.30.1" in what and "rules/SOURCE.toml" in what
    text, code = audit.report(snap)
    assert code == 1 and "**RED**" in text and "1 gitleaks finding(s)" in text


def test_p4_compares_version_never_accept():
    # A move in progress: `version` is still 8.30.1, `accept` already lists 8.31.0.
    ok = snap_with(versions("8.30.1", accept='["8.31.0"]'), SOURCE.format(v="8.30.1"))
    assert audit.gitleaks_parity(ok) == []
    # The crate already on the accepted version is NOT parity: CI still runs 8.30.1.
    bad = snap_with(versions("8.30.1", accept='["8.31.0"]'), SOURCE.format(v="8.31.0"))
    assert len(audit.gitleaks_parity(bad)) == 1


@pytest.mark.parametrize("source", [
    None,                                       # rules/SOURCE.toml absent
    'repository = "x"\n',                       # no version
    'version = 8\n',                            # not a string
    'version = ""\n',                           # empty
    'version = "latest"\n',                     # not a release number
    "version = [unclosed\n",                    # does not parse
])
def test_p4_fails_when_source_toml_is_unreadable(source):
    found = audit.gitleaks_parity(snap_with(versions(), source))
    assert len(found) == 1 and "rules/SOURCE.toml" in found[0]["what"]


@pytest.mark.parametrize("text", [
    None,                                                  # versions.yaml absent
    "a: [unclosed\n",                                      # does not parse
    "- a list\n",                                          # not a mapping
    "tools:\n" + OTHER,                                    # no gitleaks key
    "tools:\n  gitleaks: { sites: 2 }\n",                  # no version
    "tools:\n  gitleaks: 8.30.1\n",                        # not a mapping
    "other: {}\n",                                         # no tools
    versions("latest"),                                    # not a release number
    "tools:\n  gitleaks: { version: 8.30, sites: 2 }\n",   # YAML float, not a string
])
def test_p4_fails_when_the_ci_version_is_unreadable(text):
    found = audit.gitleaks_parity(snap_with(text, SOURCE.format(v="8.30.1")))
    assert len(found) == 1 and "versions.yaml" in found[0]["what"]


def test_p4_is_not_judged_without_a_record_and_says_so():
    snap = copy.deepcopy(pristine())
    assert audit.gitleaks_parity(snap) == []
    text, _ = audit.report(snap)
    assert "Not run" in text.split("## P4", 1)[1]


def test_gather_gitleaks_reads_both_files_by_path():
    seen = {}

    def get(path, raw=False):
        seen[path] = raw
        return None if "SOURCE" in path else "versions text"

    assert audit.gather_gitleaks("o", get) == {"versions": "versions text", "source": None}
    assert seen == {"repos/o/actions/contents/versions.yaml": True,
                    "repos/o/secret-scan/contents/rules/SOURCE.toml": True}


def test_gather_command_writes_the_gitleaks_record(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "gather", lambda owner: {"owner": owner, "repos": []})
    monkeypatch.setattr(audit, "gather_gitleaks", lambda owner: {"versions": "v", "source": "s"})
    out = tmp_path / "s.json"
    assert audit.main(["gather", "--owner", "o", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["gitleaks"] == {"versions": "v", "source": "s"}
