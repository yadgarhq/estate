"""P4, gitleaks version parity (yaadgaar 1139, SS4 of plans/the-secret-scan-crate.md).

ADR-1672: the scanner uses the rule set the estate already runs. The estate's CI
installs gitleaks at `GITLEAKS_VERSION` in `yadgarhq/actions` `ci-pr.yaml`; the
`secret-scan` crate vendors the rule file of one version and records it as
`version` in `rules/SOURCE.toml`. P4 compares the two.

The snapshot carries both files as read: `{"gitleaks": {"ci": text|None,
"source": text|None}}`, None for a 404. The cases below are the plan's literal
ones, and each unreadable case must FAIL: P4 never passes on a value it could
not read.
"""

from __future__ import annotations

import copy
import json

import pytest

import audit
from test_audit import pristine, whats

CI = """\
name: ci-pr
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: install gitleaks
        env:
          GITLEAKS_VERSION: {v}
        run: echo "$GITLEAKS_VERSION"
"""
SOURCE = 'repository = "https://github.com/gitleaks/gitleaks"\nversion = "{v}"\ntag = "v{v}"\n'


def snap_with(ci, source):
    snap = copy.deepcopy(pristine())
    snap["gitleaks"] = {"ci": ci, "source": source}
    return snap


def test_p4_passes_when_both_say_8_30_1():
    snap = snap_with(CI.format(v="8.30.1"), SOURCE.format(v="8.30.1"))
    assert audit.gitleaks_parity(snap) == []
    text, code = audit.report(snap)
    assert code == 0 and "**GREEN**" in text and "0 gitleaks finding(s)" in text


def test_p4_fails_naming_both_versions_and_source_toml():
    snap = snap_with(CI.format(v="8.31.0"), SOURCE.format(v="8.30.1"))
    found = audit.gitleaks_parity(snap)
    assert len(found) == 1 and found[0]["predicate"] == "P4"
    what = found[0]["what"]
    assert "8.31.0" in what and "8.30.1" in what and "rules/SOURCE.toml" in what
    text, code = audit.report(snap)
    assert code == 1 and "**RED**" in text and "1 gitleaks finding(s)" in text


@pytest.mark.parametrize("source", [
    None,                                       # rules/SOURCE.toml absent
    'repository = "x"\n',                       # no version
    'version = 8\n',                            # not a string
    'version = ""\n',                           # empty
    'version = "latest"\n',                     # not a release number
    "version = [unclosed\n",                    # does not parse
])
def test_p4_fails_when_source_toml_is_unreadable(source):
    found = audit.gitleaks_parity(snap_with(CI.format(v="8.30.1"), source))
    assert len(found) == 1 and "rules/SOURCE.toml" in found[0]["what"]


@pytest.mark.parametrize("ci", [
    None,                                                   # ci-pr.yaml absent
    "name: ci-pr\njobs: {}\n",                              # no GITLEAKS_VERSION
    CI.format(v="latest"),                                  # not a release number
    CI.format(v="8.30"),                                    # YAML float, not a string
    "a: [unclosed\n",                                       # does not parse
    CI.format(v="8.30.1") + CI.format(v="8.31.0").split("steps:\n", 1)[1],  # two values
])
def test_p4_fails_when_the_ci_version_is_unreadable_or_ambiguous(ci):
    found = audit.gitleaks_parity(snap_with(ci, SOURCE.format(v="8.30.1")))
    assert len(found) == 1 and "ci-pr.yaml" in found[0]["what"]


def test_p4_reads_a_workflow_level_env():
    ci = "env:\n  GITLEAKS_VERSION: 8.30.1\njobs: {}\n"
    assert audit.gitleaks_parity(snap_with(ci, SOURCE.format(v="8.30.1"))) == []


def test_p4_is_not_judged_without_a_record_and_says_so():
    snap = copy.deepcopy(pristine())
    assert audit.gitleaks_parity(snap) == []
    text, _ = audit.report(snap)
    assert "Not run" in text.split("## P4", 1)[1]


def test_gather_gitleaks_reads_both_files_by_path():
    seen = {}

    def get(path, raw=False):
        seen[path] = raw
        return None if "SOURCE" in path else "ci text"

    assert audit.gather_gitleaks("o", get) == {"ci": "ci text", "source": None}
    assert seen == {"repos/o/actions/contents/.github/workflows/ci-pr.yaml": True,
                    "repos/o/secret-scan/contents/rules/SOURCE.toml": True}


def test_gather_command_writes_the_gitleaks_record(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "gather", lambda owner: {"owner": owner, "repos": []})
    monkeypatch.setattr(audit, "gather_gitleaks", lambda owner: {"ci": "c", "source": "s"})
    out = tmp_path / "s.json"
    assert audit.main(["gather", "--owner", "o", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["gitleaks"] == {"ci": "c", "source": "s"}
