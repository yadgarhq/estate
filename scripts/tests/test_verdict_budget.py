"""A node budget and a depth cap on every walk of argocd's Helm values (yaadgaar #599, #559).

A YAML alias is not copied at load, so `a1: [*a0, *a0]` doubled level after
level is a few hundred bytes that a tree walk visits 2**N times. That is not
recursion, so the RecursionError guard of #559 never sees it: at about 30
levels `_refuse_unencodable` ran until the job timed out. Deep plain nesting is
the other shape: PyYAML itself raises RecursionError at about 3000 levels, and
a tree a few hundred levels deep loads and then overflows the walk.

Each shape must end the same way as a self-referencing alias: `main` returns 1,
prints `::error title=verdict refused`, writes `run=false` and a REFUSED
summary that names the field and the class, and never quotes a value. The budget
is a refusal, never a pass and never a default (ADR-1898).

MEASURED 2026-12-31 on argocd `applications/yadgar.yaml` at main: the largest
walk is 711 nodes, 9 levels deep (fixtures: 172 to 466 nodes, 9 levels). The
budget is 10000 nodes (14x) and the depth cap 64 (7x).

A self-referencing alias reaches the depth cap before Python's own limit, so it
keeps the `nests without end (RecursionError)` wording of #82 (see
`test_verdict_recursion.py`).

Every test runs under a SIGALRM deadline: a walk that does not stop is a red
test, not a hung run.
"""

from __future__ import annotations

import signal

import pytest

from conftest import ESTATE_ID, OWN_TOKEN, SHA_D41, VERIFY_TOKEN, d41_reference, fixture_files

import verdict

APP = fixture_files(SHA_D41)[verdict.APP_PATH]
VALUES = b"      valuesObject:\n"
TASK_DB = b"        task-db:\n"
DATABASE = b"          database:\n"
LEVELS = 40


@pytest.fixture(autouse=True)
def deadline():
    """Fail the test, not the run, when a walk does not stop."""
    def hung(*_):
        raise AssertionError("the walk did not stop within 20 s")

    old = signal.signal(signal.SIGALRM, hung)
    signal.setitimer(signal.ITIMER_REAL, 20)
    yield
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, old)


def fan_out(indent: str) -> bytes:
    """`a0` .. `a40`, each a list of its predecessor twice: 2**40 visits as a tree."""
    lines = [f"{indent}fan0: &f0 [x]\n"]
    for i in range(1, LEVELS + 1):
        lines.append(f"{indent}fan{i}: &f{i} [*f{i - 1}, *f{i - 1}]\n")
    return "".join(lines).encode()


def with_values_fan_out() -> bytes:
    """A fan-out in `valuesObject`, outside every module's `database`."""
    assert APP.count(VALUES) == 1
    return APP.replace(VALUES, VALUES + fan_out(" " * 8), 1)


def with_database_fan_out() -> bytes:
    """A fan-out under `task-db.database`, where the C-18 guard walks."""
    at = APP.index(DATABASE, APP.index(TASK_DB)) + len(DATABASE)
    return APP[:at] + fan_out(" " * 12) + APP[at:]


def with_values_text_fan_out() -> bytes:
    """A fan-out inside `helm.values`, a string the render key never walks."""
    body = b"".join(b"        " + ln for ln in (b"task-db:\n  database:\n" + fan_out("    ")).splitlines(True))
    return APP.replace(VALUES, b"      values: |\n" + body + VALUES, 1)


def nested(depth: int) -> str:
    return "[" * depth + "]" * depth


def with_values_depth(depth: int) -> bytes:
    assert APP.count(VALUES) == 1
    return APP.replace(VALUES, VALUES + f"        deep: {nested(depth)}\n".encode(), 1)


def with_database_depth(depth: int) -> bytes:
    at = APP.index(DATABASE, APP.index(TASK_DB)) + len(DATABASE)
    return APP[:at] + f"            deep: {nested(depth)}\n".encode() + APP[at:]


def with_values_text_depth(depth: int) -> bytes:
    text = f"        task-db:\n          database:\n            deep: {nested(depth)}\n"
    return APP.replace(VALUES, b"      values: |\n" + text.encode() + VALUES, 1)


CASES = {
    # name: (builder, field the refusal must name, class it must name)
    "fan-out valuesObject": (with_values_fan_out, "spec.source", "expands past"),
    "fan-out database": (with_database_fan_out, "spec.source", "expands past"),
    "fan-out values text": (with_values_text_fan_out, "spec.source.helm.values", "expands past"),
    # 200 levels load, then exceed the depth cap.
    "depth cap valuesObject": (lambda: with_values_depth(200), "spec.source", "deeper than 64 levels"),
    "depth cap database": (lambda: with_database_depth(200), "spec.source", "deeper than 64 levels"),
    "depth cap values text": (lambda: with_values_text_depth(200), "spec.source.helm.values", "deeper than 64 levels"),
    # 3000 levels: PyYAML itself raises RecursionError in the loader, so the
    # whole document is the field that cannot be read.
    "depth bomb valuesObject": (lambda: with_values_depth(3000), verdict.APP_PATH, "nests without end"),
    "depth bomb values text": (lambda: with_values_text_depth(3000), "spec.source.helm.values", "nests without end"),
    "depth bomb document": (lambda: APP + b"bomb: " + nested(3000).encode() + b"\n", verdict.APP_PATH, "nests without end"),
}


def run_main(world, tmp_path, monkeypatch, app: bytes):
    world.route(f"/repos/{verdict.ARGOCD}/contents/{verdict.APP_PATH}?ref={SHA_D41}", app)
    (tmp_path / "reference.toml").write_bytes(d41_reference())
    monkeypatch.setattr(verdict, "REFERENCE_PATH", tmp_path / "reference.toml")
    out, summary = tmp_path / "out", tmp_path / "summary"
    env = {
        "GITHUB_REPOSITORY": "yadgarhq/estate", "GITHUB_REPOSITORY_ID": str(ESTATE_ID),
        "GITHUB_TOKEN": OWN_TOKEN, "VERDICT_TOKEN": VERIFY_TOKEN, "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    return verdict.main(env, world), out.read_text(), summary.read_text()


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_budget_overrun_is_a_named_refusal(case, world, tmp_path, monkeypatch, capsys):
    make, where, klass = CASES[case]
    code, out, summary = run_main(world, tmp_path, monkeypatch, make())
    printed = capsys.readouterr().out
    assert code == 1
    assert "run=false" in out
    assert "REFUSED" in summary
    assert "::error title=verdict refused::" in printed
    assert where in printed and where in summary
    assert klass in printed and klass in summary
    assert "[x]" not in printed + summary


def test_the_render_key_refuses_a_fan_out_with_a_red_not_a_hang():
    with pytest.raises(verdict.Red, match=r"^spec\.source.* expands past 10000 nodes"):
        verdict.render_key(b"", with_values_fan_out())


def test_the_c18_guard_refuses_a_fan_out_with_a_red_not_drift():
    with pytest.raises(verdict.Red, match=r"expands past 10000 nodes"):
        verdict.mariadb_extra_services(with_database_fan_out())


def test_the_c18_guard_refuses_a_deep_tree_with_a_red_not_drift():
    with pytest.raises(verdict.Red, match=r"deeper than 64 levels"):
        verdict.mariadb_extra_services(with_database_depth(200))


def test_the_real_estate_is_inside_the_budget():
    """The three real fixtures (largest 466 nodes, 9 levels) still pass the walks."""
    for sha in ("13a2db639209016b7e77d98c9a84c8529c11b5ae", "ce52379c50a27eb73e6cc80f7e81a0844fec22cf", SHA_D41):
        app = (verdict.Path(__file__).parent / "fixtures" / "argocd" / sha / "yadgar.yaml").read_bytes()
        verdict.render_key(b"", app)
        verdict.mariadb_extra_services(app)


def test_a_tree_exactly_at_the_budget_passes_and_one_node_over_is_refused():
    limit = verdict.MAX_NODES
    at = {"k": [0] * (limit - 2)}  # the dict, the list and limit-2 scalars
    verdict.canonical(at)
    over = {"k": [0] * (limit - 1)}
    with pytest.raises(verdict.Red, match="expands past"):
        verdict.canonical(over)


def test_a_tree_exactly_at_the_depth_cap_passes_and_one_level_over_is_refused():
    def lists(depth):
        node = []
        for _ in range(depth - 2):
            node = [node]
        return {"k": node}  # the dict is level 1, the deepest list level `depth`

    verdict.canonical(lists(verdict.MAX_DEPTH))
    with pytest.raises(verdict.Red, match="deeper than 64 levels"):
        verdict.canonical(lists(verdict.MAX_DEPTH + 1))
