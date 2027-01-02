# estate

The behavioural contract suite and the parity auditor for the yadgar estate.
Implements ADR-0561 and ADR-0562.

Two halves that will share a credential and a runner and nothing else:

- **The behavioural contract suite** — the accepted ADRs in executable form,
  exercised through `https://gateway.yadgar.internal` as a real client. Its
  purpose is to define, after each change, whether the system still works.
- **The parity auditor** — a shared-contract release opens adoption pull requests
  in every consumer, with a nightly sweep as the backstop that should find
  nothing. The nightly sweep is built: `scripts/audit.py`, run by
  `.github/workflows/audit.yaml` (yaadgaar 224). The release-time adoption pull
  requests are not this repository's job, and the auditor does not open any.

**This repository is at stage 1.** What that makes true, and what it does not, is
below. Read it before reading a green run.

## Why it exists

The estate had served zero requests. `yadgar_calls_total` had never been
incremented, so all five KEDA ScaledObjects queried a metric with no values, and
task-db's ADR-0522 read-path enforcement went live having never answered a call.
"No errors in the logs" meant no traffic, not correctness. Every check the estate
owned was a unit or integration test inside one repository; nothing asserted that
the assembled system behaves as the decisions say it does.

## What stage 1 makes true

- The estate serves its first real traffic, and `yadgar_calls_total` acquires
  values.
- Ten smoke rows exist, covering a distinct layer each: edge TLS, login, the
  refusal oracle, attestation, the tool surface, the MCP baseline, the task-db
  read path, cross-user confinement, and the runner's own network confinement.
- ADR-0522's shipped default — an owner reading their own record with the lock
  engaged — is exercised at last.
- A **gateway** roll's verdict was known to describe the rolled code:
  `server/discover` reports the running binary's own release version, and
  `await-roll` polled until it matched the dispatched tag. Ledger 675 stage 7
  retired `await-roll` with the `module-rolled` trigger; every run now waits on
  the `verdict` job's settled-state verdict instead.

## What stage 1 does NOT make true

Stated here rather than left to be inferred.

- **The suite cannot run yet.** It needs three things this repository cannot do
  to itself: the `estate-front` ARC runner and the stable edge address it dials,
  both declared in `yadgarhq/argocd` (`applications/estate-front-runner.yaml` and
  `manifests/estate-front/edge-service.yaml`; they moved there from the retired
  `yadgarhq/deploy` under ADR-0828), and the identity ceremony that writes
  `ESTATE_PASSWORD`. All of it is in `MIGRATION_NOTES.md`. Until they exist `smoke.yaml` has no runner and no
  credential, and a dispatched run QUEUES rather than failing — which is easy to
  mistake for a passing one.
- **`module-rolled` is retired.** Every release used to send it, from the "ask
  estate for a verdict on this roll" step in `yadgarhq/actions`'
  `ci-release.yaml`. Since ADR-0786 a release moves nothing in the cluster, so
  `await-roll` refused or timed out and every such run was red with no verdict
  (ledger 1376). Ledger 675 stage 7 (ledger 1487) deleted the sender, the
  trigger and `await-roll`. The rows now run only behind a green settled-state
  verdict, on the 15-minute poll or a hand run.
- **C-18 was declared red, has only ever been observed green, and is now an
  ordinary hard check.** This entry read "**C-18 is red.** kindnet enforces no
  NetworkPolicy, so the policy in `yadgarhq/deploy`'s `infra/estate-front/` is the
  specification the row tests rather than something applied." The measurement was
  right and the inference from it was wrong: the CNI is still kindnet with no
  Calico, Cilium or Weave, but kindnetd `v20260528-9350166c` runs a
  `kube-network-policies` controller and does enforce. Nineteen smoke runs, on
  three separate days, reported C-18 `ok` in exactly `18.02s` — six sequential
  3000ms timeouts, which is the shape of a drop rather than of a missing policy.
  Those runs measured the four targets then declared; ledger 751 added three, so
  an all-dropped run took about 30.0s on ten addresses. Ledger 1243 added six
  more (`iam`, `task`, `project`, `nats` twice, `gateway`), so it now takes
  about 57.0s on nineteen; tag P6 (2026-12-23) added `tag`, `tag-db` and
  `tag-db-mariadb`, so about 72.0s on twenty-four; yaadgaar #1474 (2026-12-31) added
  twelve for pin 0.86.82, so about 132.0s on forty-four; yaadgaar #1475 added
  `memory-db` and its CloudNativePG `-pg-r` and `-pg-rw`, so about 144.0s on forty-eight;
  yaadgaar #1474 (2027-01-02) added `queue`, `queue-db`, `queue-db-mariadb` and `write`
  for pin 0.104.69, so about 165.0s on fifty-five; yaadgaar #1572 (2027-01-02) added
  `recall` for pin 0.105.13, so about 171.0s on fifty-seven, and `reference.toml`'s `inventory` is the closed set
  of `yadgar` Services every target and exclusion is checked against.
  The `test result: ok ... finished in 18.02s` line was read out of the logs of
  runs `33985246084` and `34875568456`, the oldest and the newest;
  `reference.toml` lists all nineteen ids. The dated task the row used to name,
  `yadgarhq/docs` ledger 614, is WITHDRAWN, so the deadline it carried is REMOVED
  rather than re-dated and `smoke.yaml` no longer excuses the step with
  `continue-on-error` (ADR-0687).
- **The auditor sweeps this repository, but not as a proto consumer.** It reads
  this repository's hooks and its `yadgarhq/actions` rev like any other's
  (ADR-0561: the auditor includes itself). `PROTO_VERSION` is what makes a
  repository a proto consumer, and it is deliberately absent:
  the shared CI's `proto` job reads `PROTO_PATHS` and diffs a vendored `proto/`
  against the pin, so a `PROTO_VERSION` with nothing beside it would fail CI from
  the first commit. It arrives with `estate-annex` at stage 3, which is what
  needs the wire contract.
- **There is no tag, so no release will happen.** A repository with no tag cuts
  none on merge; the version job refuses to compute a bump from no baseline and
  says so.

## The contracts

`crates/front/tests/smoke.rs` holds nine rows; `crates/front/tests/confinement.rs`
holds C-18, which reports as its own check. Each row names the decision it
enforces in its own text, per ADR-0562.

| Row  | Enforces                   | In one line                                                        |
| ---- | -------------------------- | ------------------------------------------------------------------ |
| C-01 | ADR-0507, D72              | A real login answers a token and nothing else                      |
| C-02 | ADR-0507                   | A failed login discloses nothing — status, body and headers        |
| C-03 | ADR-0507 + ADR-0521 method | An unknown username is indistinguishable from a wrong password     |
| C-04 | ADR-0511                   | A bearer token nobody issued authenticates nobody                  |
| C-06 | ADR-0492 (negative), D67   | The tool surface is exactly the declared closed set                |
| C-10 | ADR-0522 (shipped default) | A task round-trips through the whole spine                         |
| C-11 | ADR-0522 + ADR-0521 method | Another user's record reads exactly like no record                 |
| C-13 | D75, MCP 2026-07-28        | The baseline answers as the revision defines, and has no handshake |
| C-14 | ADR-0490 / ADR-0504        | The edge chains to our root, and not to the public web PKI         |
| C-18 | ADR-0562 (self)            | Nothing inside the cluster is reachable from this runner           |

**Every row is `#[ignore]`, and that is not a skip.** They dial the reference
cluster and need a credential; the estate's shared CI has neither. `smoke.yaml`
runs them with `--ignored`, and `cargo test` prints them as ignored everywhere
else, so the subset stays visible.

**Two rows compare captured responses rather than asserting a status twice.**
That is ADR-0521's method: a test asserting only "a refusal happened" passes
against the version where the two refusals differ, which is the oracle that
actually shipped.

`UNOBSERVED.md` lists what this suite does not observe, with the reason and where
each property is held instead. It is part of the deliverable, not an appendix: a
suite whose coverage claim is honest has to write down the gaps.

## Running it

```bash
cargo test                                # the pure rows: reference parsing, pair-equality, helpers
cargo test --test smoke -- --ignored      # the contracts, against the reference cluster
pytest scripts/tests/ -q                  # smoke.yaml's verdict decider and its trigger conditions
python3 scripts/audit.py gather --owner yadgarhq --out /tmp/s.json   # the auditor, read only
python3 scripts/audit.py check --snapshot /tmp/s.json
```

From a workstation the name has no DNS record and the edge is not on 443, so:

```bash
ESTATE_EDGE_RESOLVE=127.0.0.1 ESTATE_EDGE_PORT=18443 \
  cargo test --test smoke -- --ignored
```

Those two variables change WHERE the client connects and nothing about what it
trusts: the name in the URL, the SNI and the validated chain are the same either
way. There is no way to turn validation off, deliberately.

## Layout

| Path                 | What                                                                  |
| -------------------- | --------------------------------------------------------------------- |
| `crates/harness`     | One TLS trust path, byte-level capture, the MCP envelope, the run key |
| `crates/front`       | The contracts                                                         |
| `reference.toml`     | Every declared observable constant the rows assert against            |
| `ca/root.pem`        | The name-constrained root, public material, committed                 |
| `scripts/enrol.sh`   | The identity ceremony's second half                                   |
| `scripts/audit.py`   | The ADR-0561 parity auditor: pin parity and hook-set conformance      |
| `UNOBSERVED.md`      | What this suite does not observe, and why                             |
| `MIGRATION_NOTES.md` | Everything stage 1 needs that this repository cannot do to itself     |
