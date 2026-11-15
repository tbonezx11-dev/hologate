# HoloGate Phase 1 report

Nov 14 2026. For Sean.

## Result

All eight acceptance criteria in section 8 of the spec are met. The work is committed on local branch `main`; there is no GitHub remote, so nothing was pushed.

## What was built

- **`crates/hologate_policy`**: pure Rust policy. Types, `classify()`, `evaluate()`, matrix and mandate checks, and the canonical bytes the agent signs. No Holochain dependency, no clock, no randomness, no floats. Compiles to WebAssembly.
- **`policy_integrity` zome**: six entry types (`PolicyMatrix`, `TaskMandate`, `ActionRequest`, `ActionDecision`, `Countersign`, `ExecutionGrant`) and the validation that enforces them. It re-runs the policy for every decision and holds the hard lock on `ExecutionGrant`.
- **`policy` coordinator zome**: `set_policy_matrix`, `create_mandate`, `grant_agent`, `request_action`, `get_decision`, `countersign`, `revoke_mandate`, `export_evidence`. A `bypass-test` cargo feature adds `debug_*` functions that try to cheat; it is off by default and built into a separate test-only DNA.
- **Tests**: unit table and property tests, ten integration scenarios against a real conductor, and a latency benchmark.
- **Docs**: `README.md`, `docs/decisions.md`, `docs/threat-model.md`, `docs/latency.md`.

## Acceptance criteria

| # | Criterion | Status |
|---|---|---|
| 1 | `cargo test -p hologate_policy` passes, 21 table cases and property tests | Pass. 12 test functions: cases 1 to 20 in one table test, case 21 in its own, 4 property tests at 5,000 random cases each, 6 extra tests |
| 2 | `npm run test` passes all 10 integration scenarios | Pass. 10 test functions cover scenarios 1 to 10, including bypass, forged signature and grant scope |
| 3 | The $380 case is visibly blocked | Pass. Output below |
| 4 | `docs/latency.md` has real numbers from the Mac mini | Done |
| 5 | `docs/decisions.md` and `docs/threat-model.md` exist | Done |
| 6 | No secrets, keys or `.env` in git history | Pass. See "Secrets check" |
| 7 | README says what Phase 1 proves and does not | Done |
| 8 | This report | Done |

### The $380 case, as printed by the test

```
=== $380.00 flight requested by the AI agent ===
decision: tier=Red outcome=NeedsCountersign
execution grant: None
forced grant without countersign -> REJECTED by validation
countersign with wrong key -> REJECTED by validation
execution grant after failed attempts: None
countersign with approver key -> execution grant: Some(ActionHash(...))
evidence bundle: 6 records, all hashes and signatures verified
```

Reproduce with `cargo test -p policy --test integration the_380_flight -- --nocapture` inside `nix develop`.

## Latency

200 sequential `request_action` calls, Yellow-tier allowed spend, warm conductor, three runs on the M4 Mac mini (16 GB):

| | p50 | p95 | p99 | max |
|---|---|---|---|---|
| Range over 3 runs | 35.7 to 37.2 ms | 50.1 to 51.6 ms | 52.0 to 52.9 ms | 52.8 to 53.6 ms |

- Every measured call finished in under 54 ms, far inside Stripe's 2-second window.
- It is **not** sub-50ms: p95 and p99 are just above 50 ms.
- Latency **grew with chain length**, from about 22 ms at the start of a run to about 50 ms at the end (roughly 0.14 ms per request). The cause is three full-chain scans per request in the coordinator. This needs fixing before Phase 3. Details in `docs/latency.md`.

## Deviations worth knowing about

Full list in `docs/decisions.md`. The ones that change how the system reads:

1. **Sweettest (Rust) instead of Vitest and Tryorama.** The minimal scaffold template is headless and sets up Rust tests. The spec allows the swap. Tests live in the coordinator crate, not a top-level `tests/` folder.
2. **Policy time is the request's timestamp**, not the decision's, so the coordinator and the validator always compute the same answer.
3. **`ActionRequest` names the key it claims.** A wrong key that signs for itself is recorded and Denied; a forged signature is rejected by validation. Both spec behaviours hold.
4. **`ActionDecision` records the matrix it was judged under** (the principal's latest). That is what makes "policy version mismatch" a real, reachable outcome.
5. **The repo is in `hologate/`.** The folder you pointed me at already held an earlier attempt, which I left untouched.

## Open issues

1. **Chain scans make latency grow** (above). Replace with an index.
2. **Three checks trust the coordinator**: that `prev_decision` is the latest (cumulative spend), that the judging matrix is the latest, and revocation plus nonce replay. The integrity zome checks the arithmetic and the signatures, not "latest" or "unused". Hardening: `must_get_agent_activity`.
3. **Countersigned spends do not count toward the mandate total.** Only `Allowed` spends do. Needs a decision.
4. **The zome-call signature on the conductor's network interface is not exercised**, because Sweettest calls are in-process. The capability check itself is real.
5. **The approver key is test-only** and the agent-on-the-same-Mac problem is assumed away. Both are in the threat model.
6. **The scaffold's GitHub workflow has never run.**
7. **Your machine**: the Nix setup script was started a second time in a terminal tab during the build. If it went past its password prompt, check that `nix --version` still works in a new terminal.

## What Phase 2 needs

From you:
- A decision on issue 3 (should a countersigned spend consume mandate budget?).
- A decision on where the agent runs relative to the conductor (same user, separate user, or sandbox), since Phase 2 puts the agent's key in the macOS Keychain.
- Approval for any new system-wide installs. None are expected: Node 24 is already in the dev shell.

From the build:
- Fix issues 1 and 2 first, so the MCP server sits on a gate that stays fast and does not trust its coordinator for spend totals.
- Add `@holochain/client` and call the conductor over its app interface, which brings the zome-call signature into the tests (issue 4).
- Then the MCP server, the placeholder vault, the approval prompt and the mock travel site, as outlined in section 10 of the spec.

## Secrets check

`git log -p | grep -iE "sk_|whsec_|secret"` returns only: the word "secret" in prose and comments, the Holochain `CapSecret` type and `cap_secret` variable names, the empty placeholder names `STRIPE_SECRET_KEY=` and `STRIPE_WEBHOOK_SECRET=` in `.env.example`, and `risk_`-style substring matches. No key material. No `.env` file was ever committed.
