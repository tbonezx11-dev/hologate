# Decisions and deviations from the Phase 1 spec

Every place where the build differs from `phase1-build-spec.md` (version 1), with the reason. Installed versions win over the spec, as instructed.

## Toolchain and layout

**D1. Versions as installed.** Nix 2.25.4, `hc-scaffold` 0.700.1, Holochain 0.7.1, `hdk = "=0.7.1"`, `hdi = "=0.8.1"`, Rust 1.95.0, Node 24.18.0, target `aarch64-apple-darwin`. These match the spec's pins. The `holochain-ci.cachix.org-1` key in `/etc/nix/nix.conf` was compared with the Get Started page and matches.

**D2. Headless template, so Sweettest instead of Vitest + Tryorama.** The scaffolder offered `svelte` and `headless`. `headless` is the most minimal, and its test setup is Rust Sweettest (`npm run test` runs `cargo test`), with no `tests/` Vitest project and no `@holochain/client` or Tryorama dependency. Spec 7.2 says to follow the scaffold's test setup and allows Sweettest. So:
- Integration tests are in `dnas/hologate/zomes/coordinator/policy/tests/` (Rust), not `tests/src/hologate/policy/*.test.ts`.
- The agent signs with `ed25519-dalek`, not `@noble/ed25519`.
- The latency benchmark is `tests/latency.rs` in the same crate, run with `npm run bench`.

**D3. Zome names kept from the scaffold.** The coordinator is `policy` and the integrity zome is `policy_integrity`, in directories `zomes/coordinator/policy` and `zomes/integrity/policy`. The coordinator was not renamed to `policy_coordinator`.

**D4. Repo location.** The project folder already held an earlier, unrelated attempt (not a git repo). It was left untouched. This repo is the `hologate/` subfolder with its own git history.

**D5. Bypass build is a second DNA bundle.** The `bypass-test` feature builds into `target/bypass/` and is packed as `dnas/hologate/workdir-bypass/hologate_bypass.dna`. The normal bundle never contains the `debug_*` functions (test `s03c` checks this). Besides `debug_force_grant`, the feature adds `debug_force_allowed_decision`, `debug_update_decision` and `debug_delete_record`, because the append-only scenario needs some way to attempt an update or delete.

## Policy model

**D6. Small additions to the pure crate.**
- `evaluate` takes a `Request { agent_key, kind }`.
- Fields missing from `field_tiers` use their default tier. Pinned-Red fields classify as Red even under a matrix that failed validation.
- A matrix that lists a field twice is invalid.
- `validate_mandate`, `spent_after` and `canonical_request_bytes` live in the pure crate so they are unit-tested and shared by both zomes.
- Matrix version rule: the integrity zome checks `version >= 1` (the simplification the spec allows). The coordinator additionally requires each new matrix to be exactly the previous version plus 1.

## Entries and validation

**D7. "Now" is the request's timestamp, not the decision's.** The spec says to evaluate with `at_us` = the `ActionDecision` action's own timestamp. The coordinator cannot know that timestamp before it writes the decision, so its answer and the validator's could differ at a mandate's time boundary and make the call fail. Both now use the timestamp of the `ActionRequest` action, which is already on the chain when the decision is made. Validation stays deterministic and never reads the system clock.

**D8. `ActionRequest` carries `agent_key`.** The spec's entry has `mandate, kind, nonce, agent_sig` and verifies the signature against the mandate's key. Unit case 15 ("wrong agent key: Denied") and scenario 5 ("forged signature: rejected by validation") cannot both be shown that way. So the request names the key it claims, and validation verifies the signature against that key:
- a request signed by its own claimed key that is not the mandate's key is recorded and `Denied` (case 15);
- a request claiming the mandate's key but signed by another key fails validation and is never recorded (scenario 5).
The signed bytes also cover `agent_key`.

**D9. `ActionDecision` carries `mandate` and `matrix`.** `mandate` must equal the request's mandate; it lets the coordinator follow a mandate's decisions without fetching every request. `matrix` is the policy the request was judged under: the principal's latest matrix when the request arrived. This is what makes "policy version mismatch" (case 19) reachable: once the principal sets matrix v2, a mandate signed under v1 is Denied. A mandate whose `policy_version` does not match the matrix it names cannot be created at all.

**D10. Author checks.** Validation requires a request, its mandate, the matrix, the decision, the countersign and the grant to share one author. In Phase 1 there is one author anyway; this stops another agent on a shared network from writing decisions against someone else's mandate.

**D11. Updates and deletes.** Updates are invalid for all six entry types, including `PolicyMatrix` and `TaskMandate` (the spec only required it for four). Deletes are invalid except for `TaskMandate`.

**D12. Countersign also unlocks `NeedsApproval`.** As the spec's `ExecutionGrant` row says. The same approver key is used for both; there is no separate "one tap" key in Phase 1.

## Known limits (as the spec asked to record)

**L1. Revocation and nonce replay are coordinator checks.** The integrity zome cannot prove "not deleted" or "never used before". Mandate expiry (at most 30 days) is the hard bound.

**L2. Cumulative spend trusts the coordinator to link the latest decision.** Integrity checks the arithmetic from `prev_decision` and that it belongs to the same mandate, not that it is the latest. Phase 2 hardening: `must_get_agent_activity`.

**L3. The judging matrix is chosen by the coordinator.** Integrity checks it is a valid matrix by the same author, not that it is the latest. Same hardening as L2.

**L4. Only `Allowed` spends count toward `spent_so_far`.** A Red or parked request that the human later countersigns is not added to the mandate's running total. The human approved it individually, but the mandate total does not see it. To decide in Phase 2.

**L5. Chain scans.** `request_action` scans the principal's chain for the nonce, the latest decision and the latest matrix, so its cost grows with chain length. See `latency.md`. An index would remove this.

**L6. Integration cases that differ from the unit table.**
- Case 17 (`at == expires_at` exactly) cannot be hit with a live clock. The integration test uses an already expired mandate; the exact boundary is in the unit table.
- Case 19 is shown by moving the principal to matrix v2 (see D9).
- Case 20 uses a matrix and mandate with `u64::MAX` limits so the overflow is reached on a real chain.
- Case 21 is a rejected `set_policy_matrix` call.

**L7. Sweettest calls are in-process.** See threat model A6.

**L8. Evidence format.** `export_evidence` returns a JSON string. Hashes, keys and signatures are hex. Each record includes the exact MessagePack bytes of the signed action and of the entry, so a reviewer can recompute both hashes and verify the author's signature.

**L9. Benchmark build profile.** The latency benchmark runs the conductor under the workspace's test profile (`opt-level = "z"` with debug info), not `--release`, to avoid a second full build of Holochain. The numbers in `latency.md` are for that build.

**L10. Conductor errors can contain the cap secret.** When the conductor refuses a call it echoes the secret that was presented. The tests assert on that error but do not print it. Anything that logs conductor errors in later phases must redact it.

**L11. Scaffold leftovers.** `ui/` (a logo and a stylesheet), `workdir/web-happ.yaml` and `.github/workflows/test.yaml` came from the scaffolder and are unused in Phase 1. The workflow has not been run; there is no GitHub remote.
