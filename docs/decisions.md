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

**D9. `ActionDecision` carries `mandate` and `matrix`.** `mandate` must equal the request's mandate; it lets a mandate's decisions be followed without fetching every request. `matrix` is the policy the request was judged under: the principal's latest matrix when the request arrived (enforced by validation since the hardening pass, H1). This is what makes "policy version mismatch" (case 19) reachable: once the principal sets matrix v2, a mandate signed under v1 is Denied. A mandate whose `policy_version` does not match the matrix it names cannot be created at all.

**D10. Author checks.** Validation requires a request, its mandate, the matrix, the decision, the countersign and the grant to share one author. In Phase 1 there is one author anyway; this stops another agent on a shared network from writing decisions against someone else's mandate.

**D11. Updates and deletes.** Updates are invalid for all six entry types, including `PolicyMatrix` and `TaskMandate` (the spec only required it for four). Deletes are invalid except for `TaskMandate`.

**D12. Countersign also unlocks `NeedsApproval`.** As the spec's `ExecutionGrant` row says. The same approver key is used for both; there is no separate "one tap" key in Phase 1.

## Hardening pass (after Phase 1, before Phase 2)

Sean approved three recommendations on Nov 14 2026: countersigned spends count toward the mandate total; the agent runs under the same macOS user for the Phase 2 demo (recorded as a known limit); the approval prompt starts as a CLI.

**H1. The integrity zome now proves "latest".** When validating an `ActionDecision` it walks the author's chain (`must_get_agent_activity`) from the decision back to the previous decision under the same mandate, or to the mandate's creation if there is none. Inside that slice:
- another decision for the same mandate makes `prev_decision` stale: invalid;
- a deletion of the mandate means it was revoked: invalid;
- a newer `PolicyMatrix` must be the one the decision was judged under;
- every countersigned `ExecutionGrant` under the mandate adds its spend to `spent_so_far`.
The request must also come after the previous decision, so each request is decided once.
A cheating coordinator can no longer under-count spend, use an old matrix, decide after revocation, or re-decide a request. Tests `h01` to `h03`.

**H2. A mandate must be signed under the latest matrix.** Validation walks from the mandate back to the matrix it names and rejects it if a newer matrix lies between.

**H3. Countersigned spends count toward the total.** `spent_so_far` is now "Allowed spends plus countersigned spends". An approved $380 flight under a $200 mandate leaves the mandate used up. A request that is only parked costs nothing until it is approved. Test `h03`.

**H4. One execution grant per decision, enforced by validation.** A grant is invalid if an earlier grant for the same decision exists. An `Allowed` decision's grant must carry no countersign. Test `h04`.

**H5. No full-chain scans on the request path.** `request_action` finds the mandate's state by walking back a few actions from the chain head (widening only if needed), and everything else by hash. See `latency.md`.

**H6. Function inputs changed.** `countersign`, `get_decision` and `export_evidence` take the **decision** hash (returned by `request_action`), not the request hash. Looking up a decision from a request needed a chain scan. The approver still signs the request's hash.

**H7. One link type.** `DecisionToGrant` links a countersigned decision to its grant, so `get_decision` can find it without a scan. It is an index only. Validation requires it to point from a decision to a grant for that same decision, and it cannot be deleted. An `Allowed` decision's grant is found by its entry hash instead, since its content is fully determined.

**H8. Replay detection changed meaning.** The coordinator now refuses a request whose exact signed content is already on the chain (looked up by entry hash). The spec said "same nonce twice: second refused". The identical request sent twice is still refused. A new, freshly signed request that reuses an old nonce is now accepted; it carries the agent's own new signature, so it is not a replay.

**H9. Signed calls over the app WebSocket are tested.** `tests/app_interface.rs` sends zome calls over the conductor's app interface, signed with the agent's own ed25519 key. A call signed by the wrong key fails authentication; a different key holding the stolen secret is unauthorized; the agent calling a principal function is unauthorized. This uses Rust and the conductor's own types, not `@holochain/client`; the Node client arrives with the MCP server in Phase 2.

**H10. Revoked mandates stay readable.** Lookups use `get_details`, so evidence can still be exported for a request under a mandate that was later revoked.

## Phase 2: MCP server and blind vault

**P1. Packages as installed.** `@modelcontextprotocol/server` 2.4.0 and `@modelcontextprotocol/client` 2.4.0 (the v2 SDK, served with `serveStdio`), `@holochain/client` 0.21.1, `zod` 4.6.7, Node 24.18.0. Plain ES modules, no build step.

**P2. Five tools, not three.** The spec lists `request_field`, `request_spend` and `get_status`. The egress step needs a tool of its own, so there is also `submit_form`, and `browse` for read-only pages. `get_status` takes the `request_id` the other tools return, which is the decision's hash.

**P3. `reason` is not on the chain.** `request_field` and `request_spend` take a reason, as the spec says. It goes to the server's local audit log only. The signed `ActionRequest` has no reason field, and the approval prompt shows what was recorded, not what the model says about it.

**P4. Authority is capability grants, not a provenance check.** Phase 1's coordinator refused principal functions unless the caller was the cell's own agent key. A real client cannot sign as that key: it signs with its own key and holds a capability. So that check is removed. The AI agent's grant lists `request_action` and `get_decision` only; the human's tools get a grant for everything through the conductor's admin interface. Whoever can reach the admin interface is the principal.

**P5. New zome function `pending_decisions(lookback)`.** The approval prompt needs to find what is waiting. It walks back a bounded number of actions from the chain head.

**P6. The MCP server has no admin access.** It connects with an app-interface token issued during setup, and its capability secret. The token lets it open the interface and grants no functions by itself. Tokens do not survive a conductor restart, so the conductor's start script issues fresh ones and stores them.

**P7. One signer per identity.** `@holochain/client` keeps signing credentials in a process-wide map, one per cell. HoloGate has three identities and must not mix them, so `src/holochain.mjs` signs each call with the identity it is handed and the connection refuses unsigned calls.

**P8. Credentials.** Real use: two items in the macOS login Keychain, read and written with `/usr/bin/security` (the value is passed on stdin, not on the command line). Tests and the demo: `0600` files in a temp directory, deleted afterwards. **The Keychain code path has not been run**, because writing to your Keychain is a change outside the project that is yours to make.

**P9. Payment is a mock token.** `{{spend:...}}` is replaced at egress with a token that states exactly what was granted: decision, amount, currency, merchant. The mock site refuses it if the amount or merchant does not match the flight. This stands in for the card authorization that Phase 3 will check for real. A payment placeholder works once; "used" is remembered in the server's memory only.

**P10. Masking is exact-match.** Everything returned toward the model, including the mandate text, has vault values replaced with `[hidden:field]`. It matches each value as stored (and its JSON-escaped form). A site that returned a value reformatted, split, or partly redacted would not be caught.

**P11. Conductor.** `hc sandbox` with the in-memory network (no peers) and an in-process keystore. The sandbox keystore's passphrase is a fixed throwaway string in the launcher script. That is acceptable for a local demo with fake data and is not how a real deployment should hold the principal's key.

**P12. The proof uses a scripted model.** `scripts/scenario.mjs` drives the real MCP server over stdio with a real MCP client, but the "model" is a fixed script. No LLM was run against it. The MCP Inspector and Claude Desktop steps from the spec are written up in `mcp-server/README.md` and have not been done.

**P13. Traffic log.** `mcp-traffic.jsonl` is captured inside the server at the transport, so it contains every JSON-RPC message in both directions, including the initialize exchange. The first demo run caught a real leak this way: the mandate text named the passenger and was sent to the model in the server's instructions. It is now masked, and the demo keeps the name in the mandate to prove it.

## Known limits

**L1. Replay protection is still a coordinator check.** The integrity zome cannot prove "this signed request was never recorded before". A cheating coordinator could record the same signed request again as a new request; it would be decided under the current state and limits, so it cannot exceed the mandate, but it could repeat a purchase the agent asked for once. Mandate expiry (at most 30 days) and the mandate total are the hard bounds. Revocation, by contrast, is now enforced by validation (H1).

**L2. Countersigning after revocation is allowed.** A request parked before the mandate was revoked can still be countersigned and granted afterwards. The human is approving that one action explicitly.

**L3. Validation cost of a late countersign.** Checking "one grant per decision" walks the chain from the grant back to its decision and reads every execution grant in between. For a decision approved long after it was parked that is one read per request made in the meantime.

**L4. Per-call cost in the conductor grows with chain length.** Not HoloGate code. See `latency.md`.

**L5. Agent and conductor share a macOS user in the Phase 2 demo.** Sean's decision for now. See threat model A1. In practice this means a model with shell access could read both Keychain items, reach the admin port, or run the approval prompt in a pseudo-terminal (the test suite does exactly that).

**L5b. A data grant is not bound to a destination or a use count.** Once a field request is granted, its placeholder can be used in any form to any allowed site, as often as the model likes, until the server restarts. The allowed sites are fixed at setup. Payment placeholders are single-use, but only in the server's memory.

**L6. Integration cases that differ from the unit table.**
- Case 17 (`at == expires_at` exactly) cannot be hit with a live clock. The integration test uses an already expired mandate; the exact boundary is in the unit table.
- Case 19 is shown by moving the principal to matrix v2 (see D9).
- Case 20 uses a matrix and mandate with `u64::MAX` limits so the overflow is reached on a real chain.
- Case 21 is a rejected `set_policy_matrix` call.

**L7. Most integration tests call the conductor in-process.** Only `tests/app_interface.rs` goes over the WebSocket.

**L8. Evidence format.** `export_evidence` returns a JSON string. Hashes, keys and signatures are hex. Each record includes the exact MessagePack bytes of the signed action and of the entry, so a reviewer can recompute both hashes and verify the author's signature.

**L9. Benchmark build profile.** The latency benchmark runs the conductor under the workspace's test profile (`opt-level = "z"` with debug info), not `--release`, to avoid a second full build of Holochain.

**L10. Conductor errors can contain the cap secret.** When the conductor refuses a call it echoes the secret that was presented. The tests assert on that error but do not print it. Anything that logs conductor errors in later phases must redact it.

**L11. Scaffold leftovers.** `ui/` (a logo and a stylesheet), `workdir/web-happ.yaml` and `.github/workflows/test.yaml` came from the scaffolder and are unused. The workflow has not been run; there is no GitHub remote.

**L12. The bypass build also holds diagnostic probes.** `debug_noop`, `debug_get_action`, `debug_get_entry`, `debug_agent_info` and `debug_activity` exist only to measure the conductor for `latency.md`.
