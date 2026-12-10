# Review: Codex/ChatGPT handoff, evaluated against this repo

Status: **notes for the deep review, not decisions.** Nov 19 2026. No code changed.
Source: Google Doc "HoloGate — complete project handoff to Claude Code — 2026-11-19" (prepared by ChatGPT), plus the parent prototype's own docs read from disk (its `docs/` folder and `android-owner/README.md`).
Compared with: this repo at `141839d` (`main`), and the trust-architecture proposal (`docs/proposals/2026-11-19-trust-architecture.md`).
Pending: Gemini's input, then one combined review.

## What the handoff is

It describes **two separate implementations** on the Mac mini:

| | **This repo** (nested, `hologate/`, on GitHub) | **Parent prototype** (local folder, Codex) |
|---|---|---|
| Git | Private GitHub repo, tagged, PR workflow | No git repo |
| Holochain | 0.7.1 via Nix/Holonix | 0.7.1 via project-local binaries in `.tools/` |
| Policy | Pure Rust crate, full 3-tier matrix, re-run inside the integrity zome | Narrow demo policy; integrity zome checks only merchant, USD, amount cap, refundable, digest format |
| Cheating-coordinator resistance | Tested (8 bypass and hardening tests) | Not claimed. Its own docs say a malicious gate could commit misleading entries |
| Autonomy model | Signed mandate; Green and in-mandate Yellow proceed without a human | v2: **every** action starts pending and needs an owner signature |
| Owner/approver key | ed25519, macOS Keychain, same user as the agent | P-256 in Android Keystore, biometric per signature; built, **not tested on a real phone** |
| Execution | Egress inside the MCP server, grant-checked; no record of what was sent | Separate HTTP executor; durable dispatch intent; signed merchant receipts; `unknown` state; reconciliation without retry |
| Budget/replay | On chain, validated; payment one-use in memory | SQLite transaction claims nonce and reserves budget atomically; durable |
| Privacy vault | Placeholders, masking, real Claude Desktop trial | None (no PII fields) |
| Evidence | Per-decision bundle, re-hashed in a Rust test | Signed audit log, retained checkpoint catches truncation, JSON verifier with pinned keys, HTML timeline |
| Hosts tested | Claude Desktop (real model), scripted MCP client | Codex CLI (real run) |
| Tests | 14 Rust unit, 15 Rust integration, 17 Node | 37 reported (not re-run for this review) |

The two are complementary rather than overlapping: ours is stronger at the **decision** (deterministic policy enforced by validation, privacy vault); the parent is stronger at the **authority and execution boundary** (owner key off the Mac, executor holding credentials, honest execution states, receipts).

## Accuracy of the handoff about this repo

Checked against the repo and this session. Accurate on all points that matter: versions, latency numbers (including p99 52.6 ms at 1,000 calls), hardening behaviour, the replay semantics, the same-user limitation, the Claude Desktop trial superseding "scripted only", and the recommendation to use the GitHub repo as the integration base. Two small slips: the WhatsApp overview on Nov 17 was drafted in this Claude Code session, not by ChatGPT; and its "no Phase 2 build-spec document" is right, there never was one.

**New input in the handoff, attributed to Sean on Nov 19:** the local policy check has a **sub-50 ms requirement**, with DHT publication asynchronous afterwards. That is a requirement, not just a goal. Today it holds at p99 for 200-call runs (31 to 33 ms) but **not** at 1,000 calls (52.6 ms). See gap G9.

## Things the handoff gets right that change our plan

1. **"Not observed here" is not "did not happen."** Our docs mostly say this; the export and any insurer report must say it explicitly. Records should carry states: requested, denied, pending, authorized, dispatching, completed, unknown. Today we have the first four and jump straight to "sent".
2. **Authorization is not execution.** An `ExecutionGrant` proves permission, not that the site acted. Our `submit_form` reports the site's HTTP reply to the model but records nothing on chain. The parent's pattern (durable intent before egress, verified receipt after, `unknown` if the reply is lost, reconcile by reading, never by retrying) is the right one. This replaces the thinner "EgressEvent" in the trust-architecture proposal.
3. **Containment needs a separate executor, not just a separate key.** Our proposal's rule A2 ("authority keys out of the agent's reach") is necessary but not enough. Whoever holds provider credentials and performs egress must also be outside the agent's reach. In our Phase 2 the MCP server holds the vault, performs egress and holds the agent's key, and Claude Desktop launches it. That is fine for a demo; it is not a boundary.
4. **A webhook must never wait for a human.** Approval must exist before the card is used, or the authorization is declined. Our Phase 3 sketch assumed this; it should be written down as a rule.
5. **Zero price is not zero consequence.** Our classifier makes any $0 spend Green, even if non-refundable, and lets Green fields (name, loyalty ID) go to any allowed site. Recipient and purpose constraints are worth considering (overlaps issue #6).
6. **Keep identities and evidence separable from the ledger.** Sean has said the production ledger is undecided. Our canonical request bytes embed a Holochain `ActionHash`. Not urgent, but new formats should not deepen the coupling.
7. **The investor dossier corrections** in the handoff match ours almost item for item (zkTLS, court-admissible, sub-50 ms guarantee, Visa CE, interchange, three-week rollout). Two to add to our list: "integrity zomes prevent outbound HTTP" and "the connector intercepts all state-mutating calls". Both are false as stated.

## Where this repo is ahead, and the handoff agrees

- The policy is enforced by validation, re-run deterministically, and resists a cheating coordinator. The parent's integrity zome checks much less.
- Bounded mandates give autonomy for low-risk work. The parent's own docs propose the same as their next step ("start with a signature for each action, then introduce human-signed bounded mandates").
- The blind vault and masking, tested with a real model.
- Git, tags, issues and PR history.

## Gaps, combined

Numbered so the deep review can refer to them. **New** = not in our issues or the trust-architecture proposal.

| # | Gap | Source | Status in our repo |
|---|---|---|---|
| G1 | Execution states and durable dispatch intent; `unknown` outcome; reconciliation without retry | Parent | **New.** Supersedes the proposal's "EgressEvent" |
| G2 | Verified receipt from the counterparty, bound to the exact action | Parent | **New** for the mock site (Phase 3 gets this from Stripe) |
| G3 | Separate executor holding provider credentials and performing egress; agent gets a request-only credential | Parent | Partly in proposal (A2) and issue #5; **executor part is new** |
| G4 | Owner key on a phone, biometric per signature | Parent (built, untested on hardware) | Our approver key is in the same Keychain as the agent's. Proposal said "Touch ID or second device"; the phone app already exists |
| G5 | Approval binding: expiry, nonce, signed **rejection**, context (agent, policy, epoch) | Parent | **New.** Our countersign signs the request hash only: bound to the exact action, but never expires and cannot record a "no" |
| G6 | Durable one-use for payments and data grants | Parent + issue #6 | One-use is in memory. Could be enforced by validation: one dispatch per grant, like our one grant per decision |
| G7 | Concurrency: two requests at once under one mandate | Parent tests it | **New for us.** Holochain should reject the second write; untested |
| G8 | Retained checkpoints to detect truncation; standalone verifier with pinned keys and policy re-run | Both | Proposal has `hologate-verify` and anchoring; the parent's checkpoint approach is a concrete pattern to reuse |
| G9 | Sub-50 ms requirement needs a definition: which percentile, which path, what chain size, warm or cold | Handoff + Sean's Nov 19 decision | **New as a requirement.** Issue #1 currently treats it as a concern |
| G10 | Budget semantics: is the mandate total a hard ceiling, or can the owner approve above it? | Handoff | We allow the owner above it, and count it (decided Nov 14). Parent denies $380 outright. Needs an explicit statement |
| G11 | $0 non-refundable spend classified Green | Handoff | **New.** Confirm intent or change the classifier |
| G12 | Recovery, key rotation, authority epoch, lost device | Parent | **New for us.** Matrix versions rotate the approver key in effect, but there is no recovery story |
| G13 | Public entries carry action details; no low-entropy hashes of PII on a public DHT | Parent | Matters before Phase 4 peers. Our entries are public by default |
| G14 | Malformed tool calls rejected before the gate logs them | Parent | Our traffic log captures them; the chain does not |
| G15 | Operator view: one timeline per request, readable reasons, coverage labels | Parent (HTML trace) | **New for us.** Useful for the approval UX and for auditors |

## Plan adjustments (proposed, for the deep review)

1. **Integration base: this GitHub repo.** Port ideas or modules from the parent through branches and PRs. Don't copy the parent tree over it. The handoff recommends the same.
2. **Merge "Phase 2.5" with the parent's Gates 1 to 3** into one block before any payment work:
   - execution states, dispatch intent, receipts, reconciliation (G1, G2);
   - approval v2: expiry, nonce, rejection, context, and P-256 phone signatures alongside ed25519 (G4, G5); the parent's `owner_integrity` already verifies P-256 in Wasm;
   - durable one-use, validated (G6), plus a concurrency test (G7);
   - `hologate-verify` with checkpoints (G8);
   - a sub-50 ms benchmark over the real WebSocket path at several chain sizes (G9).
3. **Executor isolation (G3) as its own gate**, before real credentials. The approach is decided by Sean (native Nix stays for development; isolation is a separate deployment boundary).
4. **Write down three policy decisions** that are currently implicit (G10, G11, and per-action approval versus bounded mandates). This repo's answers stand unless Sean changes them.
5. **Phase 3 (Stripe) stays after all of the above**, as both the handoff and the parent's Gate 5 say.
6. **Phone test** (parent's next gate) needs Sean and his phone; nothing else blocks it.

## Questions for Sean

1. Is the sub-50 ms requirement p99 on a warm conductor, measured on the local decision only, or on the whole path from the MCP call? And up to what chain size?
2. Should the owner be able to approve a purchase above the mandate's total (our current behaviour), or should the total be a hard ceiling (the parent's)?
3. Keep bounded mandates (some actions proceed without you), or require your signature on every protected action at first, as the parent does?
4. Do you want to test the Android owner app on your phone soon? It is the quickest route to getting the approval key off the Mac.
5. Should the parent prototype be put under git (as an archive branch or separate private repo) so its history is not lost?
