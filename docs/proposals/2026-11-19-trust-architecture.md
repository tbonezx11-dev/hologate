# Proposal: HoloGate as a trust architecture for agents

Status: **proposal, not approved.** Nov 19 2026. No code has changed.
Input: [`docs/inputs/2026-11-19-nadella-trust-architecture.md`](../inputs/2026-11-19-nadella-trust-architecture.md) (Satya Nadella, NYT DealBook, Nov 19 2026, from a pendant transcript of the video, so wording may be off).
Evaluated against: the Phase 1 build spec (v1, Nov 15), the investor dossier ("HoloGate: Verifiable Agentic Trust & Execution Layer"), and what is built as of `v0.2.0` plus the Claude Desktop trial. **No document called "plan v2" was found** on the Mac mini; if it exists elsewhere, this needs checking against it.

## Summary

Nadella's framing fits HoloGate closely, and the strongest overlap is his phrase **"separate the authority from intelligence."** That is already how HoloGate is built, and it should become the stated first principle.

The fit is weaker than "Holochain is the trust layer" suggests, in four ways:

1. **"All of it has to be logged."** HoloGate logs what the agent asks for and what was decided. It does not yet log what was actually sent where, or the attempts it refused before they reached the chain.
2. **"Tamper-proof."** On one node the record is tamper-evident, not tamper-proof. Whoever controls the machine can discard the chain and write another.
3. **"Inspectable by other models and non-LLM models."** Records are checkable one bundle at a time, but there is no standalone checker and no way to prove nothing was left out.
4. **Authority is not yet separated on this Mac.** In the Phase 2 setup, an agent with a shell could read the approver key.

None of these is large. Most of the work is a short "Phase 2.5" before any real money in Phase 3.

## 1. Each point, mapped

| Nadella | HoloGate today | Verdict |
|---|---|---|
| Alignment can't be assumed or debugged | HoloGate does not rely on the model behaving. The outer gate is deterministic and holds whatever the model intends. | **Covered** (premise) |
| "Let's have a trust architecture" | That is the product. | **Covered** (positioning) |
| "All of it has to be logged" | On chain: matrix, mandate, every signed request, every decision (including refusals), countersign, grant. **Not on chain:** what `submit_form` sent and to where; which URL `browse` read; refused egress (wrong site, ungranted or made-up placeholder); requests the coordinator refuses before committing (replay, revoked mandate); forged requests that fail validation; the model's stated reason (local audit log only). The MCP traffic log and audit log are plain local files. | **Partial** |
| "Tamper-proof" | Signed, hash-chained, append-only (updates and deletes refused by validation). Single node, so tamper-evident only. Timestamps are the author's own clock. | **Partial.** Fixed by witnesses (Phase 4) or, sooner, by anchoring the chain head with an outside party |
| "Fully inspectable by other models and by non-LLM models" | Validation is a non-LLM re-check of every decision at write time. `export_evidence` gives one decision's records with exact bytes, re-hashed and signature-checked in a Rust test. No standalone verifier; no whole-chain or per-period export; no proof of completeness. | **Partial** |
| A causal-reasoning model reading all chains of thought, to detect hiding | HoloGate never sees the model's reasoning, only its tool calls. Nothing analyses behaviour across calls. | **Missing**; mostly **out of scope** (see section 3) |
| "Separate the authority from intelligence" | The model holds a key that can sign requests and a capability for two functions. Deciding is a pure Rust function. Approval needs a separate key. The integrity zome enforces this against a cheating coordinator. The model never holds personal values or a payment instrument. | **Covered in design.** Two gaps in practice (section 2) |
| Enterprise liability: "this thing could just hack you" | Blast radius is bounded by the mandate: limits, merchants, fields, expiry of at most 30 days, revocation. | **Partial.** No organisation-level policy over individual mandates |
| Liability sits with the deployer; Microsoft building audit and policy (Agent 365 plus a security product; the transcript's name for it is unclear) | Same problem space. HoloGate differs in being held by the user or enterprise, not a platform vendor; working across model vendors through MCP; and producing records a third party can check without trusting HoloGate. | **Positioning** (competitor and validation) |
| "The insurer will say: give me the logs" | Evidence export exists per decision. Nothing an underwriter could use per period. | **Missing** (section 4) |

## 2. "Separate authority from intelligence" as the core principle

**Recommendation: adopt it as Principle 1, and define it tightly enough to test.**

> The model can only propose. A deterministic, non-LLM policy engine decides. Only a human-held key can widen what is allowed. Every proposal and decision is recorded.

What that means, as rules we can check the code against:

- **A1. No LLM in the decision path.** Never use a model to decide, classify for a decision, or approve. (The pull to "let a model work out the merchant category" will come; this rule says no.)
- **A2. Authority keys are out of the agent's reach.** The approver key, the principal's client key and the conductor's admin port must not be reachable from the environment the agent runs in. **Violated today** on this Mac (threat model A10): same macOS user, both Keychain items readable, admin port open locally. Acceptable for a fake-data demo; not for real money.
- **A3. Decisions rest on facts the model does not supply.** This is the gap the principle exposes. Today the model's own `request_spend` call supplies the amount, merchant, merchant category and *whether the purchase is refundable*. A model could call a non-refundable fare refundable and get Yellow instead of Red. In Phase 3, card authorizations supply amount, merchant and category from the card network; refundability has no independent source until merchant-side proof (later research). Any mismatch between what the model claimed and what the network reports should be recorded as an incident.
- **A4. The human approves facts, not the model's story.** Already true: the approval prompt shows the recorded request, not the model's reason.
- **A5. Fail closed.** Already true: no conductor or no grant means nothing is sent.

## 3. Should the log be checkable by an independent checker?

**Yes, in two kinds, at different times.**

**A deterministic, non-LLM verifier: now (Phase 2.5).** A small standalone program (`hologate-verify`) that takes an export and, without a conductor and without trusting HoloGate:

- recomputes every action and entry hash from the exported bytes and checks every author signature;
- checks the chain links and sequence numbers have no gaps;
- re-runs `evaluate()` from the same `hologate_policy` crate for every decision;
- checks every grant against its decision and countersign, and the running spend;
- reports pass or fail per check.

Most of this exists already in tests; the pure policy crate was built to be reused this way. This is the direct answer to "inspectable by non-LLM models," and the insurer case depends on it. It is not Phase 1 (done and tagged); it belongs before Phase 3.

**A second model as reviewer: later (Phase 4), advisory only.** A model that reads the chain and the local MCP transcript and flags patterns: probing limits, retrying after a refusal, trying other sites, placeholders it was never given. Its output is recorded like anything else, and it never decides (rule A1). Most of the useful signals can be caught first with plain rules over the action stream (Phase 3).

**Reading chains of thought: not a HoloGate goal.** Commercial models don't expose them reliably, and Nadella's own point is that models may hide their intent there. HoloGate's answer is that the boundary holds regardless of what the model thinks. It can record the reason the model gives, which is useful evidence, but it should never depend on it.

## 4. What an insurer or auditor would need

Two different exports.

**A. Claim bundle (one incident: a dispute, a chargeback, an insurance claim)**

| Item | Today |
|---|---|
| Mandate and the policy matrix in force, signed by the principal | Yes |
| The request, signed by the agent's own key | Yes |
| The decision, re-checkable with the published policy code | Yes (re-check needs the verifier) |
| Human countersignature, if any | Yes |
| Execution grant | Yes |
| What was actually sent, to which site, when (field classes and salted hashes, not values) | **No**: egress is not on chain |
| The outside party's record: card authorization ID, merchant, amount | **No**: Phase 3 |
| Proof the mandate's decision history is complete (every decision since the mandate, linked) | **Partial**: links exist, export does not include them |
| Time from somewhere other than the principal's own clock | **No** |
| Verifier result | **No** |

**B. Underwriting report (one policyholder, one period)**

- Agents deployed, mandates issued, their limits and durations, policy changes.
- Requests by tier and outcome; how often agents asked for things outside their mandate; human approval rate and time to approve.
- Spend: allowed automatically, countersigned, refused.
- Incidents: refused egress, forged or replayed requests, mismatches between what the agent claimed and what the card network reported.
- The chain head at the start and end of the period, anchored externally, plus the verifier result, so the insurer knows nothing was dropped.
- No personal values anywhere: field classes only, with salted hashes so the policyholder can later prove a specific value if a claim needs it.

**Does this fit "built to support disputes"?** That wording is honest today and should stay as it is for now. Insurance and audit need three things disputes don't: proof nothing was left out, time not taken from the policyholder's own clock, and period-level summaries. Once the verifier, whole-chain export and external anchoring exist, the claim can become: *"a tamper-evident record that anyone can check without trusting HoloGate, built to support disputes, audits and insurance claims."*

## 5. Proposed changes, by phase

### Now: positioning and docs (no code)

1. **State the principles** in a new `docs/principles.md`: authority separated from intelligence (rules A1 to A5), fail closed, record every request and every refused attempt, checkable without trusting HoloGate, no personal values in any log or export.
2. **One-line positioning:** *"HoloGate separates authority from intelligence for AI agents: the model proposes, a deterministic policy decides, a human key approves, and every step is recorded where anyone can check it."*
3. **Say "tamper-evident," not "tamper-proof,"** until witnesses (Phase 4) or external anchoring (Phase 3) exist.
4. **Correct the investor dossier's overstatements** before it is shown again:
   - "immutable, court- and chargeback-admissible proof chain": nothing has been tested against a court or network rule; say "built to support disputes."
   - "mathematically enforces" and "mathematically rejected": say "enforced by deterministic validation."
   - "under 50 milliseconds": measured locally, p50 about 27 ms, p99 about 31 to 33 ms over 200 calls, but p99 52.6 ms over 1,000 calls (`docs/latency.md`); say "tens of milliseconds, locally."
   - "fails Visa and Mastercard standards", "Visa CE 3.0 export", "zkTLS DOM hash", "hardware-backed root key", "biometric countersign": none are built.
   - The Phase 1 to 4 day counts.
5. **Add insurers and auditors as a buyer** in the commercial model: per-policyholder evidence reports, with insurers as a possible channel. The idea is new and untested.
6. **Name Microsoft's effort as both validation and competition.** Differentiate on being user- or enterprise-held, cross-vendor, and checkable by third parties. Don't quote Nadella publicly until the wording is checked against the video; the source is a pendant transcript.
7. **Threat model:** add "the model tries to evade or hide its intent" (answer: the boundary does not depend on intent; behavioural rules flag probing) and "the log omits events" (answer: completeness proof and external anchoring).

### Phase 2.5: before any real money

1. **Record egress on chain**: a new `EgressEvent` entry for every `submit_form` and `browse`, sent or refused: decisions used, destination site, field classes, a salted hash of the body, outcome and reason.
2. **Record refused attempts** that leave no trace now (replay, revoked mandate, forged signature, unknown placeholder) as `Incident` entries.
3. **Whole-chain and per-period export**, with sequence numbers and head hashes, so completeness can be checked.
4. **`hologate-verify`**, the standalone non-LLM checker from section 3.
5. **Record the model's stated reason** with each request, masked for personal values, as evidence only. This changes the signed request format.

### Phase 3: Stripe sandbox (as planned, plus)

1. **Decide on the card network's facts, not the model's** (rule A3). Record a mismatch between the agent's claim and the authorization as an incident.
2. **Fix rule A2 before claiming it:** the approver key out of the agent's reach, at minimum behind a Touch ID prompt or on a second device, with the agent under a separate macOS user.
3. **Anchor the chain head externally** at intervals (for example a public timestamping service) as an interim to Phase 4 witnesses.
4. **Behavioural rules, no LLM:** repeated refusals or probing within a mandate pause it until the human looks.
5. **Claim bundle v2:** egress record, card authorization ID, completeness proof, independent time, verifier result.
6. **Underwriting report v0.**

### Phase 4 and later

1. Witness peers (as planned): this is what makes "tamper-proof" defensible.
2. A second model as an advisory reviewer, recorded, never deciding.
3. Organisation-level policy above individual mandates, if enterprise customers need it.

## Open questions for Sean

1. Is there a "plan v2" document? If so, where.
2. Should Phase 2.5 happen before Phase 3, or be folded into it?
3. Do you want insurers in the investor story now, or kept as an internal hypothesis until someone in insurance has been asked?
4. Should the dossier be corrected now, or rewritten later around the new principle?
