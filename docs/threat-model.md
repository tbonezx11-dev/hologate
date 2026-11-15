# HoloGate Phase 1 threat model

One page. It says what Phase 1 defends against, what it assumes, and what it leaves open.

## What is being protected

The rule "an action is executable only if an `ExecutionGrant` for it is on the principal's chain", and the truthfulness of the record that explains each grant or refusal.

## Actors and keys

| Actor | Key | Can do in Phase 1 |
|---|---|---|
| Principal (the human) | Conductor agent key; authors every chain action | Set the matrix, create and revoke mandates, grant the agent, countersign, export evidence |
| AI agent | Its own ed25519 key; named in the mandate and in the cap grant | Call `request_action` and `get_decision` only, and sign its own requests |
| Approver | Separate ed25519 key, named in the matrix | Countersign Red and parked Yellow requests |

## Threats and how Phase 1 answers them

**1. The AI agent asks for something outside its mandate** (the $380 hallucinated flight).
The policy is a pure function. Red is never `Allowed`. The request is recorded with a `NeedsCountersign` decision and no grant. Proven by unit cases 11 to 13 and integration test `s03_s04_s09_the_380_flight`.

**2. The AI agent calls functions it was not given** (widen its mandate, countersign its own request, replace the matrix).
Its capability grant is assigned to its key and lists two functions. The conductor refuses everything else before any zome code runs. Proven by `s06_grant_scope`. The secret alone is useless to another key, and the key alone is useless without the secret.

**3. A compromised or buggy coordinator zome** writes a grant for a refused request, or writes a false "Allowed" decision.
The integrity zome re-runs the policy for every `ActionDecision` and checks every `ExecutionGrant` against its decision and countersign. An invalid record fails validation and never lands on the chain. Proven by the bypass tests, which use a coordinator built to cheat (`debug_force_grant`, `debug_force_allowed_decision`).
Limit: the coordinator is still trusted for three things the integrity zome does not check: that `prev_decision` is the latest decision for the mandate (cumulative spend), that the decision was judged under the principal's latest matrix, and that the mandate is not revoked and the nonce is fresh. A malicious coordinator could under-count spend, use an older matrix, or accept a replay. It still could not exceed per-transaction limits, turn Red into Allowed, or act after the mandate expires. See `decisions.md` (D7 to D9).

**4. Someone forges or alters a request** (different amount, different mandate, different agent).
The agent signs canonical bytes covering the mandate hash, its key, the action and the nonce. Validation verifies the signature. Proven by `s05_forged_agent_signature_is_rejected`.

**5. Someone forges a countersignature.**
Validation verifies it against the approver key in the matrix the mandate was signed under. The agent's key and random keys are rejected. Proven in `s03_s04_s09_the_380_flight`.

**6. History is rewritten.**
Updates of every HoloGate entry are invalid. Deletes are invalid except deleting a `TaskMandate` (revocation), which stops new requests but leaves the record. Proven by `s10_append_only`. Each action is signed by the author and links to the previous action's hash, and the evidence export carries the exact signed bytes so hashes and signatures can be rechecked offline.

## Assumptions (not defended in Phase 1)

**A1. The AI agent has shell access on the same Mac.** An agent with a shell and the principal's user account could talk to the conductor's admin interface, read the conductor's key store files, or skip HoloGate and act directly. Phase 1 assumes the agent reaches the conductor only through its capability grant. Making that true is operating-system work (a separate user or sandbox for the agent, key store out of its reach) and is not built here.

**A2. Single node, no independent witness.** All records live on one machine, authored by one key. Someone who controls that machine and the principal's key could discard the whole chain and write a different one. Nobody else holds a copy to contradict it until other peers store and validate the ops (Phase 4). Until then the record is tamper-evident to anyone holding an earlier export, not tamper-proof.

**A3. Approver key storage.** In Phase 1 the approver key is generated inside the tests and held in memory. Nothing here protects it. If the agent can read the approver key, countersigning means nothing. Later phases need a device or hardware-backed key that the agent's environment cannot reach.

**A4. Clock trust.** "Now" for the policy is the timestamp of the request action, which comes from the principal's own conductor clock. A principal with a wrong or deliberately wrong clock can make an expired mandate look live. Holochain only requires each action's timestamp to be later than the one before it. This matters for disputes: the timestamps are the author's claim, not a third party's.

**A5. Enforcement stops at the record.** HoloGate decides and records. Nothing in Phase 1 stops a payment or hides a value. The egress step that refuses to act without an `ExecutionGrant` is Phase 2 (data) and Phase 3 (card authorizations).

**A6. Test harness boundary.** The integration tests call the conductor in-process. The capability check (caller key, secret, function list) is the real one, but the signature that the conductor's network interface requires on each zome call is not exercised. That interface is first used in Phase 2.

## Out of scope for Phase 1

Real payments, real personal data, hiding data from the model, merchant-side price proof, other peers as witnesses, denial of service, and side channels.
