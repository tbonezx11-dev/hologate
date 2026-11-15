# HoloGate threat model (Phases 1 and 2)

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
Since the hardening pass the integrity zome also walks the chain to prove the decision used the latest previous decision, the latest matrix, the right cumulative spend (including countersigned spends), and a mandate that was not revoked; and that each decision has at most one grant. Proven by tests `h01` to `h04`, which lie about each of these in turn.
Limit: one thing still rests on the coordinator. It checks that the same signed request has not been recorded before; the integrity zome cannot. A cheating coordinator could record a captured request a second time. It would be judged under the current limits, so it could repeat a purchase but not exceed the mandate. See `decisions.md` (L1).

**4. Someone forges or alters a request** (different amount, different mandate, different agent).
The agent signs canonical bytes covering the mandate hash, its key, the action and the nonce. Validation verifies the signature. Proven by `s05_forged_agent_signature_is_rejected`.

**5. Someone forges a countersignature.**
Validation verifies it against the approver key in the matrix the mandate was signed under. The agent's key and random keys are rejected. Proven in `s03_s04_s09_the_380_flight`.

**6. History is rewritten.**
Updates of every HoloGate entry are invalid. Deletes are invalid except deleting a `TaskMandate` (revocation), which stops new requests but leaves the record. Proven by `s10_append_only`. Each action is signed by the author and links to the previous action's hash, and the evidence export carries the exact signed bytes so hashes and signatures can be rechecked offline.

## Assumptions (not defended in Phase 1)

**A1. The AI agent has shell access on the same Mac.** An agent with a shell and the principal's user account could talk to the conductor's admin interface, read the conductor's key store files, or skip HoloGate and act directly. Phase 1 assumes the agent reaches the conductor only through its capability grant. Making that true is operating-system work (a separate user or sandbox for the agent, key store out of its reach) and is not built here. For the Phase 2 demo Sean has chosen to run the agent under the same macOS user, so this assumption carries forward as a known limit.

**A2. Single node, no independent witness.** All records live on one machine, authored by one key. Someone who controls that machine and the principal's key could discard the whole chain and write a different one. Nobody else holds a copy to contradict it until other peers store and validate the ops (Phase 4). Until then the record is tamper-evident to anyone holding an earlier export, not tamper-proof.

**A3. Approver key storage.** In Phase 1 the approver key is generated inside the tests and held in memory. Nothing here protects it. If the agent can read the approver key, countersigning means nothing. Later phases need a device or hardware-backed key that the agent's environment cannot reach.

**A4. Clock trust.** "Now" for the policy is the timestamp of the request action, which comes from the principal's own conductor clock. A principal with a wrong or deliberately wrong clock can make an expired mandate look live. Holochain only requires each action's timestamp to be later than the one before it. This matters for disputes: the timestamps are the author's claim, not a third party's.

**A5. Enforcement stops at the record.** HoloGate decides and records. Nothing in Phase 1 stops a payment or hides a value. The egress step that refuses to act without an `ExecutionGrant` is Phase 2 (data) and Phase 3 (card authorizations).

**A6. Test harness boundary.** Most integration tests call the conductor in-process, where the capability check is real but the zome call itself is not signed. One test (`tests/app_interface.rs`) goes over the app WebSocket with calls signed by the agent's key, and shows the conductor rejecting a wrong signature. The Node client that Phase 2 will use is not yet exercised.

## Phase 2 additions

**What Phase 2 adds to the defence.** The model is given placeholders, not values. Values are substituted only when a form is sent, only to a site on the allow list, and only if the chain holds an `ExecutionGrant` at that moment. Responses are masked before they return. Proven by `mcp-server/test/e2e.test.mjs`, which searches all MCP traffic for every vault value.

**A7. The model is a script.** The proof drives the server with fixed tool calls. A real model might try things the script does not, such as asking the site to return a value in a different format.

**A8. Masking is exact-match.** A site that echoed a value transformed (upper case, spaces removed, last four digits) would get it past the mask and into the model's context.

**A9. The site is trusted with what it is sent.** Once a granted value leaves, HoloGate has no say over it. The allow list is the control.

**A10. Same macOS user.** With a shell, the model could read the Keychain items (the agent's key, and the approver key too), open the admin port and grant itself anything, or answer the approval prompt through a pseudo-terminal. Phase 2 does not defend against this. A separate user or sandbox for the agent, and an approver key on another device, are what would.

**A11. Local keystore passphrase.** The demo conductor's keystore, which holds the key that authors the chain, is unlocked with a fixed passphrase in a script.

## Out of scope for Phase 1

Real payments, real personal data, hiding data from the model, merchant-side price proof, other peers as witnesses, denial of service, and side channels.
