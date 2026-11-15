# HoloGate (Phases 1 and 2)

HoloGate is a policy layer between an AI agent and the real world. A person signs a **Task Mandate**. The agent can only get an action recorded as allowed if it fits that mandate and a 3-tier privacy and spend policy. Every step is written to a signed, hash-chained Holochain record that can be exported to support a dispute.

This is a local proof of concept. It uses fake data only. There is no Stripe, no network peers, no real money and no real personal data.

- **Phase 1** (below): the policy, the Holochain record, and the proof that the gate cannot be bypassed.
- **Phase 2**: an MCP server and blind vault, so a model works with placeholders and never sees the real values. See [mcp-server/README.md](mcp-server/README.md) and [PHASE2_REPORT.md](PHASE2_REPORT.md).

## What Phase 1 proves

An AI agent that holds a scoped delegation can only get an action recorded as "allowed" if it fits the human's signed Task Mandate and the 3-tier policy. Anything else is deterministically refused or parked for the human, and every step is on a signed, hash-chained record.

Concretely, the tests show:

- The policy is a pure, deterministic function. The same inputs always give the same tier and outcome, and a Red action is never `Allowed`.
- An `ExecutionGrant` (the only record that means "this may be executed") can be written only for an `Allowed` decision, or for a parked decision that carries a valid human countersignature. It can never be written for a `Denied` decision.
- This holds even against a coordinator zome built to cheat. The integrity zome re-runs the policy and rejects the write. It also rejects a coordinator that lies about how much has been spent, which policy is current, or whether the mandate was revoked.
- The agent's capability covers two functions. It cannot create mandates, countersign, change the policy or revoke anything.
- Requests are signed by the agent's own key. Forged, altered or re-targeted requests are rejected.
- The record is append-only, and an exported evidence bundle can be re-hashed and its signatures re-verified offline.

The example used throughout: the agent tries to buy a **$380 flight** it was never asked to buy. The decision is Red, `NeedsCountersign`, with no grant. A forced grant is rejected. A countersignature from the wrong key is rejected. The grant appears only after the human's approver key countersigns.

## What Phase 1 does not prove

- **Independent witnesses.** Everything is on one node, authored by one key. Other nodes holding and validating the record is Phase 4. Until then the record is tamper-evident, not independently witnessed.
- **Live payments.** Nothing here touches a payment system. Stripe Issuing in a sandbox is Phase 3.
- **PII masking from an LLM** is not part of Phase 1. Phase 2 adds it, and proves it with a scripted model, not a real LLM.
- **Merchant-side price proof.** Whether the merchant really showed that price (TLSNotary) is later research.

It also assumes the agent reaches the conductor only through its capability grant. An agent with a shell on the same Mac could go around that. See `docs/threat-model.md`.

## How it works

Three tiers:

| Tier | Examples | Result |
|---|---|---|
| Green | Read-only browsing, full name, $0 reservation | `Allowed` |
| Yellow | Phone, primary email, spend up to $150.00 | `Allowed` inside the mandate, otherwise `NeedsApproval` |
| Red | Home address, government ID, raw card number, spend over $150.00, non-refundable spend | `NeedsCountersign`, always |

Hard refusals (`Denied`): wrong agent key, mandate not yet valid or expired, policy version mismatch, wrong currency, spend overflow, or a non-Green field the mandate does not list.

Records on the chain, in order: `PolicyMatrix` → `TaskMandate` → `ActionRequest` (signed by the agent) → `ActionDecision` → optional `Countersign` (signed by the approver key) → `ExecutionGrant`.

The integrity zome does not take the coordinator's word for a mandate's state. For each decision it walks the chain back to the previous decision and checks that nothing was skipped: the running spend total (including spends the human countersigned), the policy matrix in force, and whether the mandate was revoked.

## Layout

```
crates/hologate_policy/                    pure Rust policy: types, classify(), evaluate()
  tests/matrix.rs                          21-case table and property tests
dnas/hologate/zomes/integrity/policy/      entry types and validate() (the enforcement)
dnas/hologate/zomes/coordinator/policy/    zome functions, evidence export
  src/bypass.rs                            TEST ONLY: a coordinator that tries to cheat
  tests/integration.rs                     the 10 scenarios plus 4 hardening tests (Sweettest)
  tests/app_interface.rs                   agent calls signed over the app WebSocket
  tests/latency.rs                         latency benchmark and growth diagnostic
dnas/hologate/workdir-bypass/              TEST ONLY: DNA bundle with the cheating coordinator
docs/decisions.md                          every deviation from the spec, with reasons
docs/threat-model.md                       what is and is not defended
docs/latency.md                            benchmark results
PHASE1_REPORT.md                           summary for Sean
PHASE2_REPORT.md                           Phase 2 summary for Sean
mcp-server/                                Phase 2: MCP server, blind vault, mock site, approval CLI
webhook/                                   empty; Phase 3
```

## Running it

Needs Nix with flakes and the Holochain binary cache (see the Holochain "Get Started" page). Everything else comes from the dev shell.

```bash
nix develop
```

Inside the shell:

```bash
npm install
```

```bash
cargo test -p hologate_policy
```

```bash
npm run test
```

```bash
npm run bench
```

```bash
npm run test:mcp
```

```bash
npm run demo
```

`npm run test` builds the zomes to WebAssembly, packs the normal and the test-only bypass DNA, then runs all Rust tests. The first run compiles the Holochain conductor and takes a while.

To see the $380 case printed step by step:

```bash
cargo test -p policy --test integration the_380_flight -- --nocapture
```

## Contributing

Work goes on a branch and reaches `main` through a pull request. After cloning, install the hook that blocks direct pushes to `main`:

```bash
sh scripts/install-hooks.sh
```

## Secrets

Phase 1 needs none. Phase 2's tests and demo generate their own and keep them in a temp directory; real use stores them in the macOS Keychain (see `mcp-server/README.md`). Test keys are generated in memory when the tests run and are never written to disk. `.env` is git-ignored; `.env.example` lists the variables later phases will need.
