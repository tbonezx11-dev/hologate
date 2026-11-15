# `request_action` latency (Phase 1)

Measured Nov 14 2026 on Sean's Mac mini. Recorded, not gated.

## Machine

| | |
|---|---|
| Model | Mac mini, Apple M4, 10 cores |
| RAM | 16 GB |
| OS | macOS 27.0.1, on AC power |
| Holochain | 0.7.1 (hdk 0.7.1, hdi 0.8.1), `aarch64-apple-darwin` |
| Project disk | External APFS volume |

## Method

`dnas/hologate/zomes/coordinator/policy/tests/latency.rs`, run with `npm run bench`.

- One Sweettest conductor, one cell, in-process zome calls made as the AI agent through its capability grant.
- 20 warm-up calls discarded, then 200 sequential `request_action` calls.
- Each call is a Yellow-tier allowed spend: $1.00, allowed merchant, refundable.
- Each call writes three records (`ActionRequest`, `ActionDecision`, `ExecutionGrant`) and validates all three, including re-running the policy and verifying the agent's ed25519 signature.
- The timer covers the zome call only. The agent's own signing (about 0.025 ms) is outside it.
- The conductor is built with the workspace's test profile (`opt-level = "z"` with debug info), not a tuned release build. The WebAssembly zomes are release builds.

## Results

Three consecutive runs, milliseconds:

| Run | min | p50 | p95 | p99 | max | mean |
|---|---|---|---|---|---|---|
| 1 | 20.44 | 35.65 | 50.05 | 51.97 | 52.75 | 36.17 |
| 2 | 20.57 | 37.15 | 50.69 | 52.45 | 53.03 | 36.75 |
| 3 | 20.75 | 36.65 | 51.59 | 52.93 | 53.60 | 36.95 |

## What the numbers say

- Every one of the 600 measured calls finished in under 54 ms. That is well inside the 2-second window Stripe gives a real-time authorization webhook (the Phase 3 use).
- **This is not "sub-50ms".** The median is about 36 ms, but p95 and p99 are just over 50 ms.
- **Latency grows with the length of the chain.** In each run the first 20 measured calls had a median of about 22 ms and the last 20 about 50 to 51 ms. Over 200 calls (600 new records) that is roughly 0.14 ms added per request. The percentiles above therefore describe a chain of about 60 to 660 HoloGate records, not a fixed cost.

The growth comes from the coordinator scanning the principal's whole chain on every request: once for nonce replay, once for the latest decision, once for the latest matrix (see `decisions.md`, L5). It is a property of this Phase 1 implementation, not of Holochain.

## What this does not measure

- A long-lived chain. If the growth stays linear, calls would get slower without bound, so the scans need replacing with an index before Phase 3. That fix is not built or measured here.
- Calls over the conductor's WebSocket interface (Phase 2 and 3 will use it). That adds serialization, a zome-call signature and a local socket hop.
- Anything involving other peers. Publishing to peers happens after the call returns and is not on this path.
- Cold start. The first calls after the conductor starts were discarded as warm-up.
