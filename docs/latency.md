# `request_action` latency

Measured Nov 14 2026 on Sean's Mac mini, after the hardening pass. Recorded, not gated.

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
- Each call writes three records (`ActionRequest`, `ActionDecision`, `ExecutionGrant`) and validates all three. Validation re-runs the policy, verifies the agent's ed25519 signature, and walks the chain back to the previous decision.
- The timer covers the zome call only. The agent's own signing (about 0.025 ms) is outside it.
- The conductor is built with the workspace's test profile (`opt-level = "z"` with debug info), not a tuned release build. The WebAssembly zomes are release builds.

## Results

Three consecutive runs of 200 calls, milliseconds:

| Run | min | p50 | p95 | p99 | max | mean |
|---|---|---|---|---|---|---|
| 1 | 21.41 | 26.86 | 29.27 | 30.54 | 30.92 | 26.21 |
| 2 | 21.60 | 27.04 | 29.90 | 30.85 | 36.92 | 26.53 |
| 3 | 21.03 | 27.42 | 30.23 | 33.08 | 35.08 | 26.88 |

Before the hardening pass the same benchmark gave p50 about 36 ms, p95 about 51 ms and p99 about 52 ms.

Every one of the 600 measured calls finished in under 37 ms. In this benchmark that is under 50 ms at every percentile, and far inside the 2-second window Stripe gives a real-time authorization webhook. It holds for a chain of up to about 660 HoloGate records; see the next section before quoting it more widely.

## Latency still grows with chain length, and why

Within each run the first 20 measured calls had a median of about 22 ms and the last 20 about 29 ms. A longer run makes it clearer:

| Run of 1,000 calls | first 20 | last 20 | p50 | p95 | p99 | max |
|---|---|---|---|---|---|---|
| ms | 22.2 | 45.0 | 36.4 | 47.0 | 52.6 | 55.8 |

The cause was isolated with probe functions in the test-only build (`diagnose_growth` in `tests/latency.rs`):

| Zome call | Chain of a few records | After 3,000 more records |
|---|---|---|
| Does nothing | 0.60 ms | 14.64 ms |
| `agent_info` | 0.62 ms | 14.35 ms |
| One `get` by action hash | 0.72 ms | 14.50 ms |
| One `get` by entry hash | 0.71 ms | 14.39 ms |
| Walk back 8 actions | 0.84 ms | 14.67 ms |

A zome call that does nothing slows down by the same amount as every other call. So the remaining growth is not in HoloGate's code: it is a cost the Holochain 0.7.1 conductor adds to every zome call, about 0.005 ms per record on the cell's chain. HoloGate's own lookups (the last four rows minus the first) stay well under 1 ms at both chain lengths.

Reading the Holochain 0.7.1 source, the likely cause is the check for whether the cell's zomes have been initialized. It runs on every zome call (`holochain/src/conductor/cell.rs`, around line 863), its cached flag starts as false for each new call workspace (`holochain_state/src/source_chain.rs`, lines 664 and 757 to 771), and it answers by loading the author's whole chain. I have not confirmed this with a patched conductor.

What the hardening pass did fix: `request_action` used to scan the whole chain three times itself. On the 200-call benchmark that part of the growth is gone (the last 20 calls went from about 50 ms to about 29 ms).

## What this means for Phase 3

- At 3 records per request, each request adds roughly 0.015 ms to every later call. If that stays linear, a chain would need on the order of 100,000 requests before a call approached 2 seconds. That is an extrapolation from 1,000 calls, not a measurement.
- Options, none built: start a fresh cell per period (per month or per card), report the per-call chain read upstream, or re-measure on a newer Holochain.

## What this does not measure

- Calls over the conductor's WebSocket interface. The signed-call path is tested for correctness (`tests/app_interface.rs`) but not timed.
- A release build of the conductor.
- Anything involving other peers. Publishing to peers happens after the call returns and is not on this path.
- Cold start. The first calls after the conductor starts were discarded as warm-up.
