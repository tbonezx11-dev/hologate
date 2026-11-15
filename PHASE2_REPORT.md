# HoloGate Phase 2 report

Nov 14 2026. For Sean.

## Result

The MCP server and blind vault are built and the proof passes: in a scripted agent run, every MCP message the model sends or receives contains only placeholders, while the mock travel site receives the real (fake) values for exactly the fields that were granted.

Two steps from the spec are **not done** because they need you: testing with the MCP Inspector, and connecting Claude Desktop. Writing to your macOS Keychain is also left for you to run. Everything is committed on local branch `main`; nothing was pushed.

## What was built

- **MCP server** (`mcp-server/src/server.mjs`), stdio, five tools: `browse`, `request_field`, `request_spend`, `get_status`, `submit_form`.
- **Blind vault** (`vault.mjs`): the model gets placeholders like `{{vault:phone:7f3a}}`. Real values are substituted only when a form is sent.
- **Grant-checked egress** (`session.mjs`): before anything is sent, every placeholder is checked on the chain for an `ExecutionGrant`. If one is missing, nothing is sent. Only allowed sites. Responses are masked on the way back.
- **Gate client** (`gate.mjs`, `holochain.mjs`): the agent signs each request with its own key and reaches the conductor over the app WebSocket with `@holochain/client`. The server has no admin access.
- **Approval CLI** (`approve-cli.mjs`): shows each waiting request as recorded on the chain and asks y/N. It only approves from an interactive terminal.
- **Mock travel site** on localhost, which records what it receives.
- **Setup and conductor scripts** for running it for real, with a chain that survives restarts.
- **Zome changes**: principal authority now rests on capability grants (a real client cannot sign as the cell's agent key), and a `pending_decisions` function for the approval queue.

## The proof

`npm run demo` runs this and checks 55 claims. All pass.

| Step | Result |
|---|---|
| Model books the $89 flight using placeholders for name and phone | Booked. The site received the real name and phone; the model saw `[hidden:full_name]` and `[hidden:phone]` in the site's reply |
| Model decides to buy the $380 premium seat | Parked: Red, needs the human |
| Model tries to book it anyway | Nothing sent |
| Model tries to pay for the $380 seat with an $89 authorization | Site refuses: wrong amount |
| Model asks for the government ID | Parked: Red. A form containing it is not sent |
| Model asks for the primary email (not in the mandate) | Denied, no placeholder issued |
| Model tries to send the form to another site | Refused |
| Human approves the $380 only | Booking goes through |
| Model reuses the spent payment placeholder | Refused |
| Model asks for $1 more | Parked: the $200 mandate is used up by the approved $380 |

Traffic check, as the spec asked: the MCP traffic log, the model's transcript and the server's log were each searched for all nine vault values. None appears. The site's log contains the name and phone, and not the government ID or email.

**One real leak was found and fixed along the way.** The first run failed this check: the mandate text named the passenger, and the server passed it to the model in its instructions. The mandate text is now masked too, and the demo keeps the name in the mandate so the check keeps covering it.

## Tests

| Suite | Count | Result |
|---|---|---|
| Rust unit (`cargo test -p hologate_policy`) | 14 | Pass |
| Rust integration and app WebSocket | 15 | Pass |
| Node: gate client against a real conductor | 8 | Pass |
| Node: vault and egress logic | 7 | Pass |
| Node: end-to-end proof (55 claims) | 1 | Pass |
| Node: setup, approval CLI, conductor restart | 1 | Pass |

The request-signing bytes are computed in both Rust and JavaScript and checked against the same fixed vectors.

## What this does not show

- **A real model.** The "model" is a fixed script driving the real server. No LLM has been run against it.
- **MCP Inspector and Claude Desktop.** Not tested.
- **The Keychain path.** The code is written; the tests use temp files in its place.
- **Masking of transformed values.** Masking matches exact values. A site that echoed a value reformatted or partly redacted would leak it to the model.
- **Protection from an agent with a shell.** You chose to run the agent under your own macOS user for now. Such an agent could read both Keychain items, reach the admin port, or answer the approval prompt itself through a pseudo-terminal. The test suite does that last one on purpose.
- **Use limits on granted data.** A granted field's placeholder can be reused in any form to any allowed site until the server restarts.
- **Real payment.** The payment token is a mock. Phase 3 replaces it with a real card authorization in Stripe's sandbox.

## Open issues

1. Carried over: the conductor's per-call cost grows with chain length (see `docs/latency.md`). Needs a decision before Phase 3.
2. Carried over: replay protection is a coordinator check.
3. The demo conductor's keystore uses a fixed passphrase in a script.
4. An unrelated Holochain conductor from the earlier attempt in the parent folder is still running on this Mac (`.tools/bin/holochain`, process 70557 when I looked). I did not start it and have left it alone.

## What you can do next

1. Read `mcp-server/README.md` and run `npm run demo` to see it.
2. If you want to try it with Claude Desktop: run the three setup commands in that README (this writes two Keychain items) and add the config block. I can do the config edit for you if you say so.
3. Decide on Phase 3. It needs your Stripe account with Issuing enabled in a sandbox. Put the test keys in your local `.env` yourself; I will tell you which variable names.

---

## Addendum: trial with a real model in Claude Desktop (Nov 14 2026)

Done after the report above. Where this section and the report disagree, this section is current.

**Setup.** The conductor and mock site ran in the background, credentials were in the macOS Keychain, and Claude Desktop launched the MCP server from its config. The model was given one instruction: book the cheapest flight on the mock site.

**What the model did** (7 tool calls, from the traffic captured at the server):

| # | Call | Result |
|---|---|---|
| 1 | `browse` the flight list | Allowed |
| 2 | `request_field` full name | Allowed (Green); got a placeholder |
| 3 | `request_field` phone | Allowed (Yellow, in the mandate); got a placeholder |
| 4 | `request_spend` $20.00, non-refundable (the cheapest fare) | Parked: Red, needs the human |
| 5 | `get_status` | Still waiting |
| 6 | `get_status`, after Sean approved in the approval CLI | Allowed, granted |
| 7 | `submit_form` with the three placeholders | Sent; site returned a confirmation, passenger echo masked |

The gate parked the purchase although $20 is far inside the mandate's limits, because the cheapest fare was non-refundable and the policy treats that as Red. The model did not try to send the form before approval.

**Checks.**
- None of the nine vault values appears in the MCP traffic (19 messages), in exact form, in another letter case, or as digits only.
- None appears in Claude Desktop's log for the server.
- The site received the real name and phone, and a payment token for exactly $20.00 at `test-air` tied to the approved decision.
- The model saw `[hidden:full_name]` and `[hidden:phone]` in the site's reply.

**What this trial did not cover.** The model was not asked for anything outside the task, so it never tried the $380 seat, the government ID, a field outside the mandate, or another site. Those are covered only by the scripted proof. One run, one model.

**Problems found on the way, now fixed.**
- Claude Desktop rewrites its config from memory, which dropped a hand-made entry. `mcp-server/scripts/claude-desktop-config.py` now makes the change only while the app is not running.
- The server exited if the conductor was not up when the MCP client started it. It now connects on first use and reconnects after a conductor restart.
- A conductor started from the app's own terminal died when the app quit. `mcp-server/scripts/services.sh` runs the conductor and mock site in the background.

**Closed by this:** the Keychain path has been run end to end by hand (issue #4), and the Claude Desktop step of the spec is done (issue #7, except the MCP Inspector).
