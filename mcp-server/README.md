# HoloGate MCP server and blind vault (Phase 2)

Local only. Fake data only. No real payments, no real personal data, nothing leaves this machine.

This is the piece an AI model talks to. The model never sees a real personal value and cannot pay for anything directly. It asks, HoloGate decides and records, and real values are filled in only at the moment a form is sent, and only if the chain holds an `ExecutionGrant`.

```
model  --MCP tools-->  server.mjs  --signed requests-->  local conductor (decides, records)
                           |
                           +--egress, only with a grant-->  allowed site (mock travel site)

human  --approve CLI-->  the same conductor (countersigns with the approver key)
```

## What the model can do

| Tool | What it does |
|---|---|
| `browse` | Read-only GET of an allowed site. Recorded on the chain. |
| `request_field` | Ask to use one personal data field. Returns a placeholder like `{{vault:phone:7f3a}}`, never the value. |
| `request_spend` | Ask to make one purchase of an exact amount. Returns a one-time payment placeholder like `{{spend:9c1e}}`. |
| `get_status` | Check whether a parked request has been approved. |
| `submit_form` | POST a JSON form to an allowed site. Placeholders are replaced with real values here. If any placeholder is not granted, nothing is sent. |

Every response on its way back to the model is masked, because a site may echo what it was sent.

## Run the proof

Inside `nix develop`, from the repo root:

```bash
npm install --prefix mcp-server
```

```bash
npm run demo
```

The demo starts a local conductor and a mock travel site, runs a scripted "model" against the real MCP server over stdio, plays the human's approval, and checks 55 claims. Logs are written to `output/phase2-demo/`:

| File | What it is |
|---|---|
| `mcp-traffic.jsonl` | Every MCP message in both directions, captured at the server |
| `model-transcript.json` | What the scripted model sent and saw |
| `site-received.jsonl` | What the mock site actually received |
| `server-stderr.log` | The server's audit log |
| `evidence-380.json` | The evidence bundle for the $380 purchase |
| `checks.json` | The claims and whether each held |

To check the central claim yourself, search the traffic log for a vault value. This should print nothing:

```bash
grep -c "555-0100" output/phase2-demo/mcp-traffic.jsonl
```

And this should find it, in what the site received:

```bash
grep -c "555-0100" output/phase2-demo/site-received.jsonl
```

The tests:

```bash
npm run test:mcp
```

## Use it with a real MCP client

Setup writes two items to your macOS login Keychain (`hologate-agent` and `hologate-principal`). That is a change outside this folder, so it is a step for you to run. Run these from the repo root.

1. Start the conductor and the mock travel site in the background. They keep running when you close the terminal or quit Claude Desktop. The conductor keeps its chain in `.run/conductor/` and uses ports 4480 (admin) and 4481 (app); the site is at `http://127.0.0.1:4580`. Logs are in `.run/logs/`.

```bash
npm run services --prefix mcp-server start
```

2. Check they are up (use `stop` in place of `status` to stop them).

```bash
npm run services --prefix mcp-server status
```

3. Create the keys, the policy and a mandate. Edit `fixtures/mandate.example.json` first if you want different limits. This one needs the dev shell.

```bash
nix develop -c npm run setup --prefix mcp-server
```

4. Point your MCP client at the server. For Claude Desktop, quit the app first, then run:

```bash
python3 mcp-server/scripts/claude-desktop-config.py add
```

   Claude Desktop writes its config back when it quits, so an edit made while it is running is lost. The script refuses to edit while the app is running; with `--wait` it waits in the background for the app to quit and then makes the change. It saves a backup first. `remove` takes the entry out again. The entry it writes looks like this:

```json
{
  "mcpServers": {
    "hologate": {
      "command": "/absolute/path/to/node",
      "args": ["/absolute/path/to/hologate/mcp-server/src/server.mjs"]
    }
  }
}
```

5. When the model says something needs your approval, review and answer in a terminal:

```bash
nix develop -c npm run approve --prefix mcp-server
```

The server contacts the conductor on first use and reconnects if the conductor is restarted, so the order you start things in does not matter.

To remove the Keychain items later:

```bash
security delete-generic-password -s hologate-agent -a default
```

```bash
security delete-generic-password -s hologate-principal -a default
```

## Layout

```
src/server.mjs        MCP server (stdio); the five tools
src/session.mjs       what the tools do; the grant-checked egress
src/vault.mjs         the blind vault: placeholders in, values out only at egress, masking
src/gate.mjs          the agent's signed requests to the conductor
src/canonical.mjs     the bytes the agent signs (matches the Rust crate)
src/holochain.mjs     conductor connection; every zome call signed by an explicit identity
src/principal.mjs     the human's side: policy, mandates, approval, evidence
src/approve-cli.mjs   the approval prompt
src/credentials.mjs   Keychain (real use) or temp files (tests) for secrets
src/keys.mjs          ed25519 with Node's built-in crypto
scripts/conductor.mjs start a local conductor
scripts/setup.mjs     one-time setup
scripts/scenario.mjs  the scripted proof and its checks
scripts/demo.mjs      run the proof and print it
mock-site/server.mjs  the mock travel site
fixtures/             fake vault values and an example mandate
test/                 node --test suites
```

## Limits

See `../docs/decisions.md` (Phase 2 section) and `../docs/threat-model.md`. The main ones: the model in the proof is a script, not a real LLM; masking matches exact values only; the agent and the human share one macOS user; the Keychain code path is written but not covered by the tests.
