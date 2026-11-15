// The path a person actually uses: a long-lived conductor, `setup`, the MCP
// server reading stored credentials, the approval CLI, and a conductor
// restart. Credentials go to a temp directory here instead of the Keychain
// (HOLOGATE_CREDENTIALS_DIR); the Keychain code path is not exercised.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { startConductor, refreshStoredTokens } from "../scripts/conductor.mjs";
import { runSetup } from "../scripts/setup.mjs";
import { startMockSite } from "../mock-site/server.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const run = promisify(execFile);

async function withServer(env, fn) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(HERE, "../src/server.mjs")],
    env: { PATH: process.env.PATH ?? "", ...env },
    stderr: "ignore",
  });
  const client = new Client({ name: "test", version: "0" });
  await client.connect(transport);
  try {
    return await fn(async (name, args) => (await client.callTool({ name, arguments: args })).structuredContent);
  } finally {
    await client.close();
  }
}

test("setup, serve, approve from the CLI, and survive a conductor restart", { timeout: 170_000 }, async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "hg-d-"));
  const credsDir = mkdtempSync(join(tmpdir(), "hg-c-"));
  process.env.HOLOGATE_CREDENTIALS_DIR = credsDir;
  const env = { HOLOGATE_CREDENTIALS_DIR: credsDir };
  const site = await startMockSite();
  let conductor = await startConductor({ dataDir, quiet: true });
  const ports = { adminPort: conductor.adminPort, appPort: conductor.appPort };
  try {
    await runSetup({ ...ports, mandateFile: join(HERE, "../fixtures/mandate.example.json"), allowedOrigins: [site.url] });
    assert.equal(statSync(join(credsDir, "agent.json")).mode & 0o777, 0o600);
    const agentBlob = JSON.parse(readFileSync(join(credsDir, "agent.json"), "utf8"));
    assert.ok(!("principal_seed_hex" in agentBlob) && !("approver_seed_hex" in agentBlob), "the agent's blob holds no principal secrets");

    // The model parks a $380 purchase.
    const parked = await withServer(env, (call) =>
      call("request_spend", { amount_cents: 38_000, currency: "usd", merchant: "test-air", mcc: "4511", refundable: true, reason: "premium seat" }),
    );
    assert.equal(parked.status, "needs_human_approval");

    // Piped (non-interactive): the CLI lists but cannot approve.
    const listed = await run(process.execPath, [join(HERE, "../src/approve-cli.mjs")], { env: { ...process.env, ...env } });
    assert.match(listed.stdout, /spend 380\.00 USD at "test-air"/);
    assert.match(listed.stdout, /Run this in a terminal/);
    await withServer(env, async (call) => assert.equal((await call("get_status", { request_id: parked.request_id })).granted, false));

    // In a terminal (a pseudo-terminal here), answering "y" approves.
    const pty = spawnSync("/usr/bin/python3", [join(HERE, "pty-answer.py"), "y", process.execPath, join(HERE, "../src/approve-cli.mjs")], {
      encoding: "utf8",
      env: { ...process.env, ...env },
      timeout: 60_000,
    });
    assert.match(pty.stdout, /Approved and countersigned/, pty.stdout + pty.stderr);
    await withServer(env, async (call) => assert.equal((await call("get_status", { request_id: parked.request_id })).granted, true));

    // Restart the conductor on the same data and ports. The chain is still
    // there; the stored tokens are refreshed; the server works again.
    await conductor.stop();
    conductor = await startConductor({ dataDir, ...ports, quiet: true });
    assert.equal((await refreshStoredTokens(conductor)).length, 2);
    await withServer(env, async (call) => {
      assert.equal((await call("get_status", { request_id: parked.request_id })).granted, true, "the grant survived the restart");
      const more = await call("request_spend", { amount_cents: 100, currency: "usd", merchant: "test-air", mcc: "4511", refundable: true, reason: "fee" });
      assert.equal(more.status, "needs_human_approval", "the approved $380 still counts against the $200 mandate");
    });

    // Running setup again issues a new mandate and revokes the old one.
    await runSetup({ ...ports, mandateFile: join(HERE, "../fixtures/mandate.example.json"), allowedOrigins: [site.url] });
    await withServer(env, async (call) => {
      const fresh = await call("request_spend", { amount_cents: 100, currency: "usd", merchant: "test-air", mcc: "4511", refundable: true, reason: "fee" });
      assert.equal(fresh.status, "allowed", "the new mandate starts with a clean budget");
    });
  } finally {
    delete process.env.HOLOGATE_CREDENTIALS_DIR;
    await conductor.stop();
    await site.stop();
    rmSync(credsDir, { recursive: true, force: true });
    rmSync(dataDir, { recursive: true, force: true });
  }
});
