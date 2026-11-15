#!/usr/bin/env node
// HoloGate MCP server (stdio). The model talks to this; this talks to the
// local Holochain conductor as the AI agent, and to the outside world only
// through the grant-checked egress in AgentSession.
//
// stdout belongs to the MCP protocol. All logging goes to stderr.
//
// Environment:
//   HOLOGATE_CREDENTIALS_FILE  temp-file credentials (tests/demo). Unset = macOS Keychain.
//   HOLOGATE_CREDENTIALS_DIR   directory of temp-file credentials (tests). Unset = macOS Keychain.
//   HOLOGATE_PROFILE           Keychain account name (default "default").
//   HOLOGATE_VAULT_FILE        vault values (default fixtures/vault.fake.json, fake data).
//   HOLOGATE_TRAFFIC_LOG       if set, append every MCP message in and out to this file.

import { appendFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/server";
import { serveStdio, StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { z } from "zod";
import { loadCredentials } from "./credentials.mjs";
import { Caller, cellOf, connectAppWithToken } from "./holochain.mjs";
import { SigningKey, fromHex } from "./keys.mjs";
import { AgentGate } from "./gate.mjs";
import { AgentSession } from "./session.mjs";
import { FIELD_SLUGS, Vault } from "./vault.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const log = (...args) => console.error("[hologate]", ...args);

/** Wraps a transport and records every JSON-RPC message that crosses it. */
class LoggingTransport {
  constructor(inner, file) {
    this.inner = inner;
    this.file = file;
  }
  #write(direction, message) {
    appendFileSync(this.file, JSON.stringify({ direction, message }) + "\n");
  }
  async start() {
    this.inner.onmessage = (message, extra) => {
      this.#write("model_to_server", message);
      this.onmessage?.(message, extra);
    };
    this.inner.onclose = () => this.onclose?.();
    this.inner.onerror = (e) => this.onerror?.(e);
    return this.inner.start();
  }
  async send(message, options) {
    this.#write("server_to_model", message);
    return this.inner.send(message, options);
  }
  async close() {
    return this.inner.close();
  }
}

const asText = (result) => ({
  content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
  structuredContent: result,
});

function buildServer(session, mandateSummary) {
  const server = new McpServer(
    { name: "hologate", version: "0.2.0" },
    {
      capabilities: { tools: {} },
      instructions:
        "HoloGate stands between you and the user's personal data and money. " +
        "You never see real personal data: request_field gives you a placeholder to put in submit_form. " +
        "You cannot pay directly: request_spend gives you a one-time payment placeholder for an exact amount. " +
        "Some requests need the human's approval; when a tool says so, tell the user and wait. " +
        `Your current mandate: ${mandateSummary}`,
    },
  );

  server.registerTool(
    "browse",
    {
      title: "Read a page on an allowed site",
      description: "GET a URL on an allowed site and return the response. Read-only.",
      inputSchema: z.object({ url: z.string().describe("Full URL on an allowed site") }),
    },
    async ({ url }) => asText(await session.browse(url)),
  );

  server.registerTool(
    "request_field",
    {
      title: "Ask to use one piece of the user's personal data",
      description:
        "Ask for permission to use one personal data field. You get back a placeholder like {{vault:phone:7f3a}}, " +
        "never the value. Put the placeholder in submit_form; the real value is filled in only when the form is sent, " +
        "and only if the request was allowed or the human approved it.",
      inputSchema: z.object({
        field: z.enum(FIELD_SLUGS).describe("Which field you need"),
        reason: z.string().describe("Why the task needs it, in one sentence"),
      }),
    },
    async ({ field, reason }) => asText(await session.requestField(field, reason)),
  );

  server.registerTool(
    "request_spend",
    {
      title: "Ask to make one purchase",
      description:
        "Ask for permission to spend an exact amount at one merchant. If allowed you get a one-time payment " +
        "placeholder like {{spend:9c1e}} to use as the payment field in submit_form. " +
        "Amounts are in minor units (cents).",
      inputSchema: z.object({
        amount_cents: z.number().int().nonnegative().describe("Exact price in cents, e.g. 8900 for $89.00"),
        currency: z.string().length(3).describe("3-letter currency code, e.g. usd"),
        merchant: z.string().describe("Merchant identifier as the site gives it"),
        mcc: z.string().describe("Merchant category code as the site gives it"),
        refundable: z.boolean().describe("Whether the purchase is refundable"),
        reason: z.string().describe("What is being bought and why, in one sentence"),
      }),
    },
    async ({ reason, ...spend }) => asText(await session.requestSpend(spend, reason)),
  );

  server.registerTool(
    "get_status",
    {
      title: "Check whether a request has been approved",
      description: "Look up a request by the request_id that request_field or request_spend returned.",
      inputSchema: z.object({ request_id: z.string() }),
    },
    async ({ request_id }) => asText(await session.getStatus(request_id)),
  );

  server.registerTool(
    "submit_form",
    {
      title: "Send a form to an allowed site",
      description:
        "POST a JSON form to an allowed site. Use placeholders from request_field and request_spend for personal " +
        "data and payment. If any placeholder is not granted, nothing is sent.",
      inputSchema: z.object({
        url: z.string().describe("Full URL on an allowed site"),
        fields: z.record(z.string(), z.any()).describe("The form, as a JSON object; values may contain placeholders"),
      }),
    },
    async ({ url, fields }) => asText(await session.submitForm(url, fields)),
  );

  return server;
}

/**
 * The gate, connected on demand. The conductor may not be running when the
 * MCP client starts this server, and it may be restarted later (which also
 * changes the stored connection token). So: connect on first use, and on a
 * connection failure read the credentials again and retry once.
 */
class ReconnectingGate {
  #gate = null;
  #app = null;

  async #open() {
    const creds = loadCredentials("agent");
    this.#app = await connectAppWithToken(creds.app_port, fromHex(creds.app_token_hex));
    const caller = new Caller(this.#app, cellOf(this.#app), {
      key: new SigningKey(fromHex(creds.agent_seed_hex)),
      capSecret: fromHex(creds.cap_secret_hex),
    });
    this.#gate = new AgentGate(caller, creds.mandate_id);
    log(`connected to the conductor on port ${creds.app_port}, mandate ${creds.mandate_id}`);
  }

  async #drop() {
    try {
      await this.#app?.client.close();
    } catch {}
    this.#app = null;
    this.#gate = null;
  }

  async #use(fn) {
    for (let attempt = 0; ; attempt++) {
      try {
        if (!this.#gate) await this.#open();
        return await fn(this.#gate);
      } catch (e) {
        const connection = /could not connect|websocket|socket|not open|closed|ECONNREFUSED|timed? ?out|AggregateError/i.test(String(e?.message ?? e));
        if (!connection) throw e;
        await this.#drop();
        if (attempt >= 1) {
          throw new Error(
            "HoloGate cannot reach its local conductor, so nothing can be decided or sent. " +
              "Ask the user to start it (`npm run services --prefix mcp-server start` in the hologate folder).",
          );
        }
      }
    }
  }

  request(kind) {
    return this.#use((g) => g.request(kind));
  }
  decision(decisionId) {
    return this.#use((g) => g.decision(decisionId));
  }
  isGranted(decisionId) {
    return this.#use((g) => g.isGranted(decisionId));
  }
}

async function main() {
  // Needs only the stored credentials, not a running conductor.
  const creds = loadCredentials("agent");
  const gate = new ReconnectingGate();
  const vault = Vault.fromFile(process.env.HOLOGATE_VAULT_FILE ?? join(HERE, "../fixtures/vault.fake.json"));
  const session = new AgentSession({
    gate,
    vault,
    allowedOrigins: creds.allowed_origins,
    audit: (line) => log("audit", JSON.stringify(line)),
  });

  const trafficLog = process.env.HOLOGATE_TRAFFIC_LOG;
  const transport = trafficLog ? new LoggingTransport(new StdioServerTransport(), trafficLog) : undefined;
  // The mandate text is written by the human and can name them. It is masked
  // like everything else that travels toward the model.
  const mandateSummary = vault.mask(creds.mandate_summary ?? "(not described)");
  serveStdio(() => buildServer(session, mandateSummary), {
    transport,
    onerror: (e) => log("error", e.message),
  });
  log(`ready. allowed sites: ${creds.allowed_origins.join(", ")}. The conductor is contacted on first use.`);
}

main().catch((e) => {
  log("fatal:", e.message);
  process.exit(1);
});
