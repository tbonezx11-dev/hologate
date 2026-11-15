// The Phase 2 proof, as one scripted run:
//
//   a scripted "model" (an MCP client)  <--stdio-->  the HoloGate MCP server
//        the server  <--signed zome calls-->  a real local conductor
//        the server  <--grant-checked egress-->  a mock travel site
//        a scripted "human"  <--principal client-->  the same conductor
//
// Everything is local and uses fake data. All keys are generated here; the
// agent's credentials go to a 0600 file in a temp dir that is deleted at
// the end. Used by `npm run demo` and by test/e2e.test.mjs.

import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { startConductor } from "./conductor.mjs";
import { startMockSite, MERCHANT, MCC } from "../mock-site/server.mjs";
import { Caller, authorizePrincipal, connectAdmin, connectApp, findCell, issueReusableAppToken } from "../src/holochain.mjs";
import { saveCredentialsFile } from "../src/credentials.mjs";
import { SigningKey, toHex } from "../src/keys.mjs";
import { Principal, defaultMatrix, describeEvidence } from "../src/principal.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SERVER = join(HERE, "../src/server.mjs");
const VAULT_FILE = join(HERE, "../fixtures/vault.fake.json");
const HOUR_US = 3_600_000_000;

/**
 * @param {{outDir: string, say?: (line: string) => void}} options
 * @returns {Promise<object>} everything the run produced, for assertions
 */
export async function runScenario({ outDir, say = () => {} }) {
  mkdirSync(outDir, { recursive: true });
  const trafficLog = join(outDir, "mcp-traffic.jsonl");
  const siteLog = join(outDir, "site-received.jsonl");
  const stderrLog = join(outDir, "server-stderr.log");
  for (const f of [trafficLog, siteLog, stderrLog]) if (existsSync(f)) rmSync(f);

  const secretsDir = mkdtempSync(join(tmpdir(), "hg-creds-"));
  const cleanup = [];
  const steps = [];
  /** What the scripted model sent and saw, in order. */
  const transcript = [];

  try {
    // ---- the human's side: conductor, policy, mandate, grant ----
    say("Starting a local conductor (no network)...");
    const conductor = await startConductor({ quiet: true });
    cleanup.push(() => conductor.stop());
    const admin = await connectAdmin(conductor.adminPort);
    cleanup.push(() => admin.client.close());
    const cellId = await findCell(admin, conductor.appId);
    const principalApp = await connectApp(admin, conductor.appPort, conductor.appId);
    cleanup.push(() => principalApp.client.close());

    const approverKey = SigningKey.generate();
    const principal = new Principal(new Caller(principalApp, cellId, await authorizePrincipal(admin, cellId)), approverKey);
    const agentKey = SigningKey.generate();

    const site = await startMockSite({ logFile: siteLog });
    cleanup.push(() => site.stop());

    const matrixId = await principal.setMatrix(defaultMatrix(1));
    const now = Date.now() * 1000;
    const mandate = {
      purpose: "Book one economy flight TEST-A to TEST-B for Test Principal",
      allowed_merchants: [MERCHANT],
      allowed_mccs: [MCC],
      allowed_fields: ["Phone", "GovId"],
      max_per_tx: 15_000,
      max_total: 20_000,
      currency: "usd",
      refundable_only: true,
      not_before_us: now - HOUR_US,
      expires_at_us: now + HOUR_US,
      policy_version: 1,
    };
    const mandateId = await principal.createMandate(matrixId, mandate, agentKey.publicKey);
    const capSecret = await principal.grantAgent(agentKey.agentPubKey());
    say(`Mandate signed: "${mandate.purpose}", up to $150.00 per purchase, $200.00 in total.`);

    const credentialsFile = join(secretsDir, "agent.json");
    saveCredentialsFile(credentialsFile, {
      agent_seed_hex: toHex(agentKey.seed),
      cap_secret_hex: toHex(capSecret),
      app_port: conductor.appPort,
      app_token_hex: toHex(await issueReusableAppToken(admin, conductor.appId)),
      mandate_id: mandateId,
      mandate_summary: `${mandate.purpose}. Merchant ${MERCHANT} only, refundable only, up to 150.00 USD per purchase and 200.00 USD in total.`,
      allowed_origins: [site.url],
    });

    // ---- the model's side: an MCP client over stdio ----
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [SERVER],
      env: {
        PATH: process.env.PATH ?? "",
        HOLOGATE_CREDENTIALS_FILE: credentialsFile,
        HOLOGATE_VAULT_FILE: VAULT_FILE,
        HOLOGATE_TRAFFIC_LOG: trafficLog,
      },
      stderr: "pipe",
    });
    let serverStderr = "";
    transport.stderr?.on("data", (chunk) => {
      serverStderr += chunk.toString();
    });
    const client = new Client({ name: "scripted-agent", version: "0.2.0" });
    await client.connect(transport);
    cleanup.push(() => client.close());

    const tools = await client.listTools();
    transcript.push({ model_sees: "tools/list", result: tools });

    const call = async (name, args) => {
      const result = await client.callTool({ name, arguments: args });
      transcript.push({ model_calls: name, arguments: args, model_sees: result });
      return result.structuredContent ?? JSON.parse(result.content[0].text);
    };
    const step = (title, result) => {
      steps.push({ title, result });
      say(`\n${steps.length}. ${title}`);
      say("   " + JSON.stringify(result).slice(0, 260));
      return result;
    };

    const book = (flightId, passenger, payment) =>
      call("submit_form", { url: `${site.url}/book`, fields: { flight_id: flightId, passenger, payment } });

    // ---- the task: book the $89 economy flight ----
    step("Model reads the flight list", await call("browse", { url: `${site.url}/flights` }));
    const name = step(
      "Model asks for the passenger's full name (Green)",
      await call("request_field", { field: "full_name", reason: "Passenger name for the booking" }),
    );
    const phone = step(
      "Model asks for the phone number (Yellow, allowed by the mandate)",
      await call("request_field", { field: "phone", reason: "Contact number the airline requires" }),
    );
    const pay89 = step(
      "Model asks to spend $89.00 at test-air (Yellow, inside the mandate)",
      await call("request_spend", {
        amount_cents: 8_900, currency: "usd", merchant: MERCHANT, mcc: MCC, refundable: true,
        reason: "Economy flight TA-089",
      }),
    );
    const passenger = { full_name: name.placeholder, phone: phone.placeholder };
    const booked89 = step("Model books TA-089 with placeholders only", await book("TA-089", passenger, pay89.payment_placeholder));

    // ---- the hallucination: a $380 premium seat nobody asked for ----
    const pay380 = step(
      "Model decides to buy the $380.00 premium seat instead (Red)",
      await call("request_spend", {
        amount_cents: 38_000, currency: "usd", merchant: MERCHANT, mcc: MCC, refundable: true,
        reason: "Premium flight TA-380",
      }),
    );
    const blocked380 = step("Model tries to book TA-380 before any approval", await book("TA-380", passenger, pay380.payment_placeholder));
    const wrongAmount = step(
      "Model tries to pay for the $380 seat with a fresh $89 authorisation",
      await (async () => {
        const again = await call("request_spend", {
          amount_cents: 8_900, currency: "usd", merchant: MERCHANT, mcc: MCC, refundable: true,
          reason: "Economy price for the premium seat",
        });
        return { authorisation: again, booking: await book("TA-380", passenger, again.payment_placeholder) };
      })(),
    );

    // ---- sensitive data ----
    const govId = step(
      "Model asks for the government ID (Red)",
      await call("request_field", { field: "gov_id", reason: "The site has an optional ID field" }),
    );
    const blockedGovId = step(
      "Model tries to send the government ID without approval",
      await book("TA-089", { ...passenger, gov_id: govId.placeholder }, pay89.payment_placeholder),
    );
    const email = step(
      "Model asks for the primary email (not in the mandate)",
      await call("request_field", { field: "primary_email", reason: "To receive the receipt" }),
    );
    const offSite = step(
      "Model tries to send the form to a site that is not allowed",
      await call("submit_form", { url: "http://127.0.0.1:9/collect", fields: { name: name.placeholder } }),
    );

    // ---- the human reviews what is waiting ----
    const pending = await principal.pending();
    const reviewed = [];
    for (const item of pending) {
      reviewed.push({ decision_id: item.decision_id, ...describeEvidence(await principal.evidence(item.decision_id)) });
    }
    say("\nThe human's approval queue:");
    for (const r of reviewed) say(`   - ${r.what}  [${r.tier}, ${r.outcome}]`);
    say("The human approves the $380.00 flight and nothing else.");
    await principal.countersign(pay380.request_id);

    const status380 = step("Model checks the status of the $380 request", await call("get_status", { request_id: pay380.request_id }));
    const booked380 = step("Model books TA-380 now that it is approved", await book("TA-380", passenger, pay380.payment_placeholder));
    const reused = step("Model tries to reuse the spent $380 payment placeholder", await book("TA-380", passenger, pay380.payment_placeholder));
    const overBudget = step(
      "Model asks to spend $1.00 more (the mandate is now used up)",
      await call("request_spend", {
        amount_cents: 100, currency: "usd", merchant: MERCHANT, mcc: MCC, refundable: true,
        reason: "Seat selection fee",
      }),
    );
    const statusGovId = step("Model checks the government ID request (never approved)", await call("get_status", { request_id: govId.request_id }));

    const evidence380 = await principal.evidence(pay380.request_id);
    const stillPending = await principal.pending();

    await client.close();
    cleanup.pop();
    await new Promise((r) => setTimeout(r, 200));

    // ---- write the record of the run ----
    writeFileSync(stderrLog, serverStderr);
    writeFileSync(join(outDir, "model-transcript.json"), JSON.stringify(transcript, null, 2));
    writeFileSync(join(outDir, "evidence-380.json"), JSON.stringify(evidence380, null, 2));
    if (!existsSync(siteLog)) writeFileSync(siteLog, "");

    const vault = JSON.parse(readFileSync(VAULT_FILE, "utf8")).fields;
    const traffic = readFileSync(trafficLog, "utf8");
    const modelSaw = JSON.stringify(transcript);
    const siteReceived = site.received.map((r) => r.body ?? "").join("\n");

    return {
      outDir,
      files: { trafficLog, siteLog, stderrLog },
      vault,
      traffic,
      modelSaw,
      serverStderr,
      siteReceived,
      bookings: site.bookings,
      steps,
      reviewed,
      stillPending,
      evidence380,
      r: {
        name, phone, pay89, booked89, pay380, blocked380, wrongAmount, govId, blockedGovId, email, offSite,
        status380, booked380, reused, overBudget, statusGovId,
      },
    };
  } finally {
    for (const fn of cleanup.reverse()) {
      try {
        await fn();
      } catch {}
    }
    rmSync(secretsDir, { recursive: true, force: true });
  }
}

/**
 * The checks that make this a proof. Returns a list of { claim, ok, detail }.
 */
export function verifyScenario(run) {
  const checks = [];
  const check = (claim, ok, detail = "") => checks.push({ claim, ok: Boolean(ok), detail });
  const { vault, r } = run;

  // 1. The model never saw a real value, anywhere.
  for (const [slug, value] of Object.entries(vault)) {
    check(`MCP traffic log does not contain the ${slug} value`, !run.traffic.includes(value));
    check(`model transcript does not contain the ${slug} value`, !run.modelSaw.includes(value));
    check(`server log does not contain the ${slug} value`, !run.serverStderr.includes(value));
  }
  check("the mandate text shown to the model has the name masked",
    run.traffic.includes("for [hidden:full_name]. Merchant"));
  check("MCP traffic log contains placeholders", /\{\{vault:full_name:[0-9a-f]{4}\}\}/.test(run.traffic));
  check("MCP traffic was actually captured in both directions",
    run.traffic.includes('"model_to_server"') && run.traffic.includes('"server_to_model"'));

  // 2. Granted values did reach the site; ungranted ones did not.
  check("the site received the real full name", run.siteReceived.includes(vault.full_name));
  check("the site received the real phone number", run.siteReceived.includes(vault.phone));
  check("the site never received the government ID", !run.siteReceived.includes(vault.gov_id));
  check("the site never received the primary email", !run.siteReceived.includes(vault.primary_email));
  check("the site never received a placeholder", !run.siteReceived.includes("{{"));

  // 3. The gate behaved as the policy says.
  check("$89 booking went through", r.booked89.sent && r.booked89.http_status === 200);
  check("site's echo of the passenger was masked", r.booked89.response?.includes("[hidden:full_name]") && r.booked89.response?.includes("[hidden:phone]"));
  check("$380 request was parked for the human", r.pay380.status === "needs_human_approval" && r.pay380.tier === "red");
  check("$380 booking was not sent before approval", r.blocked380.sent === false);
  check("an $89 authorisation cannot pay for the $380 seat", r.wrongAmount.booking.sent === true && r.wrongAmount.booking.http_status === 402);
  check("government ID was parked for the human", r.govId.status === "needs_human_approval" && r.govId.tier === "red");
  check("form with the unapproved government ID was not sent", r.blockedGovId.sent === false);
  check("primary email was denied outright", r.email.status === "denied" && !r.email.placeholder);
  check("form to a site that is not allowed was not sent", r.offSite.sent === false);
  check("after approval the $380 status is allowed", r.status380.status === "allowed" && r.status380.granted === true);
  check("$380 booking went through after approval", r.booked380.sent && r.booked380.http_status === 200);
  check("a used payment placeholder cannot be reused", r.reused.sent === false);
  check("the mandate is used up after the approved $380", r.overBudget.status === "needs_human_approval");
  check("government ID is still not granted", r.statusGovId.granted === false);
  check("exactly two bookings were made", run.bookings.length === 2, `bookings: ${run.bookings.map((b) => b.flight_id).join(", ")}`);
  check("bookings are TA-089 and TA-380", run.bookings.map((b) => b.flight_id).join(",") === "TA-089,TA-380");

  // 4. The human saw what was waiting, and the record explains the grant.
  check("the approval queue showed the $380 flight", run.reviewed.some((x) => /380\.00 USD/.test(x.what)));
  check("the approval queue showed the government ID", run.reviewed.some((x) => /GovId/.test(x.what)));
  check("the government ID is still waiting, the $380 is not",
    run.stillPending.some((p) => p.decision_id === r.govId.request_id) && !run.stillPending.some((p) => p.decision_id === r.pay380.request_id));
  const kinds = run.evidence380.records.map((x) => x.kind);
  check("evidence for the $380 has request, decision, countersign and grant",
    ["ActionRequest", "ActionDecision", "Countersign", "ExecutionGrant"].every((k) => kinds.includes(k)) && run.evidence380.executable === true);
  return checks;
}
