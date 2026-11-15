// `npm run setup -- [mandate.json] [allowed-origin ...]`
//
// One-time setup for real local use, run by the human against a running
// conductor (`npm run conductor`). It:
//   1. creates the principal's client identity and the approver key
//      (first run only; later runs reuse them),
//   2. sets the policy matrix (first run only),
//   3. generates a new AI agent key, signs a mandate for it and grants it
//      its two functions (revoking the previous mandate, if any),
//   4. stores both credential blobs (macOS Keychain by default).
//
// It prints no secrets.

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { APP_ID } from "./conductor.mjs";
import { Caller, authorizePrincipal, connectAdmin, connectApp, findCell, issueReusableAppToken } from "../src/holochain.mjs";
import { credentialsExist, describeStore, loadCredentials, saveCredentials } from "../src/credentials.mjs";
import { SigningKey, fromHex, toHex } from "../src/keys.mjs";
import { Principal, defaultMatrix } from "../src/principal.mjs";
import { FIELD_BY_SLUG } from "../src/vault.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const say = (line) => console.error(line);

export async function runSetup({ adminPort, appPort, mandateFile, allowedOrigins }) {
  const spec = JSON.parse(readFileSync(mandateFile, "utf8"));
  const admin = await connectAdmin(adminPort);
  try {
    const cellId = await findCell(admin, APP_ID);
    const app = await connectApp(admin, appPort, APP_ID);
    try {
      // ---- principal identity and approver key ----
      let principalBlob;
      if (credentialsExist("principal")) {
        principalBlob = loadCredentials("principal");
        say(`Reusing the principal identity and approver key from the ${describeStore("principal")}.`);
      } else {
        const creds = await authorizePrincipal(admin, cellId);
        principalBlob = {
          principal_seed_hex: toHex(creds.key.seed),
          principal_cap_secret_hex: toHex(creds.capSecret),
          approver_seed_hex: toHex(SigningKey.generate().seed),
        };
        say("Created the principal's client identity and a new approver key.");
      }
      const principal = new Principal(
        new Caller(app, cellId, {
          key: new SigningKey(fromHex(principalBlob.principal_seed_hex)),
          capSecret: fromHex(principalBlob.principal_cap_secret_hex),
        }),
        new SigningKey(fromHex(principalBlob.approver_seed_hex)),
      );

      // ---- policy matrix ----
      if (!principalBlob.matrix_id) {
        principalBlob.matrix_id = await principal.setMatrix(defaultMatrix(1));
        principalBlob.matrix_version = 1;
        say("Set the default 3-tier policy matrix (version 1).");
      }

      // ---- retire the previous mandate, if this is a re-run ----
      if (credentialsExist("agent")) {
        const old = loadCredentials("agent");
        try {
          await principal.revokeMandate(old.mandate_id);
          say("Revoked the previous mandate.");
        } catch {
          say("The previous mandate was already revoked or is not on this chain.");
        }
      }

      // ---- new agent key, mandate and grant ----
      const agentKey = SigningKey.generate();
      const now = Date.now() * 1000;
      const hours = Number(spec.valid_for_hours ?? 24);
      const mandate = {
        purpose: spec.purpose,
        allowed_merchants: spec.allowed_merchants ?? [],
        allowed_mccs: spec.allowed_mccs ?? [],
        allowed_fields: (spec.allowed_fields ?? []).map((slug) => {
          if (!FIELD_BY_SLUG[slug]) throw new Error(`mandate file: unknown field "${slug}"`);
          return FIELD_BY_SLUG[slug];
        }),
        max_per_tx: spec.max_per_purchase_cents,
        max_total: spec.max_total_cents,
        currency: spec.currency,
        refundable_only: spec.refundable_only ?? true,
        not_before_us: now - 60_000_000,
        expires_at_us: now + hours * 3_600_000_000,
        policy_version: principalBlob.matrix_version,
      };
      const mandateId = await principal.createMandate(principalBlob.matrix_id, mandate, agentKey.publicKey);
      const capSecret = await principal.grantAgent(agentKey.agentPubKey());
      say(`Signed a mandate valid for ${hours} hours: "${mandate.purpose}"`);

      // ---- store both blobs ----
      principalBlob.app_port = appPort;
      principalBlob.app_token_hex = toHex(await issueReusableAppToken(admin, APP_ID));
      saveCredentials("principal", principalBlob);
      saveCredentials("agent", {
        agent_seed_hex: toHex(agentKey.seed),
        cap_secret_hex: toHex(capSecret),
        app_port: appPort,
        app_token_hex: toHex(await issueReusableAppToken(admin, APP_ID)),
        mandate_id: mandateId,
        mandate_summary:
          `${mandate.purpose}. Merchants: ${mandate.allowed_merchants.join(", ") || "none"}. ` +
          `Up to ${(mandate.max_per_tx / 100).toFixed(2)} ${mandate.currency.toUpperCase()} per purchase, ` +
          `${(mandate.max_total / 100).toFixed(2)} in total. ${mandate.refundable_only ? "Refundable purchases only." : ""}`,
        allowed_origins: allowedOrigins,
      });
      say(`Stored the agent's credentials in the ${describeStore("agent")}.`);
      say(`Stored the principal's credentials in the ${describeStore("principal")}.`);
      return { mandateId };
    } finally {
      await app.client.close();
    }
  } finally {
    await admin.client.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [mandateArg, ...origins] = process.argv.slice(2);
  const mandateFile = resolve(mandateArg ?? join(HERE, "../fixtures/mandate.example.json"));
  const allowedOrigins = origins.length > 0 ? origins : ["http://127.0.0.1:4580"];
  try {
    await runSetup({
      adminPort: Number(process.env.HOLOGATE_ADMIN_PORT ?? 4480),
      appPort: Number(process.env.HOLOGATE_APP_PORT ?? 4481),
      mandateFile,
      allowedOrigins,
    });
    say(`\nAllowed sites for the agent: ${allowedOrigins.join(", ")}`);
    say("Next: point your MCP client at mcp-server/src/server.mjs (see mcp-server/README.md).");
  } catch (e) {
    say(`Setup failed: ${e.message}`);
    process.exit(1);
  }
}
