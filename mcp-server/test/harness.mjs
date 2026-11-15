// Test harness: a real local conductor with a principal, an approver key,
// an AI agent key with its cap grant, a matrix and a mandate.
// Fake data only. All keys are generated here and kept in memory.

import { randomBytes } from "node:crypto";
import { startConductor } from "../scripts/conductor.mjs";
import { Caller, authorizePrincipal, connectAdmin, connectApp, findCell } from "../src/holochain.mjs";
import { SigningKey } from "../src/keys.mjs";
import { Principal, defaultMatrix } from "../src/principal.mjs";
import { AgentGate } from "../src/gate.mjs";

const HOUR_US = 3_600_000_000;

export function standardMandate(overrides = {}) {
  const now = Date.now() * 1000;
  return {
    purpose: "Book test flight TEST-A to TEST-B",
    allowed_merchants: ["test-air"],
    allowed_mccs: ["4511"],
    allowed_fields: ["Phone", "GovId", "RawCardNumber"],
    max_per_tx: 15_000,
    max_total: 20_000,
    currency: "usd",
    refundable_only: true,
    not_before_us: now - HOUR_US,
    expires_at_us: now + HOUR_US,
    policy_version: 1,
    ...overrides,
  };
}

export async function startStack() {
  const conductor = await startConductor({ quiet: true });
  try {
    return await buildStack(conductor);
  } catch (e) {
    await conductor.stop();
    throw e;
  }
}

async function buildStack(conductor) {
  const admin = await connectAdmin(conductor.adminPort);
  const cellId = await findCell(admin, conductor.appId);
  const app = await connectApp(admin, conductor.appPort, conductor.appId);

  const principalCreds = await authorizePrincipal(admin, cellId);
  const approverKey = SigningKey.generate();
  const principal = new Principal(new Caller(app, cellId, principalCreds), approverKey);

  const agentKey = SigningKey.generate();
  const matrixId = await principal.setMatrix(defaultMatrix(1));
  const mandateId = await principal.createMandate(matrixId, standardMandate(), agentKey.publicKey);
  const capSecret = await principal.grantAgent(agentKey.agentPubKey());
  const agentCreds = { key: agentKey, capSecret };
  const gate = new AgentGate(new Caller(app, cellId, agentCreds), mandateId);

  return {
    conductor,
    admin,
    app,
    cellId,
    principal,
    approverKey,
    agentKey,
    agentCreds,
    matrixId,
    mandateId,
    gate,
    /** A caller with a key the principal never granted anything to. */
    strangerCaller: () =>
      new Caller(app, cellId, { key: SigningKey.generate(), capSecret: Uint8Array.from(randomBytes(64)) }),
    async stop() {
      await app.client.close().catch(() => {});
      await admin.client.close().catch(() => {});
      await conductor.stop();
    },
  };
}
