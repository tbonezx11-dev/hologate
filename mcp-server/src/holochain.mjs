// Thin layer over @holochain/client: connect to a local conductor and make
// zome calls signed by an explicit identity.
//
// @holochain/client keeps one set of signing credentials per cell in a
// process-wide map. HoloGate has three identities (principal, AI agent,
// approver) and must never mix them up, so every call here is signed with
// the credentials it is handed.

import { createHash, randomBytes } from "node:crypto";
import { AdminWebsocket, AppWebsocket, encodeHashToBase64, decodeHashFromBase64 } from "@holochain/client";
import { decode, encode } from "@msgpack/msgpack";
import { SigningKey } from "./keys.mjs";

export const ZOME = "policy";
const ORIGIN = "hologate-local";

export async function connectAdmin(adminPort) {
  return AdminWebsocket.connect({
    url: new URL(`ws://localhost:${adminPort}`),
    wsClientOptions: { origin: ORIGIN },
  });
}

/** Find the HoloGate cell of an installed app. */
export async function findCell(admin, appId) {
  const apps = await admin.listApps({});
  const app = apps.find((a) => a.installed_app_id === appId);
  if (!app) throw new Error(`app ${appId} is not installed on this conductor`);
  const cells = Object.values(app.cell_info).flat();
  const provisioned = cells.find((c) => c.type === "provisioned");
  if (!provisioned) throw new Error(`app ${appId} has no provisioned cell`);
  return provisioned.value.cell_id;
}

export async function connectApp(admin, appPort, appId) {
  const { token } = await admin.issueAppAuthenticationToken({ installed_app_id: appId });
  return AppWebsocket.connect({
    url: new URL(`ws://localhost:${appPort}`),
    token,
    wsClientOptions: { origin: ORIGIN },
    callZomeTransform: SIGNED_ONLY_TRANSFORM,
  });
}

const SIGNED_ONLY_TRANSFORM = {
  // Calls arrive here already signed by `Caller` with an explicit identity.
  // Refuse anything else rather than fall back to process-wide credentials.
  input: async (request) => {
    if (!(request.bytes && request.signature)) {
      throw new Error("zome calls must be signed by a HoloGate Caller");
    }
    return { bytes: request.bytes, signature: request.signature };
  },
  output: (response) => decode(response),
};

/**
 * Issue an app-interface token that can be used more than once and does not
 * expire, for a long-lived process (the MCP server) that has no access to
 * the admin interface. It lets the holder open the app interface; it grants
 * no zome functions by itself.
 */
export async function issueReusableAppToken(admin, appId) {
  const { token } = await admin.issueAppAuthenticationToken({
    installed_app_id: appId,
    expiry_seconds: 0,
    single_use: false,
  });
  return Uint8Array.from(token);
}

/** Connect to the app interface with a token issued earlier. No admin access needed. */
export async function connectAppWithToken(appPort, token) {
  return AppWebsocket.connect({
    url: new URL(`ws://localhost:${appPort}`),
    token: Array.from(token),
    wsClientOptions: { origin: ORIGIN },
    callZomeTransform: SIGNED_ONLY_TRANSFORM,
  });
}

/** The provisioned cell of the app this connection belongs to. */
export function cellOf(app) {
  const cells = Object.values(app.cachedAppInfo.cell_info).flat();
  const provisioned = cells.find((c) => c.type === "provisioned");
  if (!provisioned) throw new Error("app has no provisioned cell");
  return provisioned.value.cell_id;
}

/**
 * Create a zome-call identity for the principal's own tools: a fresh key
 * with a capability for every function. Needs the admin interface, which is
 * what makes it the principal's.
 */
export async function authorizePrincipal(admin, cellId) {
  const key = SigningKey.generate();
  const capSecret = Uint8Array.from(randomBytes(64));
  await admin.grantZomeCallCapability({
    cell_id: cellId,
    cap_grant: {
      tag: "hologate-principal-client",
      grant: { functions: { type: "all" } },
      constraint: { type: "assigned", value: { secret: capSecret, assignees: [key.agentPubKey()] } },
    },
  });
  return { key, capSecret };
}

/** Makes zome calls as one identity: a signing key plus its cap secret. */
export class Caller {
  /**
   * @param {AppWebsocket} app
   * @param {[Uint8Array, Uint8Array]} cellId
   * @param {{key: SigningKey, capSecret: Uint8Array}} credentials
   */
  constructor(app, cellId, credentials) {
    this.app = app;
    this.cellId = cellId;
    this.key = credentials.key;
    this.capSecret = credentials.capSecret;
  }

  async call(fnName, payload) {
    const params = {
      cap_secret: this.capSecret,
      cell_id: this.cellId,
      zome_name: ZOME,
      fn_name: fnName,
      provenance: this.key.agentPubKey(),
      payload: encode(payload),
      nonce: Uint8Array.from(randomBytes(32)),
      expires_at: (Date.now() + 5 * 60 * 1000) * 1000,
    };
    const bytes = encode(params);
    const signature = this.key.sign(createHash("sha512").update(bytes).digest());
    try {
      return await this.app.callZome({ cell_id: this.cellId, bytes, signature });
    } catch (e) {
      // Conductor errors echo the cap secret that was presented. Never let
      // that reach a log or a model.
      throw new Error(redactSecrets(String(e?.message ?? e)));
    }
  }
}

/** Strip long hex runs (cap secrets) from conductor error text. */
export function redactSecrets(text) {
  return text.replace(/[0-9a-f]{64,}/gi, "[redacted]");
}

export const hashToId = (hash) => encodeHashToBase64(hash);
export const idToHash = (id) => decodeHashFromBase64(id);

/** Normalise a DecisionView from the zome into plain JSON-friendly data. */
export function viewToJson(view) {
  const outcome =
    typeof view.outcome === "string"
      ? { type: view.outcome, reason: null }
      : { type: Object.keys(view.outcome)[0], reason: Object.values(view.outcome)[0] };
  return {
    decision_id: hashToId(view.decision),
    request_id: hashToId(view.request),
    tier: view.tier,
    outcome: outcome.type,
    reason: outcome.reason,
    granted: view.grant != null,
    spent_so_far_cents: Number(view.spent_so_far),
  };
}
