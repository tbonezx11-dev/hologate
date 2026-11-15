// The principal's side: set policy, sign mandates, grant the agent, review
// and countersign parked requests, export evidence.

import { hashToId, idToHash, viewToJson } from "./holochain.mjs";
import { FIELD_CLASSES } from "./canonical.mjs";

const DEFAULT_TIER = {
  FullName: "Green",
  AliasEmail: "Green",
  LoyaltyId: "Green",
  PrimaryEmail: "Yellow",
  Phone: "Yellow",
  DateOfBirth: "Yellow",
  HomeAddress: "Red",
  GovId: "Red",
  RawCardNumber: "Red",
};

export function defaultMatrix(version = 1) {
  return {
    version,
    field_tiers: FIELD_CLASSES.map((f) => [f, DEFAULT_TIER[f]]),
    yellow_max_spend: 15_000,
    non_refundable_is_red: true,
  };
}

export class Principal {
  /**
   * @param {import("./holochain.mjs").Caller} caller principal's zome-call identity
   * @param {import("./keys.mjs").SigningKey} approverKey countersigning key
   */
  constructor(caller, approverKey) {
    this.caller = caller;
    this.approverKey = approverKey;
  }

  /** @returns {Promise<string>} matrix id */
  async setMatrix(matrix = defaultMatrix()) {
    const hash = await this.caller.call("set_policy_matrix", {
      matrix,
      approver_key: Array.from(this.approverKey.publicKey),
    });
    return hashToId(hash);
  }

  /**
   * @param {string} matrixId
   * @param {object} mandate fields of TaskMandate except agent_key
   * @param {Uint8Array} agentPublicKey raw 32 bytes
   */
  async createMandate(matrixId, mandate, agentPublicKey) {
    const hash = await this.caller.call("create_mandate", {
      mandate: { ...mandate, agent_key: Array.from(agentPublicKey) },
      matrix: idToHash(matrixId),
    });
    return hashToId(hash);
  }

  /** @returns {Promise<Uint8Array>} the agent's cap secret */
  async grantAgent(agentPubKey39) {
    return this.caller.call("grant_agent", agentPubKey39);
  }

  async revokeMandate(mandateId) {
    await this.caller.call("revoke_mandate", idToHash(mandateId));
  }

  /** Decisions waiting for the human, newest first. */
  async pending(lookback = 500) {
    const views = await this.caller.call("pending_decisions", lookback);
    return views.map(viewToJson);
  }

  /** Full evidence bundle for a decision, parsed. */
  async evidence(decisionId) {
    return JSON.parse(await this.caller.call("export_evidence", idToHash(decisionId)));
  }

  /**
   * Countersign a parked decision with the approver key. The key signs the
   * request's hash, exactly as the integrity zome will verify.
   */
  async countersign(decisionId) {
    const decision = idToHash(decisionId);
    const view = await this.caller.call("get_decision", decision);
    if (!view) throw new Error("no such decision");
    const granted = await this.caller.call("countersign", {
      decision,
      approver_sig: this.approverKey.sign(view.request),
    });
    return viewToJson(granted);
  }
}

/** One-paragraph, human-readable description of what is being asked. */
export function describeEvidence(bundle) {
  const byKind = (k) => bundle.records.find((r) => r.kind === k)?.entry;
  const request = byKind("ActionRequest");
  const decision = byKind("ActionDecision");
  const mandate = byKind("TaskMandate")?.mandate;
  const kind = request.kind;
  let what;
  if (kind === "ReadOnlyBrowse") what = "browse (read only)";
  else if (kind.DataAccess) what = `read your ${kind.DataAccess.field}`;
  else {
    const s = kind.Spend;
    what = `spend ${(s.amount / 100).toFixed(2)} ${s.currency.toUpperCase()} at "${s.merchant}" (category ${s.mcc}, ${s.refundable ? "refundable" : "NON-refundable"})`;
  }
  const outcome = typeof decision.outcome === "string" ? decision.outcome : `${Object.keys(decision.outcome)[0]}: ${Object.values(decision.outcome)[0]}`;
  return {
    what,
    tier: decision.tier,
    outcome,
    mandate_purpose: mandate?.purpose,
    mandate_limits: mandate
      ? `up to ${(mandate.max_per_tx / 100).toFixed(2)} per purchase, ${(mandate.max_total / 100).toFixed(2)} in total; already spent ${(decision.spent_so_far / 100).toFixed(2)}`
      : null,
  };
}
