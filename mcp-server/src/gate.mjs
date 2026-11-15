// The AI agent's side of the gate: sign a request with the agent's own key
// and ask the conductor to decide it. This is the only path the MCP server
// has to the chain, and its capability covers just these two functions.

import { canonicalRequestBytes } from "./canonical.mjs";
import { idToHash, viewToJson } from "./holochain.mjs";
import { randomNonce16 } from "./keys.mjs";

export class AgentGate {
  /**
   * @param {import("./holochain.mjs").Caller} caller the agent's zome-call identity
   * @param {string} mandateId the mandate this agent works under
   */
  constructor(caller, mandateId) {
    this.caller = caller;
    this.key = caller.key;
    this.mandateId = mandateId;
    this.mandateHash = idToHash(mandateId);
  }

  /** Build the signed ActionRequest entry for an action kind. */
  signedRequest(kind, nonce = randomNonce16()) {
    const bytes = canonicalRequestBytes(this.mandateHash, this.key.publicKey, kind, nonce);
    return {
      mandate: this.mandateHash,
      agent_key: Array.from(this.key.publicKey),
      kind,
      nonce: Array.from(nonce),
      agent_sig: this.key.sign(bytes),
    };
  }

  /** Record and decide a request. Returns the decision as plain data. */
  async request(kind) {
    return viewToJson(await this.caller.call("request_action", this.signedRequest(kind)));
  }

  /** Current state of a decision, including whether it has been granted. */
  async decision(decisionId) {
    const view = await this.caller.call("get_decision", idToHash(decisionId));
    return view ? viewToJson(view) : null;
  }

  /** True only if an ExecutionGrant exists for this decision right now. */
  async isGranted(decisionId) {
    return (await this.decision(decisionId))?.granted === true;
  }
}
