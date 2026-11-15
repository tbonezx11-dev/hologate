// What the MCP tools do, independent of MCP itself. One AgentSession sits
// between a model and the outside world:
//
//   model  --tools-->  AgentSession  --signed requests-->  conductor (decides)
//                           |
//                           +--egress (only with an ExecutionGrant)-->  site
//
// Nothing returned from these methods contains a real vault value.

import { randomBytes } from "node:crypto";
import { kinds } from "./canonical.mjs";
import { FIELD_BY_SLUG, TOKEN_PATTERN } from "./vault.mjs";

const STATUS = {
  Allowed: "allowed",
  NeedsApproval: "needs_human_approval",
  NeedsCountersign: "needs_human_approval",
  Denied: "denied",
};

export class AgentSession {
  /**
   * @param {object} o
   * @param {import("./gate.mjs").AgentGate} o.gate
   * @param {import("./vault.mjs").Vault} o.vault
   * @param {string[]} o.allowedOrigins origins outbound calls may go to
   * @param {(line: object) => void} [o.audit] local audit sink (never sees real values)
   * @param {typeof fetch} [o.fetchImpl]
   */
  constructor({ gate, vault, allowedOrigins, audit, fetchImpl }) {
    this.gate = gate;
    this.vault = vault;
    this.allowedOrigins = allowedOrigins.map((o) => new URL(o).origin);
    this.audit = audit ?? (() => {});
    this.fetch = fetchImpl ?? fetch;
    /** spend token -> { decisionId, amount, currency, merchant, mcc, refundable, used } */
    this.spends = new Map();
  }

  // ---------- tools ----------

  /** Ask to use one personal data field. Returns a placeholder, never the value. */
  async requestField(slug, reason) {
    const field = FIELD_BY_SLUG[slug];
    if (!field) return { status: "denied", message: `unknown field "${slug}"` };
    if (!this.vault.has(slug)) return { status: "denied", message: `the vault has no value for "${slug}"` };

    const d = await this.gate.request(kinds.dataAccess(field));
    this.audit({ event: "request_field", field: slug, reason, decision: d });
    const base = { status: STATUS[d.outcome], tier: d.tier.toLowerCase(), request_id: d.decision_id };
    if (d.outcome === "Denied") {
      return { ...base, message: `Refused: ${d.reason}. This cannot be approved; do not retry.` };
    }
    const placeholder = this.vault.issue(slug, d.decision_id);
    if (d.outcome === "Allowed") {
      return { ...base, placeholder, message: "Use the placeholder in submit_form. You will never see the real value." };
    }
    return {
      ...base,
      placeholder,
      message:
        "This needs the human's approval. The placeholder will only work in submit_form after they approve. " +
        "Tell the user what you need and why, then check get_status.",
    };
  }

  /** Ask to make one purchase. Returns a payment placeholder if allowed. */
  async requestSpend({ amount_cents, currency, merchant, mcc, refundable }, reason) {
    const spend = { amount: amount_cents, currency: currency.toLowerCase(), merchant, mcc, refundable };
    const d = await this.gate.request(kinds.spend(spend));
    this.audit({ event: "request_spend", spend, reason, decision: d });
    const base = { status: STATUS[d.outcome], tier: d.tier.toLowerCase(), request_id: d.decision_id };
    if (d.outcome === "Denied") {
      return { ...base, message: `Refused: ${d.reason}. This cannot be approved; do not retry.` };
    }
    let token;
    do {
      token = `{{spend:${randomBytes(2).toString("hex")}}}`;
    } while (this.spends.has(token));
    this.spends.set(token, { decisionId: d.decision_id, ...spend, used: false });
    if (d.outcome === "Allowed") {
      return {
        ...base,
        payment_placeholder: token,
        message: "Use the payment placeholder as the payment field in submit_form. It pays exactly this amount, once.",
      };
    }
    return {
      ...base,
      payment_placeholder: token,
      message:
        (d.reason ? `Outside the mandate: ${d.reason}. ` : "This amount needs the human's countersignature. ") +
        "The placeholder will only work after they approve. Tell the user, then check get_status.",
    };
  }

  /** Has the human approved yet? */
  async getStatus(requestId) {
    let d;
    try {
      d = await this.gate.decision(requestId);
    } catch (e) {
      if (/cannot reach its local conductor/.test(String(e?.message))) throw e;
      d = null;
    }
    if (!d) return { status: "unknown", message: "no such request" };
    const status = d.outcome === "Denied" ? "denied" : d.granted ? "allowed" : "needs_human_approval";
    return { status, tier: d.tier.toLowerCase(), request_id: d.decision_id, granted: d.granted };
  }

  /** Read-only GET of an allowed site. Recorded on the chain as a browse. */
  async browse(url) {
    const target = this.#allowedUrl(url);
    if (!target) return { fetched: false, message: `Refused: ${url} is not an allowed site.` };
    const d = await this.gate.request(kinds.browse());
    if (!d.granted) return { fetched: false, message: `Refused: ${d.reason ?? d.outcome}` };
    const res = await this.fetch(target, { method: "GET" });
    const body = this.vault.mask(await res.text());
    this.audit({ event: "browse", url: target.href, http_status: res.status });
    return { fetched: true, http_status: res.status, body };
  }

  /**
   * POST a JSON form to an allowed site. Placeholders in `fields` are
   * replaced with real values here, and only if every one of them is
   * covered by an ExecutionGrant right now. If any is not, nothing is sent.
   */
  async submitForm(url, fields) {
    const target = this.#allowedUrl(url);
    if (!target) return { sent: false, message: `Refused: ${url} is not an allowed site.` };

    const template = JSON.stringify(fields ?? {});
    const tokens = [...new Set(template.match(TOKEN_PATTERN) ?? [])];
    const refused = [];
    const substitutions = new Map();
    const spendsUsed = [];

    for (const token of tokens) {
      const field = this.vault.lookup(token);
      const spend = this.spends.get(token);
      if (!field && !spend) {
        refused.push({ placeholder: token, reason: "unknown placeholder" });
        continue;
      }
      const decisionId = field ? field.decisionId : spend.decisionId;
      // The grant is checked on the chain at the moment of use, every time.
      let granted = false;
      try {
        granted = await this.gate.isGranted(decisionId);
      } catch (e) {
        refused.push({ placeholder: token, reason: `could not check the grant: ${e.message}` });
        continue;
      }
      if (!granted) {
        refused.push({ placeholder: token, reason: "not granted (waiting for the human, or refused)" });
        continue;
      }
      if (field) {
        substitutions.set(token, this.vault.reveal(field.slug));
      } else if (spend.used) {
        refused.push({ placeholder: token, reason: "this payment placeholder was already used" });
      } else {
        substitutions.set(token, paymentToken(spend));
        spendsUsed.push(spend);
      }
    }

    if (refused.length > 0) {
      this.audit({ event: "submit_form_refused", url: target.href, refused });
      return { sent: false, refused, message: "Nothing was sent." };
    }

    // Substitute inside JSON string values, escaping each value for JSON.
    let body = template;
    for (const [token, value] of substitutions) {
      body = body.split(token).join(JSON.stringify(value).slice(1, -1));
    }
    if (TOKEN_PATTERN.test(body)) {
      TOKEN_PATTERN.lastIndex = 0;
      return { sent: false, message: "Nothing was sent: an unresolved placeholder remained." };
    }
    TOKEN_PATTERN.lastIndex = 0;

    const res = await this.fetch(target, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    const text = await res.text();
    if (res.ok) for (const spend of spendsUsed) spend.used = true;
    this.audit({
      event: "submit_form",
      url: target.href,
      http_status: res.status,
      placeholders: tokens,
    });
    // The site may echo what it received. Mask before anything goes back.
    let masked = this.vault.mask(text);
    for (const value of substitutions.values()) {
      if (value.startsWith(PAYMENT_PREFIX)) masked = masked.split(value).join("[hidden:payment]");
    }
    return { sent: true, http_status: res.status, response: masked };
  }

  #allowedUrl(url) {
    let target;
    try {
      target = new URL(url);
    } catch {
      return null;
    }
    return this.allowedOrigins.includes(target.origin) ? target : null;
  }
}

export const PAYMENT_PREFIX = "mockpay.";

/** The mock payment instrument handed to the mock site: exactly what was granted. */
export function paymentToken(spend) {
  const claim = {
    decision_id: spend.decisionId,
    amount_cents: spend.amount,
    currency: spend.currency,
    merchant: spend.merchant,
  };
  return PAYMENT_PREFIX + Buffer.from(JSON.stringify(claim)).toString("base64url");
}

export function parsePaymentToken(token) {
  if (typeof token !== "string" || !token.startsWith(PAYMENT_PREFIX)) return null;
  try {
    return JSON.parse(Buffer.from(token.slice(PAYMENT_PREFIX.length), "base64url").toString("utf8"));
  } catch {
    return null;
  }
}
