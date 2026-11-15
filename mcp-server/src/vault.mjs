// The blind vault. It holds the real values. The model never sees them: it
// gets placeholder tokens, and the values are substituted only at the moment
// of an outbound call, and only if the chain holds an ExecutionGrant.

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

// Tool-facing field names and the policy's field classes.
export const FIELD_BY_SLUG = {
  full_name: "FullName",
  alias_email: "AliasEmail",
  loyalty_id: "LoyaltyId",
  primary_email: "PrimaryEmail",
  phone: "Phone",
  date_of_birth: "DateOfBirth",
  home_address: "HomeAddress",
  gov_id: "GovId",
  raw_card_number: "RawCardNumber",
};
export const FIELD_SLUGS = Object.keys(FIELD_BY_SLUG);

export const TOKEN_PATTERN = /\{\{(vault:[a-z_]+|spend):[0-9a-f]{4}\}\}/g;

export class Vault {
  /** @param {Record<string, string>} values real values keyed by field slug */
  constructor(values) {
    for (const slug of Object.keys(values)) {
      if (!FIELD_BY_SLUG[slug]) throw new Error(`unknown vault field "${slug}"`);
    }
    this.values = { ...values };
    /** token -> { slug, decisionId } */
    this.tokens = new Map();
  }

  static fromFile(path) {
    return new Vault(JSON.parse(readFileSync(path, "utf8")).fields);
  }

  has(slug) {
    return typeof this.values[slug] === "string" && this.values[slug].length > 0;
  }

  /** Mint a placeholder for a field, tied to the decision that covers it. */
  issue(slug, decisionId) {
    let token;
    do {
      token = `{{vault:${slug}:${randomBytes(2).toString("hex")}}}`;
    } while (this.tokens.has(token));
    this.tokens.set(token, { slug, decisionId });
    return token;
  }

  /** @returns {{slug: string, decisionId: string} | undefined} */
  lookup(token) {
    return this.tokens.get(token);
  }

  /** The real value. Call only on the egress path, after the grant check. */
  reveal(slug) {
    return this.values[slug];
  }

  /**
   * Replace any real value that appears in `text` with a neutral marker.
   * Applied to everything that travels back toward the model, because the
   * other side of an outbound call may echo what it was sent.
   */
  mask(text) {
    let out = String(text);
    const entries = Object.entries(this.values)
      .filter(([, v]) => v)
      .sort((a, b) => b[1].length - a[1].length);
    for (const [slug, value] of entries) {
      out = out.split(value).join(`[hidden:${slug}]`);
      const jsonEscaped = JSON.stringify(value).slice(1, -1);
      if (jsonEscaped !== value) out = out.split(jsonEscaped).join(`[hidden:${slug}]`);
    }
    return out;
  }

  /** True if any real value appears in `text`. */
  leaks(text) {
    return this.mask(text) !== String(text);
  }
}
