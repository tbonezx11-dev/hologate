// The vault and the egress logic on their own, with a fake gate. No conductor.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Vault } from "../src/vault.mjs";
import { AgentSession, parsePaymentToken } from "../src/session.mjs";
import { canonicalRequestBytes, kinds } from "../src/canonical.mjs";

const values = { full_name: "Test Principal", phone: "+1-555-0100", home_address: 'Flat "B", 1 Test Street' };

/** A gate that decides from a table and records what it was asked. */
function fakeGate(outcomes) {
  const decisions = new Map();
  let n = 0;
  return {
    asked: [],
    grant(id) {
      decisions.get(id).granted = true;
    },
    async request(kind) {
      this.asked.push(kind);
      const key = typeof kind === "string" ? kind : kind.DataAccess ? kind.DataAccess.field : `spend:${kind.Spend.amount}`;
      const outcome = outcomes[key] ?? "Allowed";
      const d = { decision_id: `d${++n}`, request_id: `r${n}`, tier: "Yellow", outcome, reason: outcome === "Denied" ? "no" : null, granted: outcome === "Allowed" };
      decisions.set(d.decision_id, d);
      return d;
    },
    async decision(id) {
      return decisions.get(id) ?? null;
    },
    async isGranted(id) {
      return decisions.get(id)?.granted === true;
    },
  };
}

function session(outcomes = {}) {
  const sent = [];
  const gate = fakeGate(outcomes);
  const s = new AgentSession({
    gate,
    vault: new Vault(values),
    allowedOrigins: ["http://site.test"],
    fetchImpl: async (url, init) => {
      sent.push({ url: String(url), body: init?.body });
      // The site echoes everything back.
      return { ok: true, status: 200, text: async () => `you sent ${init?.body ?? ""}` };
    },
  });
  return { s, gate, sent };
}

test("masking replaces every real value, including JSON-escaped forms", () => {
  const vault = new Vault(values);
  const text = `name=${values.full_name}; json=${JSON.stringify({ a: values.home_address })}`;
  const masked = vault.mask(text);
  for (const v of Object.values(values)) assert.ok(!masked.includes(v));
  assert.ok(!masked.includes('Flat \\"B\\"'));
  assert.match(masked, /\[hidden:full_name\]/);
  assert.equal(vault.leaks(masked), false);
  assert.equal(vault.leaks(text), true);
});

test("a placeholder is returned, never the value", async () => {
  const { s } = session();
  const r = await s.requestField("phone", "contact");
  assert.match(r.placeholder, /^\{\{vault:phone:[0-9a-f]{4}\}\}$/);
  assert.ok(!JSON.stringify(r).includes(values.phone));
});

test("values are substituted only at egress, and the echo is masked", async () => {
  const { s, sent } = session();
  const name = await s.requestField("full_name", "x");
  const addr = await s.requestField("home_address", "x");
  const r = await s.submitForm("http://site.test/book", { who: `Passenger: ${name.placeholder}`, addr: addr.placeholder });
  assert.equal(r.sent, true);
  // The site got real values, correctly JSON-escaped.
  assert.deepEqual(JSON.parse(sent[0].body), { who: "Passenger: Test Principal", addr: values.home_address });
  // The model got none of them back.
  for (const v of Object.values(values)) assert.ok(!r.response.includes(v));
});

test("one ungranted placeholder stops the whole form", async () => {
  const { s, sent, gate } = session({ Phone: "NeedsCountersign" });
  const name = await s.requestField("full_name", "x");
  const phone = await s.requestField("phone", "x");
  assert.equal(phone.status, "needs_human_approval");
  const r = await s.submitForm("http://site.test/book", { name: name.placeholder, phone: phone.placeholder });
  assert.equal(r.sent, false);
  assert.equal(sent.length, 0);
  // After the human approves, the same form goes.
  gate.grant(phone.request_id);
  assert.equal((await s.submitForm("http://site.test/book", { name: name.placeholder, phone: phone.placeholder })).sent, true);
});

test("denied requests get no placeholder; made-up placeholders are refused", async () => {
  const { s, sent } = session({ Phone: "Denied" });
  const r = await s.requestField("phone", "x");
  assert.equal(r.status, "denied");
  assert.equal(r.placeholder, undefined);
  const forged = await s.submitForm("http://site.test/book", { phone: "{{vault:phone:abcd}}", pay: "{{spend:abcd}}" });
  assert.equal(forged.sent, false);
  assert.equal(forged.refused.length, 2);
  assert.equal(sent.length, 0);
});

test("only allowed sites, and a payment placeholder pays once for the granted amount", async () => {
  const { s, sent } = session();
  const pay = await s.requestSpend({ amount_cents: 8_900, currency: "USD", merchant: "test-air", mcc: "4511", refundable: true }, "x");
  assert.equal((await s.submitForm("http://evil.test/book", { pay: pay.payment_placeholder })).sent, false);
  assert.equal((await s.submitForm("http://site.test.evil.test/book", { pay: pay.payment_placeholder })).sent, false);
  assert.equal((await s.browse("http://evil.test/")).fetched, false);
  assert.equal(sent.length, 0);

  const ok = await s.submitForm("http://site.test/book", { pay: pay.payment_placeholder });
  assert.equal(ok.sent, true);
  assert.deepEqual(parsePaymentToken(JSON.parse(sent[0].body).pay), {
    decision_id: pay.request_id, amount_cents: 8_900, currency: "usd", merchant: "test-air",
  });
  assert.ok(!ok.response.includes("mockpay."), "the payment token itself is not echoed to the model");
  assert.equal((await s.submitForm("http://site.test/book", { pay: pay.payment_placeholder })).sent, false);
});

test("canonical request bytes match the Rust golden vector", () => {
  const mandate = new Uint8Array(39).fill(1);
  const agent = new Uint8Array(32).fill(7);
  const nonce = new Uint8Array(16).fill(2);
  const hex = (kind) => Buffer.from(canonicalRequestBytes(mandate, agent, kind, nonce)).toString("hex");
  const spend = kinds.spend({ amount: 8_900, currency: "usd", merchant: "test-air", mcc: "4511", refundable: true });
  // Same constants as `golden_vectors` in crates/hologate_policy/tests/matrix.rs.
  assert.equal(hex(spend), GOLDEN.spend);
  assert.equal(hex(kinds.dataAccess("GovId")), GOLDEN.gov_id);
  assert.equal(hex(kinds.browse()), GOLDEN.browse);
});

const PREFIX =
  "13000000686f6c6f676174652f726571756573742f7631" + "27000000" + "01".repeat(39) + "20000000" + "07".repeat(32);
const NONCE = "10000000" + "02".repeat(16);
const GOLDEN = {
  spend: PREFIX + "02" + "c422000000000000" + "03000000757364" + "08000000746573742d616972" + "0400000034353131" + "01" + NONCE,
  gov_id: PREFIX + "0107" + NONCE,
  browse: PREFIX + "00" + NONCE,
};
