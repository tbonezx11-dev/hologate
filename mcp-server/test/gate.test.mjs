// The Node client against a real conductor: wire shapes, signing, and the
// same guarantees the Rust tests prove, seen from the JavaScript side.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { startStack, standardMandate } from "./harness.mjs";
import { kinds } from "../src/canonical.mjs";
import { AgentGate } from "../src/gate.mjs";
import { Caller, redactSecrets } from "../src/holochain.mjs";
import { describeEvidence } from "../src/principal.mjs";
import { SigningKey } from "../src/keys.mjs";

let s;
before(async () => {
  s = await startStack();
});
after(async () => {
  await s?.stop();
});

const spend = (amount, extra = {}) =>
  kinds.spend({ amount, currency: "usd", merchant: "test-air", mcc: "4511", refundable: true, ...extra });

test("green, yellow and red requests decide as the policy says", async () => {
  const browse = await s.gate.request(kinds.browse());
  assert.deepEqual([browse.tier, browse.outcome, browse.granted], ["Green", "Allowed", true]);

  const phone = await s.gate.request(kinds.dataAccess("Phone"));
  assert.deepEqual([phone.tier, phone.outcome, phone.granted], ["Yellow", "Allowed", true]);

  const ssn = await s.gate.request(kinds.dataAccess("GovId"));
  assert.deepEqual([ssn.tier, ssn.outcome, ssn.granted], ["Red", "NeedsCountersign", false]);

  const email = await s.gate.request(kinds.dataAccess("PrimaryEmail"));
  assert.deepEqual([email.outcome, email.reason, email.granted], ["Denied", "field not allowed by mandate", false]);

  const ok = await s.gate.request(spend(8_900));
  assert.deepEqual([ok.tier, ok.outcome, ok.granted, ok.spent_so_far_cents], ["Yellow", "Allowed", true, 0]);

  const other = await s.gate.request(spend(1_000, { merchant: "test-unknown-shop" }));
  assert.deepEqual([other.outcome, other.reason, other.granted], ["NeedsApproval", "merchant not in mandate", false]);
  assert.equal(other.spent_so_far_cents, 8_900);
});

test("the $380 flight is parked, then granted only by the approver key", async () => {
  const flight = await s.gate.request(spend(38_000));
  assert.deepEqual([flight.tier, flight.outcome, flight.granted], ["Red", "NeedsCountersign", false]);
  assert.equal(await s.gate.isGranted(flight.decision_id), false);

  const pending = await s.principal.pending();
  assert.ok(pending.some((p) => p.decision_id === flight.decision_id));

  const description = describeEvidence(await s.principal.evidence(flight.decision_id));
  assert.match(description.what, /spend 380\.00 USD at "test-air"/);
  assert.equal(description.mandate_purpose, "Book test flight TEST-A to TEST-B");

  const granted = await s.principal.countersign(flight.decision_id);
  assert.equal(granted.granted, true);
  assert.equal(await s.gate.isGranted(flight.decision_id), true);
  assert.ok(!(await s.principal.pending()).some((p) => p.decision_id === flight.decision_id));
});

test("the agent cannot call principal functions or countersign", async () => {
  const flight = await s.gate.request(spend(38_000));
  const agent = s.gate.caller;
  await assert.rejects(agent.call("revoke_mandate", s.gate.mandateHash), /Unauthorized|not authorized/i);
  await assert.rejects(agent.call("pending_decisions", 10), /Unauthorized|not authorized/i);
  await assert.rejects(
    agent.call("countersign", {
      decision: (await agent.call("get_decision", (await import("../src/holochain.mjs")).idToHash(flight.decision_id))).decision,
      approver_sig: s.agentKey.sign(new Uint8Array(39)),
    }),
    /Unauthorized|not authorized/i,
  );
  assert.equal(await s.gate.isGranted(flight.decision_id), false);
});

test("a stranger's key, or a wrong signature on the zome call, is refused", async () => {
  await assert.rejects(s.strangerCaller().call("get_decision", s.gate.mandateHash), /Unauthorized|not authorized/i);

  // Right cap secret and provenance, but the call is signed by another key.
  const impostor = new Caller(s.app, s.cellId, s.agentCreds);
  const other = SigningKey.generate();
  impostor.key = { agentPubKey: () => s.agentKey.agentPubKey(), sign: (m) => other.sign(m) };
  await assert.rejects(impostor.call("get_decision", s.gate.mandateHash), /Authentication/i);
});

test("a tampered or forged request is rejected by validation", async () => {
  const signed = s.gate.signedRequest(spend(100));
  signed.kind = spend(9_000);
  await assert.rejects(s.gate.caller.call("request_action", signed), /agent signature does not verify/);
});

test("an identical signed request cannot be replayed", async () => {
  const signed = s.gate.signedRequest(kinds.browse());
  await s.gate.caller.call("request_action", signed);
  await assert.rejects(s.gate.caller.call("request_action", signed), /already been submitted/);
});

test("a revoked mandate is refused", async () => {
  const agentKey = SigningKey.generate();
  const mandateId = await s.principal.createMandate(s.matrixId, standardMandate(), agentKey.publicKey);
  const capSecret = await s.principal.grantAgent(agentKey.agentPubKey());
  const gate = new AgentGate(new Caller(s.app, s.cellId, { key: agentKey, capSecret }), mandateId);
  assert.equal((await gate.request(kinds.browse())).outcome, "Allowed");
  await s.principal.revokeMandate(mandateId);
  await assert.rejects(gate.request(kinds.browse()), /mandate has been revoked/);
});

test("error text from the conductor never carries the cap secret", async () => {
  const secretHex = Buffer.from(s.agentCreds.capSecret).toString("hex");
  let message = "";
  try {
    await s.gate.caller.call("revoke_mandate", s.gate.mandateHash);
  } catch (e) {
    message = String(e.message);
  }
  assert.ok(message.length > 0);
  assert.ok(!message.includes(secretHex));
  assert.equal(redactSecrets(`x ${secretHex} y`), "x [redacted] y");
});
