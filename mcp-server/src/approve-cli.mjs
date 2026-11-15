#!/usr/bin/env node
// `npm run approve`: the human's approval prompt.
//
// Lists what the AI agent has asked for that is waiting for a human, shows
// each request as recorded on the chain (not as the agent describes it),
// and asks y/N. A "y" countersigns with the approver key.
//
// It only ever approves from an interactive terminal. With input piped in,
// it lists and exits.

import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import { loadCredentials } from "./credentials.mjs";
import { Caller, cellOf, connectAppWithToken } from "./holochain.mjs";
import { SigningKey, fromHex } from "./keys.mjs";
import { Principal, describeEvidence } from "./principal.mjs";

export async function openPrincipal() {
  const blob = loadCredentials("principal");
  const app = await connectAppWithToken(blob.app_port, fromHex(blob.app_token_hex));
  const principal = new Principal(
    new Caller(app, cellOf(app), {
      key: new SigningKey(fromHex(blob.principal_seed_hex)),
      capSecret: fromHex(blob.principal_cap_secret_hex),
    }),
    new SigningKey(fromHex(blob.approver_seed_hex)),
  );
  return { principal, close: () => app.client.close() };
}

async function main() {
  const { principal, close } = await openPrincipal();
  try {
    const pending = (await principal.pending()).reverse(); // oldest first
    if (pending.length === 0) {
      console.log("Nothing is waiting for your approval.");
      return;
    }
    const interactive = process.stdin.isTTY && process.stdout.isTTY;
    const rl = interactive ? createInterface({ input: process.stdin, output: process.stdout }) : null;
    console.log(`${pending.length} request${pending.length === 1 ? "" : "s"} waiting for your approval.\n`);

    let n = 0;
    for (const item of pending) {
      const d = describeEvidence(await principal.evidence(item.decision_id));
      console.log(`[${++n}/${pending.length}] The agent wants to: ${d.what}`);
      console.log(`      Policy tier: ${d.tier}. Why it is waiting: ${d.outcome}`);
      console.log(`      Under the mandate: "${d.mandate_purpose}"`);
      console.log(`      Mandate limits: ${d.mandate_limits}`);
      console.log(`      Decision id: ${item.decision_id}`);
      if (!rl) {
        console.log("");
        continue;
      }
      const answer = (await rl.question("      Approve this one action? [y/N] ")).trim().toLowerCase();
      if (answer === "y" || answer === "yes") {
        await principal.countersign(item.decision_id);
        console.log("      Approved and countersigned.\n");
      } else {
        console.log("      Not approved. It stays parked.\n");
      }
    }
    rl?.close();
    if (!interactive) console.log("Run this in a terminal to approve or decline.");
  } finally {
    await close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`approve: ${e.message}`);
    process.exit(1);
  });
}
