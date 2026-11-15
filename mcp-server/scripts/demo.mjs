// `npm run demo`: run the Phase 2 scenario, print it step by step, check
// every claim, and leave the logs in ../output/phase2-demo/.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { writeFileSync } from "node:fs";
import { runScenario, verifyScenario } from "./scenario.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const outDir = join(HERE, "../../output/phase2-demo");

console.log("HoloGate Phase 2 demo: MCP server and blind vault. Local only, fake data only.\n");
const run = await runScenario({ outDir, say: (line) => console.log(line) });
const checks = verifyScenario(run);

console.log("\n=== Checks ===");
for (const c of checks) console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.claim}${c.detail ? `  (${c.detail})` : ""}`);
const failed = checks.filter((c) => !c.ok);
console.log(`\n${checks.length - failed.length} of ${checks.length} checks passed.`);
console.log(`Logs: ${outDir}`);

writeFileSync(
  join(outDir, "checks.json"),
  JSON.stringify({ ran_at: new Date().toISOString(), passed: checks.length - failed.length, total: checks.length, checks }, null, 2),
);
process.exit(failed.length === 0 ? 0 : 1);
