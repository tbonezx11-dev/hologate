// The Phase 2 proof as a test: a scripted model drives the real MCP server
// over stdio, against a real conductor and the mock site. See
// scripts/scenario.mjs for the script and the list of claims.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runScenario, verifyScenario } from "../scripts/scenario.mjs";

test("the model sees only placeholders; the gate holds end to end", { timeout: 150_000 }, async () => {
  const outDir = mkdtempSync(join(tmpdir(), "hg-e2e-"));
  try {
    const run = await runScenario({ outDir });
    const checks = verifyScenario(run);
    const failed = checks.filter((c) => !c.ok);
    assert.deepEqual(failed, [], `failed claims:\n${failed.map((c) => " - " + c.claim).join("\n")}`);
    assert.ok(checks.length >= 50);
  } finally {
    rmSync(outDir, { recursive: true, force: true });
  }
});
