// Start a local, network-less Holochain conductor with the HoloGate hApp
// installed. Needs `hc` and `holochain` on PATH (run inside `nix develop`).
//
// As a library: `const c = await startConductor(); ...; await c.stop()`.
// As a script:  `npm run conductor` keeps it running until Ctrl-C and
// prints the ports.

import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(HERE, "../..");
export const HAPP_PATH = join(REPO_ROOT, "workdir/hologate.happ");
export const APP_ID = "hologate";

function freePort() {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.on("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => ok(port));
    });
  });
}

/**
 * @param {{dataDir?: string, quiet?: boolean}} [options] `dataDir` keeps the
 *   chain between runs; by default a temp dir is used and removed on stop.
 */
export async function startConductor(options = {}) {
  if (!existsSync(HAPP_PATH)) {
    throw new Error(`${HAPP_PATH} not found. Run \`npm run build:happ\` in the repo root first.`);
  }
  const temp = !options.dataDir;
  // Short path: the keystore uses a unix socket, which has a length limit.
  const root = options.dataDir ?? mkdtempSync(join(tmpdir(), "hg-"));
  mkdirSync(root, { recursive: true });
  const adminPort = await freePort();
  const appPort = await freePort();

  const child = spawn(
    "hc",
    [
      "sandbox", "--piped", `-f=${adminPort}`,
      "generate", HAPP_PATH,
      "-a", APP_ID,
      "--in-process-lair",
      "--root", root,
      `-r=${appPort}`,
      "network", "mem",
    ],
    { cwd: root, stdio: ["pipe", "pipe", "pipe"], detached: true },
  );
  // Throwaway passphrase for the sandbox's own keystore. Not a secret that
  // protects anything outside this temp sandbox.
  child.stdin.end("sandbox-only\n");

  let log = "";
  const ready = new Promise((ok, fail) => {
    const onData = (chunk) => {
      const text = chunk.toString();
      log += text;
      if (!options.quiet) process.stderr.write(text.replace(/^/gm, "[conductor] "));
      if (/Conductor launched/.test(log)) ok();
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => fail(new Error(`conductor exited (${code}) before it was ready:\n${log.slice(-2000)}`)));
    setTimeout(() => fail(new Error(`conductor not ready after 60s:\n${log.slice(-2000)}`)), 60_000);
  });
  try {
    await ready;
  } catch (e) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {}
    throw e;
  }

  let stopped = false;
  // Never leave a conductor behind, even if this process dies unexpectedly.
  const killGroup = () => {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {}
  };
  process.on("exit", killGroup);
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    process.off("exit", killGroup);
    try {
      process.kill(-child.pid, "SIGTERM"); // hc and the holochain it started
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {}
    if (temp) rmSync(root, { recursive: true, force: true });
  };
  return { adminPort, appPort, appId: APP_ID, root, stop };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dataDir = process.env.HOLOGATE_DATA_DIR;
  const c = await startConductor({ dataDir, quiet: true });
  console.error(`HoloGate conductor running. admin port ${c.adminPort}, app port ${c.appPort}, data in ${c.root}`);
  console.error("Ctrl-C to stop.");
  console.log(JSON.stringify({ adminPort: c.adminPort, appPort: c.appPort, appId: c.appId }));
  const bye = async () => {
    await c.stop();
    process.exit(0);
  };
  process.on("SIGINT", bye);
  process.on("SIGTERM", bye);
}
