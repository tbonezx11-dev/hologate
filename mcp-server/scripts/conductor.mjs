// Start a local, network-less Holochain conductor with the HoloGate hApp
// installed. Needs `hc` and `holochain` on PATH (run inside `nix develop`).
//
// As a library: `const c = await startConductor(); ...; await c.stop()`.
// As a script:  `npm run conductor` keeps it running until Ctrl-C and
// prints the ports.

import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, existsSync, rmSync } from "node:fs";
import { connectAdmin, issueReusableAppToken } from "../src/holochain.mjs";
import { credentialsExist, describeStore, loadCredentials, saveCredentials } from "../src/credentials.mjs";
import { toHex } from "../src/keys.mjs";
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
 * @param {{dataDir?: string, adminPort?: number, appPort?: number, quiet?: boolean}} [options]
 *   `dataDir` keeps the chain between runs (the second start reuses it); by
 *   default a temp dir is used and removed on stop.
 */
export async function startConductor(options = {}) {
  if (!existsSync(HAPP_PATH)) {
    throw new Error(`${HAPP_PATH} not found. Run \`npm run build:happ\` in the repo root first.`);
  }
  const temp = !options.dataDir;
  // Short path: the keystore uses a unix socket, which has a length limit.
  const root = options.dataDir ?? mkdtempSync(join(tmpdir(), "hg-"));
  mkdirSync(root, { recursive: true });
  const adminPort = options.adminPort ?? (await freePort());
  const appPort = options.appPort ?? (await freePort());

  // `hc sandbox` records what it created in a `.hc` file in its working
  // directory. If that exists, run the same conductor again.
  const existing = existsSync(join(root, ".hc"));
  const args = existing
    ? ["sandbox", "--piped", `-f=${adminPort}`, "run", "0"]
    : [
        "sandbox", "--piped", `-f=${adminPort}`,
        "generate", HAPP_PATH,
        "-a", APP_ID,
        "--in-process-lair",
        "--root", root,
        `-r=${appPort}`,
        "network", "mem",
      ];
  const child = spawn("hc", args, { cwd: root, stdio: ["pipe", "pipe", "pipe"], detached: true });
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

  if (existing) {
    // App interfaces are not kept across restarts; attach ours again.
    const admin = await connectAdmin(adminPort);
    try {
      const open = await admin.listAppInterfaces();
      if (!open.some((i) => (i.port ?? i) === appPort)) {
        await admin.attachAppInterface({ port: appPort, allowed_origins: "*" });
      }
    } finally {
      await admin.client.close();
    }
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

/**
 * App interface tokens do not survive a conductor restart. Give each stored
 * credentials blob a fresh one so the MCP server and the approval CLI can
 * connect again. Run by the human, who is the one with admin access.
 */
export async function refreshStoredTokens(conductor) {
  const admin = await connectAdmin(conductor.adminPort);
  const refreshed = [];
  try {
    for (const name of ["agent", "principal"]) {
      if (!credentialsExist(name)) continue;
      const blob = loadCredentials(name);
      blob.app_port = conductor.appPort;
      blob.app_token_hex = toHex(await issueReusableAppToken(admin, conductor.appId));
      saveCredentials(name, blob);
      refreshed.push(describeStore(name));
    }
  } finally {
    await admin.client.close();
  }
  return refreshed;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // Long-lived mode: the chain is kept in a data directory and the ports
  // are fixed, so stored credentials keep working across restarts.
  const dataDir = process.env.HOLOGATE_DATA_DIR ?? join(REPO_ROOT, ".run/conductor");
  const c = await startConductor({
    dataDir,
    adminPort: Number(process.env.HOLOGATE_ADMIN_PORT ?? 4480),
    appPort: Number(process.env.HOLOGATE_APP_PORT ?? 4481),
    quiet: true,
  });
  console.error(`HoloGate conductor running. admin port ${c.adminPort}, app port ${c.appPort}, data in ${c.root}`);
  for (const where of await refreshStoredTokens(c)) console.error(`Refreshed the app token in the ${where}.`);
  console.error("Ctrl-C to stop.");
  const bye = async () => {
    await c.stop();
    process.exit(0);
  };
  process.on("SIGINT", bye);
  process.on("SIGTERM", bye);
}
