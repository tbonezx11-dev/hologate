// Where HoloGate's local secrets live.
//
// Real use: items in the macOS login Keychain, written by `npm run setup`.
//   service "hologate-agent"      the MCP server's blob: agent key seed, its
//                                 capability secret, an app interface token
//   service "hologate-principal"  the human's blob: principal client key and
//                                 capability secret, approver key seed, token
// Nothing secret is stored in a file.
//
// Tests and the scripted demo: JSON files with mode 0600 in a temp directory
// (HOLOGATE_CREDENTIALS_DIR, or HOLOGATE_CREDENTIALS_FILE for one blob),
// deleted afterwards.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const SECURITY = "/usr/bin/security";
const SERVICE = { agent: "hologate-agent", principal: "hologate-principal" };

function target(name, env) {
  if (!SERVICE[name]) throw new Error(`unknown credentials blob "${name}"`);
  if (name === "agent" && env.HOLOGATE_CREDENTIALS_FILE) return { file: env.HOLOGATE_CREDENTIALS_FILE };
  if (env.HOLOGATE_CREDENTIALS_DIR) return { file: join(env.HOLOGATE_CREDENTIALS_DIR, `${name}.json`) };
  return { service: SERVICE[name], account: env.HOLOGATE_PROFILE ?? "default" };
}

/** Where a blob is kept, for messages. Never includes the secret. */
export function describeStore(name, env = process.env) {
  const t = target(name, env);
  return t.file ? `file ${t.file}` : `macOS Keychain item "${t.service}" (account "${t.account}")`;
}

export function credentialsExist(name, env = process.env) {
  const t = target(name, env);
  if (t.file) return existsSync(t.file);
  const r = spawnSync(SECURITY, ["find-generic-password", "-s", t.service, "-a", t.account], { stdio: "ignore" });
  return r.status === 0;
}

/** @returns {object} the parsed blob */
export function loadCredentials(name, env = process.env) {
  const t = target(name, env);
  if (t.file) return JSON.parse(readFileSync(t.file, "utf8"));
  let out;
  try {
    out = execFileSync(SECURITY, ["find-generic-password", "-s", t.service, "-a", t.account, "-w"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    throw new Error(`No ${describeStore(name, env)}. Run \`npm run setup\` in mcp-server first.`);
  }
  return JSON.parse(Buffer.from(out.trim(), "hex").toString("utf8"));
}

export function saveCredentials(name, blob, env = process.env) {
  const t = target(name, env);
  if (t.file) {
    mkdirSync(join(t.file, ".."), { recursive: true });
    writeFileSync(t.file, JSON.stringify(blob), { mode: 0o600 });
    return;
  }
  // The value goes to `security` on stdin, not on the command line, so it
  // never shows up in the process list.
  const hex = Buffer.from(JSON.stringify(blob), "utf8").toString("hex");
  const command = `add-generic-password -U -s ${t.service} -a ${t.account} -l "HoloGate ${name}" -w ${hex}\n`;
  const result = spawnSync(SECURITY, ["-i"], { input: command, encoding: "utf8" });
  if (result.status !== 0) throw new Error(`could not write the ${describeStore(name, env)}`);
}

/** Write one blob to an explicit temp file (scripted demo only). */
export function saveCredentialsFile(file, blob) {
  writeFileSync(file, JSON.stringify(blob), { mode: 0o600 });
}
