// Where the MCP server's secrets come from.
//
// Real use: one item in the macOS login Keychain (service "hologate-agent"),
// written by `npm run setup`. Nothing secret is stored in a file.
//
// Tests and the scripted demo: a JSON file in a temp directory, named by
// HOLOGATE_CREDENTIALS_FILE, created with mode 0600 and deleted afterwards.
//
// The blob holds: the agent's ed25519 seed, its capability secret, an app
// interface token, and the non-secret settings that go with them.

import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

export const KEYCHAIN_SERVICE_AGENT = "hologate-agent";
export const KEYCHAIN_SERVICE_PRINCIPAL = "hologate-principal";
const SECURITY = "/usr/bin/security";

/** @returns {object} parsed credentials blob */
export function loadCredentials({ service = KEYCHAIN_SERVICE_AGENT, account = "default", file } = {}) {
  if (file) return JSON.parse(readFileSync(file, "utf8"));
  let out;
  try {
    out = execFileSync(SECURITY, ["find-generic-password", "-s", service, "-a", account, "-w"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    throw new Error(
      `No "${service}" item for account "${account}" in the macOS Keychain. Run \`npm run setup\` in mcp-server first.`,
    );
  }
  return JSON.parse(Buffer.from(out.trim(), "hex").toString("utf8"));
}

/** Write a credentials blob to a temp file (tests and demo only). */
export function saveCredentialsFile(file, blob) {
  writeFileSync(file, JSON.stringify(blob), { mode: 0o600 });
}

/**
 * Store a credentials blob in the login Keychain. The value is sent to
 * `security` on stdin, not on the command line, so it never shows in `ps`.
 */
export function saveCredentialsKeychain(blob, { service = KEYCHAIN_SERVICE_AGENT, account = "default" } = {}) {
  const hex = Buffer.from(JSON.stringify(blob), "utf8").toString("hex");
  const command = `add-generic-password -U -s ${service} -a ${account} -l "HoloGate (${service})" -w ${hex}\n`;
  const result = spawnSync(SECURITY, ["-i"], { input: command, encoding: "utf8" });
  if (result.status !== 0) {
    throw new Error(`could not write to the Keychain (security exited ${result.status})`);
  }
}

export function deleteCredentialsKeychain({ service = KEYCHAIN_SERVICE_AGENT, account = "default" } = {}) {
  spawnSync(SECURITY, ["delete-generic-password", "-s", service, "-a", account], { stdio: "ignore" });
}
