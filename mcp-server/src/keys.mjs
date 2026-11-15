// ed25519 keys using Node's built-in crypto. Keys live in memory; where they
// are loaded from is the caller's concern (see credentials.mjs).

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, randomBytes } from "node:crypto";
import { hashFrom32AndType } from "@holochain/client";

// PKCS#8 wrapper for a raw 32-byte ed25519 seed.
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export class SigningKey {
  /** @param {Uint8Array} seed 32-byte ed25519 seed */
  constructor(seed) {
    if (seed.length !== 32) throw new Error("ed25519 seed must be 32 bytes");
    this.seed = Uint8Array.from(seed);
    this.privateKey = createPrivateKey({
      key: Buffer.concat([PKCS8_PREFIX, Buffer.from(this.seed)]),
      format: "der",
      type: "pkcs8",
    });
    const jwk = createPublicKey(this.privateKey).export({ format: "jwk" });
    /** Raw 32-byte public key. */
    this.publicKey = Uint8Array.from(Buffer.from(jwk.x, "base64url"));
  }

  static generate() {
    const { privateKey } = generateKeyPairSync("ed25519");
    const jwk = privateKey.export({ format: "jwk" });
    return new SigningKey(Buffer.from(jwk.d, "base64url"));
  }

  /** @returns {Uint8Array} 64-byte signature */
  sign(message) {
    return Uint8Array.from(nodeSign(null, Buffer.from(message), this.privateKey));
  }

  /** The 39-byte Holochain AgentPubKey for this key. */
  agentPubKey() {
    return hashFrom32AndType(this.publicKey, "agent");
  }
}

export function randomNonce16() {
  return Uint8Array.from(randomBytes(16));
}

export const toHex = (bytes) => Buffer.from(bytes).toString("hex");
export const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));
