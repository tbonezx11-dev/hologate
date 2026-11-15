// The exact bytes an AI agent signs for a request. Must match
// `canonical_request_bytes` in crates/hologate_policy byte for byte; both
// sides are checked against the same golden vector in their tests.

const DOMAIN = Buffer.from("hologate/request/v1");

const FIELD_TAG = {
  FullName: 0,
  AliasEmail: 1,
  LoyaltyId: 2,
  PrimaryEmail: 3,
  Phone: 4,
  DateOfBirth: 5,
  HomeAddress: 6,
  GovId: 7,
  RawCardNumber: 8,
};

export const FIELD_CLASSES = Object.keys(FIELD_TAG);

function lengthPrefixed(bytes) {
  const len = Buffer.alloc(4);
  len.writeUInt32LE(bytes.length);
  return Buffer.concat([len, Buffer.from(bytes)]);
}

/**
 * @param {Uint8Array} mandateHash raw 39 bytes of the mandate's ActionHash
 * @param {Uint8Array} agentKey raw 32-byte ed25519 public key
 * @param {object|string} kind ActionKind in its wire shape (see kinds below)
 * @param {Uint8Array} nonce 16 bytes
 */
export function canonicalRequestBytes(mandateHash, agentKey, kind, nonce) {
  const parts = [lengthPrefixed(DOMAIN), lengthPrefixed(mandateHash), lengthPrefixed(agentKey)];
  if (kind === "ReadOnlyBrowse") {
    parts.push(Buffer.from([0]));
  } else if (kind.DataAccess) {
    const tag = FIELD_TAG[kind.DataAccess.field];
    if (tag === undefined) throw new Error(`unknown field class ${kind.DataAccess.field}`);
    parts.push(Buffer.from([1, tag]));
  } else if (kind.Spend) {
    const s = kind.Spend;
    const amount = Buffer.alloc(8);
    amount.writeBigUInt64LE(BigInt(s.amount));
    parts.push(
      Buffer.from([2]),
      amount,
      lengthPrefixed(Buffer.from(s.currency, "utf8")),
      lengthPrefixed(Buffer.from(s.merchant, "utf8")),
      lengthPrefixed(Buffer.from(s.mcc, "utf8")),
      Buffer.from([s.refundable ? 1 : 0]),
    );
  } else {
    throw new Error("unknown action kind");
  }
  parts.push(lengthPrefixed(nonce));
  return Uint8Array.from(Buffer.concat(parts));
}

// ActionKind constructors, in the shape the zome's serde enums expect.
export const kinds = {
  browse: () => "ReadOnlyBrowse",
  dataAccess: (field) => ({ DataAccess: { field } }),
  spend: ({ amount, currency, merchant, mcc, refundable }) => ({
    Spend: { amount, currency, merchant, mcc, refundable },
  }),
};
