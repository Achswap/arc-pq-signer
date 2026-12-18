import {
  ARC_PQ_VERIFY_SELECTOR,
  CIRCLE_PQ_REGISTER_SELECTOR,
  CIRCLE_PQ_REGISTRY_MAINNET,
  CIRCLE_PQ_REVOKE_SELECTOR,
  CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  SLH_DSA_PUBLIC_KEY_BYTES,
  SLH_DSA_SIGNATURE_BYTES,
} from "./constants.js";
import type { HexString } from "./types.js";

const HEX_RE = /^0x[0-9a-fA-F]*$/;

export function isHexString(value: unknown): value is HexString {
  return typeof value === "string" && HEX_RE.test(value) && value.length % 2 === 0;
}

export function hexToBytes(hex: string, label = "value"): Uint8Array {
  if (!isHexString(hex)) {
    throw new Error(`Invalid hex string for ${label}`);
  }
  const body = hex.slice(2);
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(body.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): HexString {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out as HexString;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function uint256Word(value: bigint): Uint8Array {
  if (value < 0n || value > (1n << 256n) - 1n) {
    throw new Error("uint256 out of range");
  }
  const w = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 0; i--) {
    w[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return w;
}

export function padRight32(bytes: Uint8Array): Uint8Array {
  const rem = bytes.length % 32;
  if (rem === 0) return bytes;
  return concatBytes(bytes, new Uint8Array(32 - rem));
}

export function encodeVerifySlhDsaCalldata(
  publicKey: Uint8Array | HexString,
  message: Uint8Array | HexString,
  signature: Uint8Array | HexString,
): Uint8Array {
  const pk = typeof publicKey === "string" ? hexToBytes(publicKey, "publicKey") : publicKey;
  const msg = typeof message === "string" ? hexToBytes(message, "message") : message;
  const sig = typeof signature === "string" ? hexToBytes(signature, "signature") : signature;

  if (pk.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid publicKey length: expected ${SLH_DSA_PUBLIC_KEY_BYTES}, got ${pk.length}`);
  }
  if (sig.length !== SLH_DSA_SIGNATURE_BYTES) {
    throw new Error(`Invalid signature length: expected ${SLH_DSA_SIGNATURE_BYTES}, got ${sig.length}`);
  }

  const selector = hexToBytes(ARC_PQ_VERIFY_SELECTOR, "selector");
  const pkPad = padRight32(pk);
  const msgPad = padRight32(msg);
  const sigPad = padRight32(sig);

  const offPk = 96n;
  const offMsg = offPk + 32n + BigInt(pkPad.length);
  const offSig = offMsg + 32n + BigInt(msgPad.length);

  return concatBytes(
    selector,
    uint256Word(offPk),
    uint256Word(offMsg),
    uint256Word(offSig),
    uint256Word(BigInt(pk.length)),
    pkPad,
    uint256Word(BigInt(msg.length)),
    msgPad,
    uint256Word(BigInt(sig.length)),
    sigPad,
  );
}

export function parseVerifyBoolReturn(hex: string): boolean | null {
  if (!isHexString(hex)) return null;
  const bytes = hexToBytes(hex, "returnData");
  if (bytes.length !== 32) return null;
  for (let i = 0; i < 31; i++) {
    if (bytes[i] !== 0) return null;
  }
  if (bytes[31] === 1) return true;
  if (bytes[31] === 0) return false;
  return null;
}

/**
 * Encodes `PQRegistry.register(bytes32 scheme, bytes payload)` calldata for Circle's
 * official immutable PQRegistry (`0x878231F41DA08c3F5dE43a3dD552634262De2BD8`).
 *
 * Per Circle's `docs/SCHEMES.md`, predefined `SLH-DSA-SHA2-128s` (`0x0000...0200...00010001`)
 * MUST carry the raw 32-byte public key (`PK.seed || PK.root`) with no envelope wrapper.
 */
export function encodeCirclePQRegistryRegisterCalldata(
  publicKey: Uint8Array | HexString,
  scheme: HexString = CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
): HexString {
  const pk = typeof publicKey === "string" ? hexToBytes(publicKey, "publicKey") : publicKey;
  if (pk.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid SLH-DSA-SHA2-128s publicKey length: expected ${SLH_DSA_PUBLIC_KEY_BYTES}, got ${pk.length}`);
  }
  if (pk.every((b) => b === 0)) {
    throw new Error("Refusing to encode all-zero publicKey for Circle PQRegistry");
  }
  const schemeBytes = hexToBytes(scheme, "scheme");
  if (schemeBytes.length !== 32) {
    throw new Error(`Invalid Circle PQRegistry scheme length: expected 32 bytes, got ${schemeBytes.length}`);
  }

  const selector = hexToBytes(CIRCLE_PQ_REGISTER_SELECTOR, "selector");
  return bytesToHex(
    concatBytes(
      selector,
      schemeBytes,
      uint256Word(64n), // dynamic bytes payload offset
      uint256Word(BigInt(pk.length)),
      padRight32(pk),
    ),
  );
}

/** Encodes `PQRegistry.revoke()` calldata (`0xb6549f75`). */
export function encodeCirclePQRegistryRevokeCalldata(): HexString {
  return CIRCLE_PQ_REVOKE_SELECTOR;
}

/** Builds a ready-to-send EVM transaction targeting Circle's official `PQRegistry`. */
export function buildCirclePQRegistryRegisterTx(
  publicKey: HexString,
  options: { registry?: HexString; scheme?: HexString } = {},
): {
  readonly to: HexString;
  readonly data: HexString;
  readonly value: "0x0";
  readonly scheme: HexString;
  readonly publicKey: HexString;
} {
  const scheme = options.scheme ?? CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S;
  const data = encodeCirclePQRegistryRegisterCalldata(publicKey, scheme);
  return {
    to: options.registry ?? CIRCLE_PQ_REGISTRY_MAINNET,
    data,
    value: "0x0",
    scheme,
    publicKey: publicKey.toLowerCase() as HexString,
  };
}
