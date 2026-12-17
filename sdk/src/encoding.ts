import {
  ARC_PQ_VERIFY_SELECTOR,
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
