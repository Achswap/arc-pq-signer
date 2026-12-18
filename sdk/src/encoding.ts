import { keccak_256 } from "@noble/hashes/sha3.js";
import {
  ACHSWAP_PQ_ATTEST_SELECTOR,
  ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
  ACHSWAP_PQ_REGISTER_KEY_SELECTOR,
  ARC_PQ_VERIFY_SELECTOR,
  CIRCLE_PQ_GET_REGISTRATION_SELECTOR,
  CIRCLE_PQ_REGISTER_SELECTOR,
  CIRCLE_PQ_REGISTRATION_COUNT_SELECTOR,
  CIRCLE_PQ_REGISTRY_MAINNET,
  CIRCLE_PQ_REVOKE_SELECTOR,
  CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  SLH_DSA_PUBLIC_KEY_BYTES,
  SLH_DSA_SIGNATURE_BYTES,
} from "./constants.js";
import type { CirclePQRegistrationRecord, HexString } from "./types.js";

const HEX_RE = /^0x[0-9a-fA-F]*$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const utf8 = new TextEncoder();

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

/** Validates a 20-byte EVM address and returns its 32-byte ABI-encoded word. */
export function addressWord(address: string, label = "address"): Uint8Array {
  if (typeof address !== "string" || !ADDRESS_RE.test(address)) {
    throw new Error(`Invalid EVM address for ${label}`);
  }
  const raw = hexToBytes(address, label);
  const w = new Uint8Array(32);
  w.set(raw, 12);
  return w;
}

/** Reads an unsigned 256-bit big-endian integer from `bytes[offset..offset+32]`. */
export function readUint256Word(bytes: Uint8Array, offset: number): bigint {
  if (offset < 0 || offset + 32 > bytes.length) {
    throw new Error("ABI word out of bounds");
  }
  let v = 0n;
  for (let i = 0; i < 32; i++) {
    v = (v << 8n) | BigInt(bytes[offset + i]!);
  }
  return v;
}

/** Computes `keccak256(utf8(text))` (identical to Solidity `keccak256(bytes(text))` / `ethers.id(text)`). */
export function keccak256Utf8(text: string): HexString {
  return bytesToHex(keccak_256(utf8.encode(text)));
}

/** Encodes a single-`address` read call (`selector || addressWord(account)`). */
export function encodeAddressArgCall(selector: HexString, account: HexString): HexString {
  const sel = hexToBytes(selector, "selector");
  if (sel.length !== 4) {
    throw new Error("Function selector must be 4 bytes");
  }
  return bytesToHex(concatBytes(sel, addressWord(account, "account")));
}

/** Encodes `PQRegistry.registrationCount(address)` (`0xec2e67c5`). */
export function encodeCirclePQRegistrationCountCalldata(account: HexString): HexString {
  return encodeAddressArgCall(CIRCLE_PQ_REGISTRATION_COUNT_SELECTOR, account);
}

/** Encodes `PQRegistry.getRegistration(address,uint256)` (`0x209c79d5`). */
export function encodeCirclePQGetRegistrationCalldata(account: HexString, index: bigint): HexString {
  return bytesToHex(
    concatBytes(
      hexToBytes(CIRCLE_PQ_GET_REGISTRATION_SELECTOR, "selector"),
      addressWord(account, "account"),
      uint256Word(index),
    ),
  );
}

/**
 * Decodes the ABI-encoded `Registration` struct returned by Circle's `PQRegistry.getRegistration(address,uint256)`.
 */
export function decodeCirclePQRegistrationReturn(
  hex: HexString,
  index: bigint = 0n,
): CirclePQRegistrationRecord {
  const bytes = hexToBytes(hex, "registrationReturn");
  if (bytes.length < 256) {
    throw new Error("Circle PQRegistry getRegistration return data too short");
  }
  const tupleBaseBig = readUint256Word(bytes, 0);
  if (tupleBaseBig > BigInt(bytes.length - 192)) {
    throw new Error("Circle PQRegistry tuple offset out of bounds");
  }
  const base = Number(tupleBaseBig);
  const blockNumber = readUint256Word(bytes, base);
  const timestamp = readUint256Word(bytes, base + 32);
  const isRevocation = readUint256Word(bytes, base + 64) !== 0n;
  const fromEOA = readUint256Word(bytes, base + 96) !== 0n;
  const scheme = bytesToHex(bytes.slice(base + 128, base + 160));
  const relOffBig = readUint256Word(bytes, base + 160);
  if (relOffBig > BigInt(bytes.length - base - 32)) {
    throw new Error("Circle PQRegistry payload offset out of bounds");
  }
  const payloadLenPos = base + Number(relOffBig);
  const payloadLenBig = readUint256Word(bytes, payloadLenPos);
  if (payloadLenBig > BigInt(bytes.length - payloadLenPos - 32)) {
    throw new Error("Circle PQRegistry payload length out of bounds");
  }
  const payloadStart = payloadLenPos + 32;
  const payload = bytesToHex(bytes.slice(payloadStart, payloadStart + Number(payloadLenBig)));
  return {
    index,
    blockNumber,
    timestamp,
    isRevocation,
    fromEOA,
    scheme,
    payload,
  };
}

/**
 * Computes `keccak256(abi.encode(account, bytes32(publicKey)))` matching
 * `AchPQKeyRegistry.registerKey()` Proof-of-Possession `payloadHash`.
 */
export function computeAchSwapRegisterPayloadHash(
  account: HexString,
  publicKey: Uint8Array | HexString,
): HexString {
  const pk = typeof publicKey === "string" ? hexToBytes(publicKey, "publicKey") : publicKey;
  if (pk.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid publicKey length: expected ${SLH_DSA_PUBLIC_KEY_BYTES}, got ${pk.length}`);
  }
  if (pk.every((b) => b === 0)) {
    throw new Error("Refusing to hash all-zero publicKey");
  }
  return bytesToHex(keccak_256(concatBytes(addressWord(account, "account"), pk)));
}

/**
 * Computes `keccak256(abi.encode(account, bytes32(publicKey), userPayloadHash))`
 * matching `AchPQKeyRegistry.computeAttestDigest()` bound payload hash.
 */
export function computeAchSwapAttestPayloadHash(
  account: HexString,
  publicKey: Uint8Array | HexString,
  userPayloadHash: HexString,
): HexString {
  const pk = typeof publicKey === "string" ? hexToBytes(publicKey, "publicKey") : publicKey;
  if (pk.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid publicKey length: expected ${SLH_DSA_PUBLIC_KEY_BYTES}, got ${pk.length}`);
  }
  if (typeof userPayloadHash !== "string" || !BYTES32_RE.test(userPayloadHash)) {
    throw new Error("userPayloadHash must be a 32-byte 0x-prefixed hex string");
  }
  return bytesToHex(
    keccak_256(concatBytes(addressWord(account, "account"), pk, hexToBytes(userPayloadHash, "userPayloadHash"))),
  );
}

/**
 * Encodes `AchPQKeyRegistry.registerKey(bytes publicKey, uint256 deadline, bytes popSignature)` (`0x9c8bcd52`).
 */
export function encodeAchSwapRegisterKeyCalldata(
  publicKey: Uint8Array | HexString,
  deadline: bigint,
  popSignature: Uint8Array | HexString,
): HexString {
  const pk = typeof publicKey === "string" ? hexToBytes(publicKey, "publicKey") : publicKey;
  const sig = typeof popSignature === "string" ? hexToBytes(popSignature, "popSignature") : popSignature;
  if (pk.length !== SLH_DSA_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid publicKey length: expected ${SLH_DSA_PUBLIC_KEY_BYTES}, got ${pk.length}`);
  }
  if (pk.every((b) => b === 0)) {
    throw new Error("Refusing to encode all-zero publicKey for AchPQKeyRegistry");
  }
  if (sig.length !== SLH_DSA_SIGNATURE_BYTES) {
    throw new Error(`Invalid popSignature length: expected ${SLH_DSA_SIGNATURE_BYTES}, got ${sig.length}`);
  }

  const pkPad = padRight32(pk);
  const sigPad = padRight32(sig);
  const offPk = 96n;
  const offSig = offPk + 32n + BigInt(pkPad.length); // 160n

  return bytesToHex(
    concatBytes(
      hexToBytes(ACHSWAP_PQ_REGISTER_KEY_SELECTOR, "selector"),
      uint256Word(offPk),
      uint256Word(deadline),
      uint256Word(offSig),
      uint256Word(BigInt(pk.length)),
      pkPad,
      uint256Word(BigInt(sig.length)),
      sigPad,
    ),
  );
}

/**
 * Encodes `AchPQKeyRegistry.attest(address account, bytes32 payloadHash, uint256 deadline, bytes pqSignature)` (`0x1e892bf3`).
 */
export function encodeAchSwapAttestCalldata(
  account: HexString,
  userPayloadHash: HexString,
  deadline: bigint,
  pqSignature: Uint8Array | HexString,
): HexString {
  if (typeof userPayloadHash !== "string" || !BYTES32_RE.test(userPayloadHash)) {
    throw new Error("userPayloadHash must be a 32-byte 0x-prefixed hex string");
  }
  const sig = typeof pqSignature === "string" ? hexToBytes(pqSignature, "pqSignature") : pqSignature;
  if (sig.length !== SLH_DSA_SIGNATURE_BYTES) {
    throw new Error(`Invalid pqSignature length: expected ${SLH_DSA_SIGNATURE_BYTES}, got ${sig.length}`);
  }

  const sigPad = padRight32(sig);
  return bytesToHex(
    concatBytes(
      hexToBytes(ACHSWAP_PQ_ATTEST_SELECTOR, "selector"),
      addressWord(account, "account"),
      hexToBytes(userPayloadHash, "userPayloadHash"),
      uint256Word(deadline),
      uint256Word(128n),
      uint256Word(BigInt(sig.length)),
      sigPad,
    ),
  );
}

/** Builds a ready-to-send EVM transaction targeting AchSwap's `AchPQKeyRegistry.registerKey`. */
export function buildAchSwapRegisterKeyTx(
  publicKey: HexString,
  deadline: bigint,
  popSignature: HexString,
  options: { registry?: HexString } = {},
): { readonly to: HexString; readonly data: HexString; readonly value: "0x0" } {
  return {
    to: options.registry ?? ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
    data: encodeAchSwapRegisterKeyCalldata(publicKey, deadline, popSignature),
    value: "0x0",
  };
}

/** Builds a ready-to-send EVM transaction targeting AchSwap's `AchPQKeyRegistry.attest`. */
export function buildAchSwapAttestTx(
  account: HexString,
  userPayloadHash: HexString,
  deadline: bigint,
  pqSignature: HexString,
  options: { registry?: HexString } = {},
): { readonly to: HexString; readonly data: HexString; readonly value: "0x0" } {
  return {
    to: options.registry ?? ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
    data: encodeAchSwapAttestCalldata(account, userPayloadHash, deadline, pqSignature),
    value: "0x0",
  };
}
