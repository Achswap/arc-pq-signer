import { keccak_256 } from "@noble/hashes/sha3.js";
import { ARC_PQ_DOMAIN_STRING } from "./constants.js";
import { bytesToHex, concatBytes, hexToBytes, uint256Word } from "./encoding.js";
import type { ArcPQStructuredRequest, HexString } from "./types.js";

const UINT256_DECIMAL_RE = /^(0|[1-9][0-9]{0,77})$/;
const MAX_UINT256 = (1n << 256n) - 1n;
const PURPOSE_ASCII_RE = /^[\x20-\x7e]{1,64}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

const utf8 = new TextEncoder();

export const ARC_PQ_DOMAIN_TAG_BYTES = keccak_256(utf8.encode(ARC_PQ_DOMAIN_STRING));
export const ARC_PQ_DOMAIN_TAG_HEX: HexString = bytesToHex(ARC_PQ_DOMAIN_TAG_BYTES);

function parseUint256String(raw: unknown, field: string): bigint {
  if (typeof raw !== "string" || !UINT256_DECIMAL_RE.test(raw)) {
    throw new Error(`${field} must be a canonical decimal uint256 string`);
  }
  const value = BigInt(raw);
  if (value < 0n || value > MAX_UINT256) {
    throw new Error(`${field} exceeds uint256 bounds`);
  }
  return value;
}

export interface ValidatedStructuredRequest {
  readonly chainId: number;
  readonly verifyingContract: HexString;
  readonly purpose: string;
  readonly nonce: bigint;
  readonly deadline: bigint;
  readonly payloadHash: HexString;
  readonly keyEpoch: bigint;
  readonly decodedFields?: Readonly<Record<string, string>>;
}

export function validateStructuredRequest(
  req: unknown,
): ValidatedStructuredRequest {
  if (!req || typeof req !== "object") {
    throw new Error("structured request must be an object");
  }
  const r = req as Record<string, unknown>;
  const rawChainId = r.chainId;
  const rawVerifyingContract = r.verifyingContract;
  const rawPurpose = r.purpose;
  const rawNonce = r.nonce;
  const rawDeadline = r.deadline;
  const rawPayloadHash = r.payloadHash;
  const rawKeyEpoch = r.keyEpoch;
  const rawDecodedFields = r.decodedFields;

  if (
    typeof rawChainId !== "number" ||
    !Number.isInteger(rawChainId) ||
    rawChainId <= 0 ||
    rawChainId > Number.MAX_SAFE_INTEGER
  ) {
    throw new Error("chainId must be a positive safe integer");
  }

  if (typeof rawVerifyingContract !== "string" || !ADDRESS_RE.test(rawVerifyingContract)) {
    throw new Error("verifyingContract must be a 20-byte 0x-prefixed hex address");
  }

  if (typeof rawPurpose !== "string" || !PURPOSE_ASCII_RE.test(rawPurpose)) {
    throw new Error("purpose must be 1..64 printable ASCII characters");
  }

  const nonce = parseUint256String(rawNonce, "nonce");
  const deadline = parseUint256String(rawDeadline, "deadline");

  if (typeof rawPayloadHash !== "string" || !BYTES32_RE.test(rawPayloadHash)) {
    throw new Error("payloadHash must be a 32-byte 0x-prefixed hex string");
  }

  const keyEpoch = parseUint256String(rawKeyEpoch, "keyEpoch");

  let decodedFields: Record<string, string> | undefined;
  if (rawDecodedFields !== undefined) {
    if (!rawDecodedFields || typeof rawDecodedFields !== "object" || Array.isArray(rawDecodedFields)) {
      throw new Error("decodedFields must be a string-to-string record");
    }
    const entries = Object.entries(rawDecodedFields as Record<string, unknown>);
    if (entries.length > 16) {
      throw new Error("decodedFields may contain at most 16 entries");
    }
    decodedFields = Object.create(null) as Record<string, string>;
    for (const [k, v] of entries) {
      if (k.length === 0 || k.length > 64 || typeof v !== "string" || v.length > 256) {
        throw new Error("decodedFields keys (<=64) and values (<=256) must be bounded strings");
      }
      decodedFields[k] = v;
    }
  }

  return {
    chainId: rawChainId,
    verifyingContract: rawVerifyingContract.toLowerCase() as HexString,
    purpose: rawPurpose,
    nonce,
    deadline,
    payloadHash: rawPayloadHash.toLowerCase() as HexString,
    keyEpoch,
    ...(decodedFields ? { decodedFields } : {}),
  };
}

/**
 * Computes the canonical 256-byte ABI preimage and 32-byte keccak256 digest
 * matching Solidity's `ArcPQVerifier.computeDigestV1(...)` byte-for-byte.
 */
export function computeArcPQDigestV1(
  request: ArcPQStructuredRequest,
): { preimage: Uint8Array; digest: Uint8Array; digestHex: HexString; validated: ValidatedStructuredRequest } {
  const v = validateStructuredRequest(request);
  const addrBytes = hexToBytes(v.verifyingContract, "verifyingContract");
  const addrWord = new Uint8Array(32);
  addrWord.set(addrBytes, 12);

  const purposeHash = keccak_256(utf8.encode(v.purpose));
  const payloadHashBytes = hexToBytes(v.payloadHash, "payloadHash");

  const preimage = concatBytes(
    ARC_PQ_DOMAIN_TAG_BYTES,
    uint256Word(BigInt(v.chainId)),
    addrWord,
    purposeHash,
    uint256Word(v.nonce),
    uint256Word(v.deadline),
    payloadHashBytes,
    uint256Word(v.keyEpoch),
  );

  const digest = keccak_256(preimage);
  return {
    preimage,
    digest,
    digestHex: bytesToHex(digest),
    validated: v,
  };
}
