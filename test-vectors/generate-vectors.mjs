#!/usr/bin/env node
/**
 * Generates deterministic cross-language FIPS 205 (SLH-DSA-SHA2-128s) +
 * ArcPQDigestV1 test vectors for `@achswap/arc-pq-sdk`, `ArcPQVerifier.sol`,
 * OpenSSL 3.5+, `@noble/post-quantum`, and Arc Mainnet precompile 0x1800...0004.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  ARC_MAINNET_CHAIN_ID,
  ARC_PQ_DOMAIN_TAG_HEX,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  ARC_PQ_VERIFY_SIGNATURE,
  bytesToHex,
  computeArcPQDigestV1,
  encodeVerifySlhDsaCalldata,
} from "../sdk/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.join(__dirname, "slh-dsa-sha2-128s.vectors.json");

const SEED_48 = Uint8Array.from({ length: 48 }, (_, i) => (i * 17 + 0x2a) & 0xff);
const ALT_SEED_48 = Uint8Array.from({ length: 48 }, (_, i) => (i * 31 + 0x99) & 0xff);

function flipByte(bytes, idx, mask = 0x01) {
  const copy = new Uint8Array(bytes);
  copy[idx] ^= mask;
  return copy;
}

function sha256Hex(bytes) {
  return "0x" + crypto.createHash("sha256").update(bytes).digest("hex");
}

console.log("Generating deterministic SLH-DSA-SHA2-128s test vectors (pure JS ~45-60s)...");
const { publicKey: pk, secretKey: sk } = slh_dsa_sha2_128s.keygen(SEED_48);
const { publicKey: altPk } = slh_dsa_sha2_128s.keygen(ALT_SEED_48);

// Vector 1: Canonical ArcPQDigestV1 structured request
const structuredRequest = {
  chainId: ARC_MAINNET_CHAIN_ID,
  verifyingContract: "0x0000000000000000000000000000000000005042",
  purpose: "PLAYGROUND_ATTESTATION",
  nonce: "1",
  deadline: "1893456000",
  payloadHash: "0x" + crypto.createHash("sha256").update("arc-pq-signer-vector-payload-v1").digest("hex"),
  keyEpoch: "0",
};
const structuredDigest = computeArcPQDigestV1(structuredRequest);
const sigStructured = slh_dsa_sha2_128s.sign(structuredDigest.digest, sk, { extraEntropy: false });
const calldataStructured = encodeVerifySlhDsaCalldata(pk, structuredDigest.digest, sigStructured);

// Vector 2: Phase 0 raw 32-byte canonical message (matches PRECOMPILE_VERIFICATION.md)
const msgPhase0 = new Uint8Array(
  crypto.createHash("sha256").update("achswap-quantum-arc-phase0-canonical-v1").digest(),
);
const sigPhase0 = slh_dsa_sha2_128s.sign(msgPhase0, sk, { extraEntropy: false });
const calldataPhase0 = encodeVerifySlhDsaCalldata(pk, msgPhase0, sigPhase0);

// Vector 3: Empty 0-byte message
const msgEmpty = new Uint8Array(0);
const sigEmpty = slh_dsa_sha2_128s.sign(msgEmpty, sk, { extraEntropy: false });
const calldataEmpty = encodeVerifySlhDsaCalldata(pk, msgEmpty, sigEmpty);

// Negative framing vectors (Internal FIPS 205 + Non-empty context)
const sigInternal = slh_dsa_sha2_128s.internal.sign(structuredDigest.digest, sk, { extraEntropy: false });
const sigNonEmptyCtx = slh_dsa_sha2_128s.sign(structuredDigest.digest, sk, {
  extraEntropy: false,
  context: new Uint8Array([0x01]),
});

const vectors = {
  schemaVersion: "1.0.0",
  algorithm: "SLH-DSA-SHA2-128s",
  fips: "FIPS-205",
  framing: "pure-empty-context",
  chainId: ARC_MAINNET_CHAIN_ID,
  precompile: {
    address: ARC_PQ_PRECOMPILE_ADDRESS,
    signature: ARC_PQ_VERIFY_SIGNATURE,
    selector: ARC_PQ_VERIFY_SELECTOR,
  },
  domainTagHex: ARC_PQ_DOMAIN_TAG_HEX,
  deterministicTestKey: {
    warning: "PUBLIC DETERMINISTIC TEST VECTOR KEY — NEVER USE FOR REAL ASSETS",
    seed48Hex: bytesToHex(SEED_48),
    publicKeyHex: bytesToHex(pk),
    altPublicKeyHex: bytesToHex(altPk),
  },
  positiveVectors: [
    {
      id: "VEC-POS-01-STRUCTURED-V1",
      description: "Canonical ArcPQDigestV1 structured request signed deterministically",
      structured: structuredRequest,
      expectedPreimageHex: bytesToHex(structuredDigest.preimage),
      messageHex: structuredDigest.digestHex,
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigStructured),
      signatureSha256: sha256Hex(sigStructured),
      calldataBytes: calldataStructured.length,
      calldataSha256: sha256Hex(calldataStructured),
      expectedValid: true,
    },
    {
      id: "VEC-POS-02-PHASE0-RAW-32B",
      description: "Phase 0 canonical 32-byte digest verified on Arc Mainnet blocks #36906019 & #36906666",
      messageHex: bytesToHex(msgPhase0),
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigPhase0),
      signatureSha256: sha256Hex(sigPhase0),
      calldataBytes: calldataPhase0.length,
      calldataSha256: sha256Hex(calldataPhase0),
      expectedValid: true,
    },
    {
      id: "VEC-POS-03-EMPTY-0B",
      description: "Empty 0-byte message under Pure FIPS 205 empty context",
      messageHex: "0x",
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigEmpty),
      signatureSha256: sha256Hex(sigEmpty),
      calldataBytes: calldataEmpty.length,
      calldataSha256: sha256Hex(calldataEmpty),
      expectedValid: true,
    },
  ],
  negativeVectors: [
    {
      id: "VEC-NEG-01-SIG-BITFLIP",
      description: "1-bit flip at signature byte 0",
      messageHex: structuredDigest.digestHex,
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(flipByte(sigStructured, 0, 0x01)),
      expectedValid: false,
    },
    {
      id: "VEC-NEG-02-MSG-BITFLIP",
      description: "1-bit flip at digest byte 0",
      messageHex: bytesToHex(flipByte(structuredDigest.digest, 0, 0x01)),
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigStructured),
      expectedValid: false,
    },
    {
      id: "VEC-NEG-03-WRONG-PK",
      description: "Valid signature checked against a different 32-byte public key",
      messageHex: structuredDigest.digestHex,
      publicKeyHex: bytesToHex(altPk),
      signatureHex: bytesToHex(sigStructured),
      expectedValid: false,
    },
    {
      id: "VEC-NEG-04-INTERNAL-FRAMING",
      description: "FIPS 205 Internal-mode signature (missing 0x00 || 0x00 Pure prefix)",
      messageHex: structuredDigest.digestHex,
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigInternal),
      expectedValid: false,
    },
    {
      id: "VEC-NEG-05-NON-EMPTY-CTX",
      description: "Pure FIPS 205 signature signed with non-empty context 0x01",
      messageHex: structuredDigest.digestHex,
      publicKeyHex: bytesToHex(pk),
      signatureHex: bytesToHex(sigNonEmptyCtx),
      expectedValid: false,
    },
  ],
};

fs.writeFileSync(OUT_PATH, JSON.stringify(vectors, null, 2) + "\n", "utf8");
console.log(`Wrote ${OUT_PATH} (${fs.statSync(OUT_PATH).size} bytes)`);
