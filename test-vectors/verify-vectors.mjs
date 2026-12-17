#!/usr/bin/env node
/**
 * Cross-language verifier for `test-vectors/slh-dsa-sha2-128s.vectors.json`.
 *
 * Verifies every positive and negative vector across:
 *   1. `@achswap/arc-pq-sdk` (canonical ArcPQDigestV1 + precompile ABI encoding)
 *   2. `@noble/post-quantum@0.5.4` (pure JS FIPS 205)
 *   3. Node.js OpenSSL 3.5+ native C `slh-dsa-sha2-128s` (when available)
 *   4. Optional `--live` read-only `eth_call` against Arc Mainnet `0x1800...0004`
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import {
  bytesToHex,
  computeArcPQDigestV1,
  encodeVerifySlhDsaCalldata,
  hexToBytes,
  verifyOnArcPrecompile,
} from "../sdk/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_PATH = path.join(__dirname, "slh-dsa-sha2-128s.vectors.json");
const LIVE = process.argv.includes("--live");

function sha256Hex(bytes) {
  return "0x" + crypto.createHash("sha256").update(bytes).digest("hex");
}

function getOpenSslSpkiPrefix() {
  try {
    const kp = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
    const spki = kp.publicKey.export({ type: "spki", format: "der" });
    return spki.subarray(0, spki.length - 32);
  } catch {
    return null;
  }
}

const spkiPrefix = getOpenSslSpkiPrefix();
const vectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));

console.log(`Loaded ${vectors.positiveVectors.length} positive and ${vectors.negativeVectors.length} negative vectors`);
console.log(`OpenSSL ${process.versions.openssl} SLH-DSA-SHA2-128s native verify: ${spkiPrefix ? "ENABLED" : "UNAVAILABLE"}`);
console.log(`Live Arc Mainnet read-only eth_call check: ${LIVE ? "ENABLED" : "OFF (pass --live to enable)"}`);

function verifyOpenSsl(pkBytes, msgBytes, sigBytes) {
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(pkBytes)]),
    format: "der",
    type: "spki",
  });
  return crypto.verify(null, Buffer.from(msgBytes), pubKey, Buffer.from(sigBytes));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let checked = 0;

for (const v of [...vectors.positiveVectors, ...vectors.negativeVectors]) {
  const pk = hexToBytes(v.publicKeyHex, "publicKey");
  const msg = hexToBytes(v.messageHex, "message");
  const sig = hexToBytes(v.signatureHex, "signature");

  if (v.structured) {
    const computed = computeArcPQDigestV1(v.structured);
    assert.equal(bytesToHex(computed.preimage), v.expectedPreimageHex, `${v.id}: preimage mismatch`);
    assert.equal(computed.digestHex, v.messageHex, `${v.id}: digest mismatch`);
  }

  const calldata = encodeVerifySlhDsaCalldata(pk, msg, sig);
  if (v.calldataBytes !== undefined) {
    assert.equal(calldata.length, v.calldataBytes, `${v.id}: calldata byte length mismatch`);
  }
  if (v.calldataSha256) {
    assert.equal(sha256Hex(calldata), v.calldataSha256, `${v.id}: calldata sha256 mismatch`);
  }

  const nobleOk = slh_dsa_sha2_128s.verify(sig, msg, pk);
  assert.equal(nobleOk, v.expectedValid, `${v.id}: @noble verify expected ${v.expectedValid}, got ${nobleOk}`);

  let osslStatus = "skipped";
  if (spkiPrefix) {
    const osslOk = verifyOpenSsl(pk, msg, sig);
    assert.equal(osslOk, v.expectedValid, `${v.id}: OpenSSL verify expected ${v.expectedValid}, got ${osslOk}`);
    osslStatus = String(osslOk);
  }

  let liveStatus = "skipped";
  if (LIVE) {
    await sleep(300);
    const live = await verifyOnArcPrecompile({ publicKey: pk, message: msg, signature: sig });
    assert.equal(live.isOnChainAttestation, false);
    assert.equal(live.verified, v.expectedValid, `${v.id}: Arc Mainnet eth_call expected ${v.expectedValid}, got ${live.verified}`);
    liveStatus = String(live.verified);
  }

  checked++;
  console.log(`  [PASS] ${v.id.padEnd(28)} noble=${nobleOk} openssl=${osslStatus} live=${liveStatus}`);
}

console.log(`All ${checked} cross-language test vectors verified.`);
