#!/usr/bin/env node
/**
 * Gate G3 — Reproducible SLH-DSA-SHA2-128s & Vault KDF Benchmark Suite
 * Measures keygen, signing, verification (@noble pure JS vs OpenSSL 3.5+ native),
 * and PBKDF2-SHA-256 (600,000 iterations) vault key derivation latency.
 */

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

const ITERS = Number(process.env.BENCH_ITERS || 3);
const msg32 = crypto.createHash("sha256").update("arc-pq-signer-benchmark-v1").digest();
const { publicKey: pk, secretKey: sk } = slh_dsa_sha2_128s.keygen();
const sig = slh_dsa_sha2_128s.sign(msg32, sk, { extraEntropy: false });

async function runBench(name, fn, iters = ITERS) {
  const samples = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
  const row = {
    name,
    iters,
    minMs: Number(samples[0].toFixed(1)),
    medianMs: Number(samples[Math.floor(samples.length / 2)].toFixed(1)),
    avgMs: Number(avg.toFixed(1)),
    maxMs: Number(samples[samples.length - 1].toFixed(1)),
  };
  console.log(
    `  ${name.padEnd(32)} median=${String(row.medianMs).padStart(8)}ms  min=${row.minMs}ms  max=${row.maxMs}ms`,
  );
  return row;
}

console.log(`=== Arc PQ Signer Benchmarks (Node ${process.version}, OpenSSL ${process.versions.openssl}, iters=${ITERS}) ===`);

await runBench("noble_slh_dsa_keygen", () => slh_dsa_sha2_128s.keygen());
await runBench("noble_slh_dsa_sign_det_32B", () => slh_dsa_sha2_128s.sign(msg32, sk, { extraEntropy: false }));
await runBench("noble_slh_dsa_verify_32B", () => slh_dsa_sha2_128s.verify(sig, msg32, pk));

try {
  const osslKp = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
  const osslSig = crypto.sign(null, Buffer.from(msg32), osslKp.privateKey);
  await runBench("openssl_slh_dsa_keygen", () => crypto.generateKeyPairSync("slh-dsa-sha2-128s"));
  await runBench("openssl_slh_dsa_sign_32B", () => crypto.sign(null, Buffer.from(msg32), osslKp.privateKey));
  await runBench("openssl_slh_dsa_verify_32B", () =>
    crypto.verify(null, Buffer.from(msg32), osslKp.publicKey, osslSig),
  );
} catch {
  console.log("  (OpenSSL native slh-dsa-sha2-128s not available on this Node version)");
}

// Vault PBKDF2-SHA-256 600,000 iterations (OWASP 2023+ recommendation) via WebCrypto
const salt = crypto.randomBytes(16);
const passBytes = new TextEncoder().encode("benchmark-passphrase-not-secret");
await runBench("webcrypto_pbkdf2_sha256_600k", async () => {
  const baseKey = await globalThis.crypto.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveKey"]);
  await globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 600_000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
});
