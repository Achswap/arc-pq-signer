#!/usr/bin/env node
/**
 * Gate G3 — Reproducible SLH-DSA-SHA2-128s & Vault KDF Benchmark Suite
 * Measures keygen, signing, verification (@noble pure JS vs OpenSSL 3.5+ native),
 * and PBKDF2-SHA-256 (600,000 iterations) vault key derivation latency.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const noblePkg = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "..", "node_modules", "@noble", "post-quantum", "package.json"), "utf8"),
);
const NOBLE_VERSION = noblePkg.version;

const OVERRIDE_ITERS = process.env.BENCH_ITERS ? Number(process.env.BENCH_ITERS) : null;
const msg32 = crypto.createHash("sha256").update("arc-pq-signer-benchmark-v1").digest();
const { publicKey: pk, secretKey: sk } = slh_dsa_sha2_128s.keygen();
const sig = slh_dsa_sha2_128s.sign(msg32, sk, { extraEntropy: false });

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function runBench(name, fn, defaultIters, warmup = 1) {
  const iters = OVERRIDE_ITERS ?? defaultIters;
  for (let w = 0; w < warmup; w++) {
    await fn();
  }
  const samples = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
  const median =
    samples.length % 2 === 1
      ? samples[(samples.length - 1) / 2]
      : (samples[samples.length / 2 - 1] + samples[samples.length / 2]) / 2;
  const row = {
    name,
    iters,
    minMs: Number(samples[0].toFixed(1)),
    medianMs: Number(median.toFixed(1)),
    p95Ms: Number(percentile(samples, 95).toFixed(1)),
    avgMs: Number(avg.toFixed(1)),
    maxMs: Number(samples[samples.length - 1].toFixed(1)),
  };
  console.log(
    `  ${name.padEnd(32)} n=${String(row.iters).padStart(3)}  median=${String(row.medianMs).padStart(8)}ms  p95=${String(row.p95Ms).padStart(8)}ms  min=${row.minMs}ms  max=${row.maxMs}ms`,
  );
  return row;
}

const cpuModel = (os.cpus()[0]?.model ?? "unknown").trim();
console.log(`=== Arc PQ Signer Benchmarks ===`);
console.log(`  CPU:     ${cpuModel} (${os.cpus().length} logical cores, ${os.arch()})`);
console.log(`  OS/RAM:  ${os.platform()} ${os.release()} · ${Math.round(os.totalmem() / 1024 ** 3)} GB RAM`);
console.log(`  Runtime: Node ${process.version}, OpenSSL ${process.versions.openssl}, @noble/post-quantum@${NOBLE_VERSION}`);
console.log("");

await runBench("noble_slh_dsa_keygen", () => slh_dsa_sha2_128s.keygen(), 20, 1);
await runBench("noble_slh_dsa_sign_det_32B", () => slh_dsa_sha2_128s.sign(msg32, sk, { extraEntropy: false }), 10, 1);
await runBench("noble_slh_dsa_sign_hedged_32B", () => slh_dsa_sha2_128s.sign(msg32, sk), 10, 1);
await runBench("noble_slh_dsa_verify_32B", () => slh_dsa_sha2_128s.verify(sig, msg32, pk), 100, 5);

try {
  const osslKp = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
  const osslSig = crypto.sign(null, Buffer.from(msg32), osslKp.privateKey);
  await runBench("openssl_slh_dsa_keygen", () => crypto.generateKeyPairSync("slh-dsa-sha2-128s"), 30, 2);
  await runBench("openssl_slh_dsa_sign_32B", () => crypto.sign(null, Buffer.from(msg32), osslKp.privateKey), 25, 2);
  await runBench("openssl_slh_dsa_verify_32B", () =>
    crypto.verify(null, Buffer.from(msg32), osslKp.publicKey, osslSig),
    100,
    5,
  );
} catch {
  console.log("  (OpenSSL native slh-dsa-sha2-128s not available on this Node version)");
}

// Experimental off-chain FIPS 204 ML-DSA-65 & ML-DSA-87 benchmarks (@noble pure JS vs OpenSSL 3.5+ native)
console.log("");
for (const [label, nobleImpl, osslName] of [
  ["ml_dsa_65", ml_dsa65, "ml-dsa-65"],
  ["ml_dsa_87", ml_dsa87, "ml-dsa-87"],
]) {
  const mKp = nobleImpl.keygen();
  const mSig = nobleImpl.sign(msg32, mKp.secretKey);
  await runBench(`noble_${label}_keygen`, () => nobleImpl.keygen(), 50, 3);
  await runBench(`noble_${label}_sign_32B`, () => nobleImpl.sign(msg32, mKp.secretKey), 50, 3);
  await runBench(`noble_${label}_verify_32B`, () => nobleImpl.verify(mSig, msg32, mKp.publicKey), 100, 5);

  try {
    const oKp = crypto.generateKeyPairSync(osslName);
    const oSig = crypto.sign(null, Buffer.from(msg32), oKp.privateKey);
    await runBench(`openssl_${label}_keygen`, () => crypto.generateKeyPairSync(osslName), 100, 5);
    await runBench(`openssl_${label}_sign_32B`, () => crypto.sign(null, Buffer.from(msg32), oKp.privateKey), 100, 5);
    await runBench(`openssl_${label}_verify_32B`, () =>
      crypto.verify(null, Buffer.from(msg32), oKp.publicKey, oSig),
      100,
      5,
    );
  } catch {
    console.log(`  (OpenSSL native ${osslName} not available on this Node version)`);
  }
}

console.log("");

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
}, 20, 1);
