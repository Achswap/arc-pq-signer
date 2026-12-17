#!/usr/bin/env node
/**
 * Gate G2 — Reproducible Build Verification
 * Performs two independent clean builds of the MV3 extension into separate
 * temporary directories and asserts 100% byte-for-byte SHA-256 parity.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILD_SCRIPT = path.join(__dirname, "build-extension.mjs");

const dirA = fs.mkdtempSync(path.join(os.tmpdir(), "arc-pq-repro-a-"));
const dirB = fs.mkdtempSync(path.join(os.tmpdir(), "arc-pq-repro-b-"));

try {
  execFileSync(process.execPath, [BUILD_SCRIPT], {
    env: { ...process.env, ARC_PQ_OUT_DIR: dirA },
    stdio: "pipe",
  });
  execFileSync(process.execPath, [BUILD_SCRIPT], {
    env: { ...process.env, ARC_PQ_OUT_DIR: dirB },
    stdio: "pipe",
  });

  const sumsA = fs.readFileSync(path.join(dirA, "SHA256SUMS.txt"), "utf8");
  const sumsB = fs.readFileSync(path.join(dirB, "SHA256SUMS.txt"), "utf8");
  assert.equal(sumsA, sumsB, "Reproducible build mismatch between Build A and Build B!");

  const fileCount = sumsA.trim().split("\n").length;
  console.log(`Reproducible build VERIFIED: ${fileCount}/${fileCount} files matched byte-for-byte.`);
  console.log(sumsA.trim());
} finally {
  fs.rmSync(dirA, { recursive: true, force: true });
  fs.rmSync(dirB, { recursive: true, force: true });
}
