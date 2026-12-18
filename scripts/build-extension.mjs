#!/usr/bin/env node
/**
 * Deterministic, reproducible MV3 build script for Arc PQ Signer.
 * Bundles all extension entrypoints via esbuild with fixed flags and emits
 * SHA-256 checksums for every file in `extension/dist/`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const EXT_DIR = path.join(ROOT, "extension");
const OUT_DIR = process.env.ARC_PQ_OUT_DIR
  ? path.resolve(process.env.ARC_PQ_OUT_DIR)
  : path.join(EXT_DIR, "dist");

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBytes = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBytes, data])), 0);
  return Buffer.concat([len, typeBytes, data, crcBuf]);
}

/**
 * Generates a deterministic RGBA PNG icon (obsidian rounded badge + cobalt quantum ring).
 * Zero external image tools -> byte-for-byte reproducible across OSes.
 */
function generateDeterministicIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const cx = (size - 1) / 2;
  const cy = (size - 1) / 2;
  const rOuter = size * 0.45;
  const rRingOut = size * 0.31;
  const rRingIn = size * 0.21;
  const rCore = size * 0.1;

  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0; // PNG filter type 0
    for (let x = 0; x < size; x++) {
      const dx = x - cx;
      const dy = y - cy;
      const d = Math.hypot(dx, dy);
      const px = rowOff + 1 + x * 4;
      if (d > rOuter) {
        raw[px] = 0; raw[px + 1] = 0; raw[px + 2] = 0; raw[px + 3] = 0;
      } else if (d <= rCore) {
        // Bright cyan core
        raw[px] = 96; raw[px + 1] = 165; raw[px + 2] = 250; raw[px + 3] = 255;
      } else if (d >= rRingIn && d <= rRingOut) {
        // Arc cobalt ring
        raw[px] = 37; raw[px + 1] = 99; raw[px + 2] = 235; raw[px + 3] = 255;
      } else {
        // Obsidian background
        raw[px] = 11; raw[px + 1] = 14; raw[px + 2] = 20; raw[px + 3] = 255;
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;

  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function collectFilesRecursive(dir, base = dir) {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  const out = [];
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...collectFilesRecursive(full, base));
    else out.push(path.relative(base, full).replace(/\\/g, "/"));
  }
  return out;
}

fs.rmSync(OUT_DIR, { recursive: true, force: true });
fs.mkdirSync(path.join(OUT_DIR, "icons"), { recursive: true });

const common = {
  absWorkingDir: ROOT,
  bundle: true,
  minify: false,
  sourcemap: false,
  target: ["chrome120"],
  legalComments: "none",
  charset: "utf8",
  logLevel: "silent",
};

// ESM modules (background SW, offscreen, worker, popup, approve)
await build({
  ...common,
  format: "esm",
  entryPoints: {
    background: path.join(EXT_DIR, "src/background/index.ts"),
    offscreen: path.join(EXT_DIR, "src/offscreen/offscreen.ts"),
    "pq-worker": path.join(EXT_DIR, "src/crypto/pq-worker.ts"),
    popup: path.join(EXT_DIR, "src/ui/popup.ts"),
    approve: path.join(EXT_DIR, "src/ui/approve.ts"),
  },
  outdir: OUT_DIR,
});

// Classic IIFE bundles for content script and MAIN-world inpage provider
await build({
  ...common,
  format: "iife",
  entryPoints: {
    content: path.join(EXT_DIR, "src/content/content.ts"),
    inpage: path.join(EXT_DIR, "src/inpage/inpage.ts"),
  },
  outdir: OUT_DIR,
});

// Static extension assets (normalized LF for cross-OS reproducibility)
const staticCopies = [
  ["manifest.json", "manifest.json"],
  ["src/ui/popup.html", "popup.html"],
  ["src/ui/approve.html", "approve.html"],
  ["src/ui/styles.css", "styles.css"],
  ["src/offscreen/offscreen.html", "offscreen.html"],
];
for (const [srcRel, dstRel] of staticCopies) {
  const content = fs.readFileSync(path.join(EXT_DIR, srcRel), "utf8").replace(/\r\n/g, "\n");
  fs.writeFileSync(path.join(OUT_DIR, dstRel), content, "utf8");
}

for (const sz of [16, 48, 128]) {
  fs.writeFileSync(path.join(OUT_DIR, "icons", `icon${sz}.png`), generateDeterministicIconPng(sz));
}

// Emit SHA256SUMS.txt covering every built file
const files = collectFilesRecursive(OUT_DIR).filter((f) => f !== "SHA256SUMS.txt");
const lines = files.map((rel) => {
  const hash = crypto.createHash("sha256").update(fs.readFileSync(path.join(OUT_DIR, rel))).digest("hex");
  return `${hash}  ${rel}`;
});
fs.writeFileSync(path.join(OUT_DIR, "SHA256SUMS.txt"), lines.join("\n") + "\n", "utf8");

console.log(`Built Arc PQ Signer MV3 extension to ${OUT_DIR} (${files.length} files + SHA256SUMS.txt)`);
