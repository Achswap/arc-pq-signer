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
 * Generates a deterministic 4x-supersampled anti-aliased RGBA PNG icon
 * (obsidian squircle + specular rim + cobalt-to-cyan quantum orbital arc + lattice diamond core).
 * Zero external image tools -> 100% byte-for-byte reproducible across OSes.
 */
function generateDeterministicIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const ss = 4; // 4x4 subpixel supersampling
  const invSs = 1 / ss;
  const invSamples = 1 / (ss * ss);

  // Normalized coordinates in [-1, 1]
  const halfBox = 0.88;
  const cornerR = 0.34;
  const innerHalf = halfBox - cornerR;

  function sdRoundedBox(x, y) {
    const qx = Math.abs(x) - innerHalf;
    const qy = Math.abs(y) - innerHalf;
    return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - cornerR;
  }

  function clamp01(v) {
    return v < 0 ? 0 : v > 1 ? 1 : v;
  }

  function lerp(a, b, t) {
    return a + (b - a) * t;
  }

  // Open orbital arc from startAngle (+0.32 rad) clockwise around to endAngle (-0.64 rad),
  // leaving a crisp ~55-degree gap on the right. True Euclidean SDF gives rounded caps + seamless glow!
  const ringMid = 0.52;
  const ringHalfThick = 0.086;
  const startAngle = 0.32;
  const endAngle = -0.64;
  const capAX = Math.cos(startAngle) * ringMid;
  const capAY = Math.sin(startAngle) * ringMid;
  const nodeX = Math.cos(endAngle) * ringMid;
  const nodeY = Math.sin(endAngle) * ringMid;

  function sdOpenArc(x, y) {
    const ang = Math.atan2(y, x); // [-pi, pi]
    const inGap = ang > endAngle && ang < startAngle;
    if (!inGap) {
      return Math.abs(Math.hypot(x, y) - ringMid) - ringHalfThick;
    }
    const dCapA = Math.hypot(x - capAX, y - capAY) - ringHalfThick;
    const dCapB = Math.hypot(x - nodeX, y - nodeY) - ringHalfThick;
    return Math.min(dCapA, dCapB);
  }

  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0; // PNG filter type 0
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < ss; sy++) {
        const ny = ((y + (sy + 0.5) * invSs) / size) * 2 - 1;
        for (let sx = 0; sx < ss; sx++) {
          const nx = ((x + (sx + 0.5) * invSs) / size) * 2 - 1;
          const sdBox = sdRoundedBox(nx, ny);
          if (sdBox > 0) continue;

          // Base obsidian gradient + top cobalt bloom
          const gy = clamp01((ny + 1) * 0.5);
          let r = lerp(15, 6, gy);
          let g = lerp(23, 10, gy);
          let b = lerp(42, 20, gy);

          const bloomDist = Math.hypot(nx, ny + 0.28);
          const bloom = Math.exp(-bloomDist * bloomDist * 2.6) * 0.42;
          r += 37 * bloom;
          g += 99 * bloom;
          b += 235 * bloom;

          // Specular inner rim along squircle border
          const rimWidth = 0.055;
          if (sdBox > -rimWidth) {
            const rimT = clamp01(1 + sdBox / rimWidth);
            const topLight = lerp(0.36, 0.12, gy) * rimT;
            r = lerp(r, 147, topLight);
            g = lerp(g, 197, topLight);
            b = lerp(b, 253, topLight);
          }

          // Smooth Euclidean SDF orbital arc + rounded end-caps + continuous glow
          const sdArc = sdOpenArc(nx, ny);
          if (sdArc > 0 && sdArc < 0.22) {
            const glow = Math.exp(-sdArc * sdArc * 60) * 0.34;
            r += 56 * glow;
            g += 155 * glow;
            b += 248 * glow;
          }

          if (sdArc <= 0) {
            const gradT = clamp01((nx - ny + 1.4) / 2.8);
            r = lerp(37, 56, gradT);
            g = lerp(99, 189, gradT);
            b = lerp(235, 248, gradT);
            // Crisp specular ridge along arc centerline
            const centerBoost = clamp01(-sdArc / ringHalfThick) * 0.34;
            r = lerp(r, 224, centerBoost);
            g = lerp(g, 242, centerBoost);
            b = lerp(b, 254, centerBoost);
          }

          // Bright orbital terminal node at top-right arc tip
          const dNode = Math.hypot(nx - nodeX, ny - nodeY);
          if (dNode <= 0.12) {
            const tNode = clamp01(1 - dNode / 0.12);
            r = lerp(56, 232, tNode);
            g = lerp(189, 246, tNode);
            b = lerp(248, 255, tNode);
          }

          // Center lattice diamond core (|x| + |y| <= 0.235)
          const dDiamond = Math.abs(nx) + Math.abs(ny);
          if (dDiamond < 0.38) {
            const cGlow = Math.exp(-dDiamond * dDiamond * 22) * 0.4;
            r += 96 * cGlow;
            g += 185 * cGlow;
            b += 250 * cGlow;
          }
          if (dDiamond <= 0.235) {
            const dt = clamp01(1 - dDiamond / 0.235);
            r = lerp(96, 236, dt);
            g = lerp(175, 248, dt);
            b = lerp(250, 255, dt);
          }

          accR += clamp01(r / 255) * 255;
          accG += clamp01(g / 255) * 255;
          accB += clamp01(b / 255) * 255;
          accA += 255;
        }
      }

      const px = rowOff + 1 + x * 4;
      if (accA === 0) {
        raw[px] = 0; raw[px + 1] = 0; raw[px + 2] = 0; raw[px + 3] = 0;
      } else {
        const aNorm = accA * invSamples;
        // Unpremultiply so edges blend cleanly without dark halos
        const invAlpha = 255 / accA;
        raw[px] = Math.round(accR * invAlpha);
        raw[px + 1] = Math.round(accG * invAlpha);
        raw[px + 2] = Math.round(accB * invAlpha);
        raw[px + 3] = Math.round(aNorm);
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
