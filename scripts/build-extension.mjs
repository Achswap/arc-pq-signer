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

// Official AchSwap orbital-A symbol polygon (viewBox 0 0 1203 940)
const ACHSWAP_SYMBOL_PTS = [
  [59, 702], [58, 768], [79, 816], [118, 851], [189, 877], [322, 881], [471, 851],
  [630, 792], [776, 716], [873, 883], [1061, 883], [911, 622], [1034, 507], [1109, 404],
  [1146, 303], [1147, 265], [1137, 225], [1118, 195], [1081, 165], [986, 137], [850, 141],
  [692, 180], [704, 200], [794, 177], [875, 167], [939, 169], [985, 180], [1019, 199],
  [1042, 229], [1048, 271], [1038, 311], [986, 394], [890, 487], [786, 561], [645, 637],
  [508, 690], [379, 720], [273, 724], [200, 704], [169, 677], [155, 639], [161, 592],
  [182, 547], [229, 484], [279, 434], [424, 327], [225, 680], [281, 692], [410, 682],
  [583, 383], [695, 575], [833, 490], [584, 56], [450, 288], [314, 379], [198, 480],
  [107, 592], [78, 645],
];

function pointInPolygon(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const xi = pts[i][0], yi = pts[i][1];
    const xj = pts[j][0], yj = pts[j][1];
    if ((yi > py) !== (yj > py) && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi) {
      inside = !inside;
    }
  }
  return inside;
}

/**
 * Generates a deterministic 4x-supersampled anti-aliased RGBA PNG icon:
 * white AchSwap orbital-A symbol on a #003579 rounded app icon field (exact 1203:940 aspect).
 * Zero external image tools -> 100% byte-for-byte reproducible across OSes.
 */
function generateDeterministicIconPng(size) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const ss = 4; // 4x4 subpixel supersampling
  const invSs = 1 / ss;
  const invSamples = 1 / (ss * ss);

  // Rounded app icon squircle in normalized [-1, 1]
  const halfBox = 0.96;
  const cornerR = 0.42;
  const innerHalf = halfBox - cornerR;

  function sdRoundedBox(x, y) {
    const qx = Math.abs(x) - innerHalf;
    const qy = Math.abs(y) - innerHalf;
    return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - cornerR;
  }

  // Fit 1203x940 symbol centered with generous margin inside the icon
  const symbolSpan = 0.78; // occupies 78% of icon width
  const scale = (symbolSpan * 2) / 1203;
  const cxSvg = 1203 / 2;
  const cySvg = 940 / 2;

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

          // Map normalized [-1,1] back to SVG viewBox (1203x940) preserving exact aspect ratio
          const ux = nx / scale + cxSvg;
          const uy = ny / scale + cySvg;

          if (ux >= 50 && ux <= 1155 && uy >= 50 && uy <= 890 && pointInPolygon(ux, uy, ACHSWAP_SYMBOL_PTS)) {
            // Pure white symbol (#FFFFFF)
            accR += 255;
            accG += 255;
            accB += 255;
          } else {
            // Canonical AchSwap Blue (#003579)
            accR += 0;
            accG += 53;
            accB += 121;
          }
          accA += 255;
        }
      }

      const px = rowOff + 1 + x * 4;
      if (accA === 0) {
        raw[px] = 0; raw[px + 1] = 0; raw[px + 2] = 0; raw[px + 3] = 0;
      } else {
        const aNorm = accA * invSamples;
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
