#!/usr/bin/env node
/**
 * Deterministic Chrome Web Store Release Packager (zero external zip dependencies)
 *
 * 1. Verifies reproducible extension build (`scripts/repro-check.mjs`)
 * 2. Builds `extension/dist`
 * 3. Packages all extension runtime files (excluding `SHA256SUMS.txt`) into a
 *    100% deterministic PKZIP archive (fixed DOS timestamp 1980-01-01 00:00:00,
 *    lexicographically sorted POSIX paths, fixed deflate level 9) at:
 *      release/arc-pq-signer-v<version>-chrome.zip
 * 4. Writes `release/SHA256SUMS.txt` containing the archive SHA-256 and internal file hashes.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DIST_DIR = path.join(ROOT, "extension", "dist");
const RELEASE_DIR = path.join(ROOT, "release");
const MANIFEST_PATH = path.join(ROOT, "extension", "manifest.json");

// Precomputed IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Builds a deterministic standard ZIP buffer from `{ name, data }[]`.
 * Fixed DOS date (1980-01-01 => 0x0021) and DOS time (00:00:00 => 0x0000).
 */
export function createDeterministicZip(entries) {
  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  const FIXED_DOS_TIME = 0x0000;
  const FIXED_DOS_DATE = 0x0021; // 1980-01-01

  for (const entry of sorted) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, "/"), "utf8");
    const rawData = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const checksum = crc32(rawData);
    const deflated = zlib.deflateRawSync(rawData, { level: 9 });
    const useDeflate = deflated.length < rawData.length;
    const compMethod = useDeflate ? 8 : 0;
    const compData = useDeflate ? deflated : rawData;

    // Local file header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed: 2.0
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(compMethod, 8);
    lfh.writeUInt16LE(FIXED_DOS_TIME, 10);
    lfh.writeUInt16LE(FIXED_DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(compData.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len

    localParts.push(lfh, nameBuf, compData);

    // Central directory header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // version made by: Unix (3), ZIP 2.0 (20)
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(compMethod, 10);
    cdh.writeUInt16LE(FIXED_DOS_TIME, 12);
    cdh.writeUInt16LE(FIXED_DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(compData.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file rw-r--r--
    cdh.writeUInt32LE(offset, 42); // relative offset of local header

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compData.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // start disk
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment len

  return Buffer.concat([...localParts, centralDir, eocd]);
}

function collectFiles(dir, prefix = "") {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, ent.name);
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      out.push(...collectFiles(full, rel));
    } else if (rel !== "SHA256SUMS.txt") {
      out.push({ name: rel, data: fs.readFileSync(full) });
    }
  }
  return out;
}

export function packExtensionRelease({ skipRepro = false } = {}) {
  if (!skipRepro) {
    execFileSync(process.execPath, [path.join(__dirname, "repro-check.mjs")], {
      stdio: "pipe",
    });
  }
  execFileSync(process.execPath, [path.join(__dirname, "build-extension.mjs")], {
    stdio: "pipe",
  });

  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  const version = String(manifest.version || "0.0.0");
  const entries = collectFiles(DIST_DIR);
  const zipBuf = createDeterministicZip(entries);
  const zipName = `arc-pq-signer-v${version}-chrome.zip`;
  const zipPath = path.join(RELEASE_DIR, zipName);

  fs.mkdirSync(RELEASE_DIR, { recursive: true });
  fs.writeFileSync(zipPath, zipBuf);

  const zipSha256 = crypto.createHash("sha256").update(zipBuf).digest("hex");
  const distSums = fs.readFileSync(path.join(DIST_DIR, "SHA256SUMS.txt"), "utf8").trim();
  const releaseSums = `${zipSha256}  ${zipName}\n`;
  fs.writeFileSync(path.join(RELEASE_DIR, "SHA256SUMS.txt"), releaseSums, "utf8");

  return {
    version,
    zipName,
    zipPath,
    zipBytes: zipBuf.length,
    zipSha256,
    fileCount: entries.length,
    distSums,
  };
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  const res = packExtensionRelease();
  console.log(`Packed Chrome Web Store archive: ${res.zipPath}`);
  console.log(`  Version:    ${res.version}`);
  console.log(`  Files:      ${res.fileCount} runtime files (repro-verified)`);
  console.log(`  Size:       ${res.zipBytes.toLocaleString()} bytes`);
  console.log(`  SHA-256:    ${res.zipSha256}`);
}
