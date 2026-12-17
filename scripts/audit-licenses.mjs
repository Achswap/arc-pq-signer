#!/usr/bin/env node
/**
 * Gate G2 — Dependency License Audit
 * Inspects every installed package in node_modules/ and asserts all licenses
 * are MIT-compatible permissive licenses.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const NODE_MODULES = path.resolve(__dirname, "..", "node_modules");

const ALLOWED_LICENSES = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
]);

function scanDir(dir, results = []) {
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
    const full = path.join(dir, entry.name);
    if (entry.name.startsWith("@")) {
      scanDir(full, results);
      continue;
    }
    const pkgPath = path.join(full, "package.json");
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
      results.push({
        name: pkg.name,
        version: pkg.version,
        license: typeof pkg.license === "string" ? pkg.license : JSON.stringify(pkg.license),
      });
    }
    const nested = path.join(full, "node_modules");
    if (fs.existsSync(nested)) scanDir(nested, results);
  }
  return results;
}

const packages = scanDir(NODE_MODULES).sort((a, b) => a.name.localeCompare(b.name));
let failed = 0;

for (const p of packages) {
  const ok = ALLOWED_LICENSES.has(p.license);
  if (!ok) failed++;
  console.log(`  [${ok ? "OK" : "FAIL"}] ${p.name}@${p.version} -> ${p.license}`);
}

console.log(`Audited ${packages.length} installed package(s); violations=${failed}`);
process.exit(failed === 0 && packages.length > 0 ? 0 : 1);
