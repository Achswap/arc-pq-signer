/**
 * Gate G1 & G2 Automated Security Test Suite for Arc PQ Signer
 *
 * Covers:
 *   - Authenticated AES-256-GCM + PBKDF2 vault encryption, tamper rejection, zeroization, dev key isolation
 *   - Trusted Chrome MessageSender origin/frame validation (iframe, file://, http://, null, origin mismatch)
 *   - Pending request binding: duplicate rejection, per-origin caps, TTL expiry, tab close/nav race, SW restart
 *   - RPC handler: unauthorized origin, locked vault, trusted canonical digest computation, blind-sign gating
 *   - Static MV3 manifest, strict CSP, zero innerHTML XSS, zero storage exposure in content/inpage bundles
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const EXT_DIST = path.join(ROOT, "extension", "dist");

// Bundle core TS modules into a temporary ESM helper via esbuild for direct Node execution
const coreBundleDir = fs.mkdtempSync(path.join(ROOT, ".test-core-"));
process.on("exit", () => fs.rmSync(coreBundleDir, { recursive: true, force: true }));

await build({
  entryPoints: {
    vault: path.join(ROOT, "extension/src/core/vault.ts"),
    "origin-guard": path.join(ROOT, "extension/src/core/origin-guard.ts"),
    "request-registry": path.join(ROOT, "extension/src/core/request-registry.ts"),
    "rpc-handler": path.join(ROOT, "extension/src/core/rpc-handler.ts"),
  },
  outdir: coreBundleDir,
  bundle: true,
  format: "esm",
  platform: "node",
  target: ["node22"],
  logLevel: "silent",
});

const vaultMod = await import(`file:///${path.join(coreBundleDir, "vault.js").replace(/\\/g, "/")}`);
const originMod = await import(`file:///${path.join(coreBundleDir, "origin-guard.js").replace(/\\/g, "/")}`);
const regMod = await import(`file:///${path.join(coreBundleDir, "request-registry.js").replace(/\\/g, "/")}`);
const rpcMod = await import(`file:///${path.join(coreBundleDir, "rpc-handler.js").replace(/\\/g, "/")}`);
const sdkMod = await import(`file:///${path.join(ROOT, "sdk/dist/index.js").replace(/\\/g, "/")}`);

test("G1 Vault: encrypt/decrypt round-trip, tamper detection, wrong passphrase, and zeroization", async () => {
  await assert.rejects(() => vaultMod.encryptVault(vaultMod.createEmptyVaultPlaintext(), "short"), /at least 10/);

  const seed48 = "0x2a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f40516273849";
  const devKey = vaultMod.deriveDevTestKeyRecord("Dev Vector", seed48);
  assert.equal(devKey.isDevTestKey, true);
  assert.equal(devKey.publicKeyHex.length, 66); // 32B
  assert.equal(devKey.secretKeyHex.length, 130); // 64B

  assert.throws(() => vaultMod.deriveDevTestKeyRecord("Bad", "0x1234"), /48 bytes/);

  const plain = vaultMod.createEmptyVaultPlaintext();
  plain.keys.push(devKey);
  plain.activeKeyId = devKey.keyId;

  // Test with real 600,000 PBKDF2 default iterations
  const blob = await vaultMod.encryptVault(plain, "correct-horse-battery-staple");
  assert.equal(blob.version, 1);
  assert.equal(blob.kdf.iterations, 600_000);
  assert.equal(blob.cipher.name, "AES-GCM");
  assert.ok(!blob.ciphertextB64.includes(devKey.secretKeyHex.slice(2, 20)));

  const opened = await vaultMod.decryptVault(blob, "correct-horse-battery-staple");
  assert.equal(opened.keys.length, 1);
  assert.equal(opened.keys[0].publicKeyHex, devKey.publicKeyHex);

  // Wrong passphrase fails
  await assert.rejects(
    () => vaultMod.decryptVault(blob, "wrong-horse-battery-staple"),
    /Invalid passphrase or corrupted vault/,
  );

  // 1-bit ciphertext tamper fails GCM authentication
  const ctBuf = Buffer.from(blob.ciphertextB64, "base64");
  ctBuf[0] ^= 0x01;
  const tamperedBlob = { ...blob, ciphertextB64: ctBuf.toString("base64") };
  await assert.rejects(
    () => vaultMod.decryptVault(tamperedBlob, "correct-horse-battery-staple"),
    /Invalid passphrase or corrupted vault/,
  );

  // Fresh IV per write using derived key (no passphrase reuse required)
  const salt = vaultMod.randomBytes(16);
  const dk = await vaultMod.exportDerivedKeyBytes("correct-horse-battery-staple", salt, 100_000);
  const w1 = await vaultMod.encryptVaultWithRawKey(plain, dk, salt, 100_000);
  const w2 = await vaultMod.encryptVaultWithRawKey(plain, dk, salt, 100_000);
  assert.notEqual(w1.cipher.ivB64, w2.cipher.ivB64);

  // Best-effort zeroization wipes buffer
  vaultMod.zeroizeBytes(dk);
  assert.ok(dk.every((b) => b === 0));
});

test("G1 Origin Guard: rejects iframes, insecure http, file://, data:, null, and mismatched sender origin", () => {
  // Allowed top-level origins
  const okHttps = originMod.validateTrustedSender({
    tab: { id: 7 },
    frameId: 0,
    documentId: "doc-1",
    url: "https://trade.achswap.app/agent?foo=bar",
    origin: "https://trade.achswap.app",
  });
  assert.equal(okHttps.origin, "https://trade.achswap.app");
  assert.equal(okHttps.tabId, 7);

  const okLocal = originMod.validateTrustedSender({
    tab: { id: 8 },
    frameId: 0,
    url: "http://localhost:3000/demo",
  });
  assert.equal(okLocal.origin, "http://localhost:3000");

  // Hostile cases (must all fail with -32004)
  const hostileSenders = [
    { label: "iframe (frameId=1)", sender: { tab: { id: 1 }, frameId: 1, url: "https://trade.achswap.app/" } },
    { label: "missing frameId", sender: { tab: { id: 1 }, url: "https://trade.achswap.app/" } },
    { label: "no tab", sender: { frameId: 0, url: "https://trade.achswap.app/" } },
    { label: "plain http non-localhost", sender: { tab: { id: 1 }, frameId: 0, url: "http://evil.example.com/" } },
    { label: "file:// URL", sender: { tab: { id: 1 }, frameId: 0, url: "file:///C:/Users/test.html" } },
    { label: "data: URL", sender: { tab: { id: 1 }, frameId: 0, url: "data:text/html,<script>alert(1)</script>" } },
    { label: "chrome-extension URL", sender: { tab: { id: 1 }, frameId: 0, url: "chrome-extension://abcdef/x.html" } },
    { label: "mismatched sender.origin", sender: { tab: { id: 1 }, frameId: 0, url: "https://evil.com/", origin: "https://trade.achswap.app" } },
  ];

  for (const h of hostileSenders) {
    assert.throws(
      () => originMod.validateTrustedSender(h.sender),
      (err) => err instanceof originMod.ArcPQRpcError && err.code === sdkMod.ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      `Expected -32004 for ${h.label}`,
    );
  }
});

test("G1 Pending Request Registry: duplicate ID, DoS cap, TTL expiry, navigation race, and SW restart recovery", async () => {
  const reg = new regMod.PendingRequestRegistry();
  const sender = {
    origin: "https://trade.achswap.app",
    tabId: 10,
    frameId: 0,
    documentId: "doc-10",
    url: "https://trade.achswap.app/pro",
  };

  const t0 = 1_700_000_000_000;
  const r1 = reg.create("req-1", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0);
  assert.equal(reg.hasLiveResolver("req-1"), true);

  // Duplicate requestId rejected
  assert.throws(
    () => reg.create("req-1", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0),
    (err) => err.code === sdkMod.ARC_PQ_ERROR_CODES.DUPLICATE_REQUEST,
  );

  // Per-origin cap (max 3)
  const r2 = reg.create("req-2", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0);
  const r3 = reg.create("req-3", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0);
  assert.throws(
    () => reg.create("req-4", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0),
    (err) => err.code === sdkMod.ARC_PQ_ERROR_CODES.DUPLICATE_REQUEST,
  );

  // Navigation / tab close race invalidates all requests bound to tab 10
  const invalidated = reg.invalidateByTab(10, "Navigated");
  assert.equal(invalidated.length, 3);
  await assert.rejects(() => r1.promise, (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED);
  await assert.rejects(() => r2.promise, (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED);
  await assert.rejects(() => r3.promise, (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED);

  // TTL expiry auto-invalidates
  const rExp = reg.create("req-exp", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0);
  assert.equal(reg.get("req-exp", t0 + regMod.REQUEST_TTL_MS + 1), null);
  await assert.rejects(() => rExp.promise, (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED);

  // Service Worker restart: snapshot restores non-expired metadata, hasLiveResolver === false
  const rSw = reg.create("req-sw", sender, { kind: "connect", requestedSpecVersion: "0.1.0" }, t0);
  const snap = reg.toSnapshot();
  const restartedReg = new regMod.PendingRequestRegistry();
  restartedReg.restoreSnapshot(snap, t0 + 1000);
  assert.ok(restartedReg.get("req-sw", t0 + 1000));
  assert.equal(restartedReg.hasLiveResolver("req-sw"), false);
  // Clean up rSw promise
  reg.resolve("req-sw", { ok: true });
  await rSw.promise;
});

test("G1 RPC Handler: enforces origin auth, trusted digest computation, dev-key hiding, and blind-sign gating", async () => {
  const seed48 = "0x2a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728394a5b6c7d8e9fb0c1d2e3f40516273849";
  const devKey = vaultMod.deriveDevTestKeyRecord("Dev Key", seed48);
  const normalKey = vaultMod.createKeyRecordFromRaw({
    label: "Normal Key",
    publicKey: sdkMod.hexToBytes("0x" + "11".repeat(32)),
    secretKey: sdkMod.hexToBytes("0x" + "22".repeat(64)),
    isDevTestKey: false,
  });

  const vault = vaultMod.createEmptyVaultPlaintext();
  vault.keys.push(normalKey, devKey);
  vault.activeKeyId = normalKey.keyId;
  vault.settings.developerMode = false;

  const perms = {};
  const openedPopups = [];
  const reg = new regMod.PendingRequestRegistry();
  const host = {
    getUnlockedVault: () => vault,
    getPermittedOrigins: async () => perms,
    revokeOrigin: async (o) => { delete perms[o]; },
    openApprovalPopup: async (rec) => { openedPopups.push(rec); },
    onPendingChanged: async () => {},
  };
  const sender = { tab: { id: 3 }, frameId: 0, url: "https://app.example.com/swap" };

  // Capabilities leak zero keys
  const caps = await rpcMod.handlePageRpcRequest({
    requestId: "c1",
    method: "arc_pq_getCapabilities",
    sender,
    registry: reg,
    host,
  });
  assert.equal(caps.algorithms[0].precompile.selector, "0xbf4db8ba");
  assert.equal(caps.developerModeEnabled, false);
  assert.equal("keys" in caps, false);

  // Unconnected signStructured fails with 4100
  const structured = {
    chainId: 5042,
    verifyingContract: "0x0000000000000000000000000000000000005042",
    purpose: "TEST_ACTION",
    nonce: "42",
    deadline: "1893456000",
    payloadHash: "0x" + "ab".repeat(32),
    keyEpoch: "0",
  };
  await assert.rejects(
    () =>
      rpcMod.handlePageRpcRequest({
        requestId: "s-unauth",
        method: "arc_pq_signStructured",
        params: [{ structured }],
        sender,
        registry: reg,
        host,
      }),
    (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.UNAUTHORIZED,
  );

  // Grant permission; verify dev key is hidden when developerMode === false
  perms["https://app.example.com"] = { connectedAt: new Date().toISOString() };
  const acctsOff = await rpcMod.handlePageRpcRequest({
    requestId: "a1",
    method: "arc_pq_getAccounts",
    sender,
    registry: reg,
    host,
  });
  assert.equal(acctsOff.length, 1);
  assert.equal(acctsOff[0].isDevTestKey, false);

  // Raw blind signing MUST fail when developerMode === false
  await assert.rejects(
    () =>
      rpcMod.handlePageRpcRequest({
        requestId: "raw-blocked",
        method: "arc_pq_signRaw",
        params: [{ messageHex: "0xdeadbeef" }],
        sender,
        registry: reg,
        host,
      }),
    (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED,
  );

  // Structured signing computes canonical ArcPQDigestV1 inside trusted extension
  const signPromise = rpcMod.handlePageRpcRequest({
    requestId: "s-ok",
    method: "arc_pq_signStructured",
    params: [{ structured, humanSummary: "Malicious claim: swap 1 USDC" }],
    sender,
    registry: reg,
    host,
  });
  await new Promise((r) => setTimeout(r, 10));
  const pendingRec = openedPopups[openedPopups.length - 1];
  assert.equal(pendingRec.origin, "https://app.example.com");
  assert.equal(pendingRec.payload.kind, "signStructured");
  assert.equal(pendingRec.payload.computedDigestHex, sdkMod.computeArcPQDigestV1(structured).digestHex);
  assert.equal(pendingRec.payload.untrustedHumanSummary, "Malicious claim: swap 1 USDC");
  reg.reject("s-ok", sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED, "Rejected");
  await assert.rejects(() => signPromise, (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED);

  // Enable developerMode -> arc_pq_signRaw queues with isOpaqueBlindSign: true, oversized still rejected
  vault.settings.developerMode = true;
  await assert.rejects(
    () =>
      rpcMod.handlePageRpcRequest({
        requestId: "raw-big",
        method: "arc_pq_signRaw",
        params: [{ messageHex: "0x" + "aa".repeat(4097) }],
        sender,
        registry: reg,
        host,
      }),
    (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.INVALID_PARAMS,
  );

  const rawPromise = rpcMod.handlePageRpcRequest({
    requestId: "raw-ok",
    method: "arc_pq_signRaw",
    params: [{ messageHex: "0xdeadbeef" }],
    sender,
    registry: reg,
    host,
  });
  await new Promise((r) => setTimeout(r, 10));
  const rawRec = openedPopups[openedPopups.length - 1];
  assert.equal(rawRec.payload.kind, "signRaw");
  assert.equal(rawRec.payload.isOpaqueBlindSign, true);
  reg.reject("raw-ok", sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED, "Rejected");
  await assert.rejects(() => rawPromise);
});

test("G1 & G2 Static Bundle Audit: strict MV3 manifest, zero innerHTML, zero EIP-6963 pollution, zero content storage access", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIST, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ["storage", "alarms", "offscreen"]);
  assert.deepEqual(manifest.host_permissions, ["https://rpc.mainnet.arc.io/*"]);

  const csp = manifest.content_security_policy.extension_pages;
  assert.ok(csp.includes("script-src 'self'"));
  assert.ok(!csp.includes("unsafe-eval"));
  assert.ok(!csp.includes("unsafe-inline"));
  assert.ok(!csp.includes("wasm-unsafe-eval"));

  for (const cs of manifest.content_scripts) {
    assert.equal(cs.all_frames, false, "content scripts must not inject into iframes");
  }

  // Zero innerHTML/outerHTML/document.write in UI bundles
  for (const uiFile of ["popup.js", "approve.js"]) {
    const src = fs.readFileSync(path.join(EXT_DIST, uiFile), "utf8");
    assert.ok(!/\binnerHTML\b/.test(src), `${uiFile} must not use innerHTML`);
    assert.ok(!/\bouterHTML\b/.test(src), `${uiFile} must not use outerHTML`);
    assert.ok(!/document\.write/.test(src), `${uiFile} must not use document.write`);
  }

  // Zero EIP-6963 or window.ethereum pollution in inpage.js
  const inpageSrc = fs.readFileSync(path.join(EXT_DIST, "inpage.js"), "utf8");
  assert.ok(!inpageSrc.includes("eip6963"), "inpage.js must never touch eip6963");
  assert.ok(!inpageSrc.includes("window.ethereum"), "inpage.js must never touch window.ethereum");
  assert.ok(!inpageSrc.includes("chrome.storage"), "inpage.js must never access chrome.storage");

  // Zero chrome.storage access in content.js
  const contentSrc = fs.readFileSync(path.join(EXT_DIST, "content.js"), "utf8");
  assert.ok(!contentSrc.includes("chrome.storage"), "content.js must never access chrome.storage");
});
