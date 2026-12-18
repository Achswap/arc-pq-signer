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
    approve: path.join(ROOT, "extension/src/ui/approve.ts"),
    background: path.join(ROOT, "extension/src/background/index.ts"),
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
const approveMod = await import(`file:///${path.join(coreBundleDir, "approve.js").replace(/\\/g, "/")}`);
const sdkMod = await import(`file:///${path.join(ROOT, "sdk/dist/index.js").replace(/\\/g, "/")}`);
const BACKGROUND_BUNDLE_URL = `file:///${path.join(coreBundleDir, "background.js").replace(/\\/g, "/")}`;

let bgInstanceSeq = 0;

/**
 * Boots an isolated instance of the real MV3 background service worker with a controllable Chrome API mock.
 */
async function bootMockBackground(opts = {}) {
  const extId = "arc-pq-test-ext-id";
  const extBase = `chrome-extension://${extId}/`;
  const localStore = new Map(Object.entries(opts.initialLocal ?? {}));
  const sessionStore = new Map(Object.entries(opts.initialSession ?? {}));
  const alarms = new Map();
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onAlarm: [],
    onTabRemoved: [],
    onTabUpdated: [],
    onWindowRemoved: [],
    onMessage: [],
  };
  const createdWindows = [];
  const removedWindows = [];
  let nextWinId = 100;
  let offscreenCloseCount = 0;
  let offscreenCreateCount = 0;

  function pickKeys(store, keys) {
    if (keys === undefined || keys === null) {
      return Object.fromEntries(store.entries());
    }
    const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
    const out = {};
    for (const k of list) {
      if (store.has(k)) out[k] = store.get(k);
    }
    return out;
  }

  let sessionGetHook = opts.sessionGetHook ?? null;
  let cryptoWorkerHook = opts.cryptoWorkerHook ?? null;
  let windowCreateHook = opts.windowCreateHook ?? null;
  let keygenSeq = 1;

  const mockChrome = {
    storage: {
      local: {
        setAccessLevel: async () => {},
        get: async (keys) => pickKeys(localStore, keys),
        set: async (items) => {
          for (const [k, v] of Object.entries(items)) localStore.set(k, v);
        },
        remove: async (keys) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) localStore.delete(k);
        },
      },
      session: {
        setAccessLevel: async () => {},
        get: async (keys) => {
          if (sessionGetHook) {
            const hook = sessionGetHook;
            sessionGetHook = null;
            await hook();
          }
          return pickKeys(sessionStore, keys);
        },
        set: async (items) => {
          for (const [k, v] of Object.entries(items)) sessionStore.set(k, v);
        },
        remove: async (keys) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) sessionStore.delete(k);
        },
      },
    },
    alarms: {
      clear: async (name) => alarms.delete(name),
      create: (name, info) => alarms.set(name, info),
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => listeners.onTabRemoved.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onTabUpdated.push(fn) },
    },
    windows: {
      create: async (createData) => {
        if (windowCreateHook) {
          await windowCreateHook(createData);
        }
        const win = { id: nextWinId++, url: createData.url };
        createdWindows.push(win);
        return win;
      },
      remove: async (id) => {
        removedWindows.push(id);
      },
      update: async () => ({}),
      onRemoved: { addListener: (fn) => listeners.onWindowRemoved.push(fn) },
    },
    offscreen: {
      Reason: { WORKERS: "WORKERS" },
      createDocument: async () => {
        offscreenCreateCount++;
      },
      closeDocument: async () => {
        offscreenCloseCount++;
      },
    },
    runtime: {
      id: extId,
      getURL: (rel) => `${extBase}${rel}`,
      getContexts: async () => [],
      sendMessage: async (msg) => {
        if (msg?.target === "ARC_PQ_OFFSCREEN") {
          if (cryptoWorkerHook) {
            return await cryptoWorkerHook(msg.payload);
          }
          if (msg.payload.op === "keygen") {
            const fill = String((keygenSeq++) % 9 + 1).repeat(2);
            return {
              ok: true,
              result: {
                publicKeyHex: "0x" + fill.repeat(32),
                secretKeyHex: "0x" + fill.repeat(64),
              },
            };
          }
          if (msg.payload.op === "sign") {
            return {
              ok: true,
              result: {
                signatureHex: "0x" + "aa".repeat(7856),
                durationMs: 5,
              },
            };
          }
        }
        return { ok: false, error: "Unhandled mock runtime message" };
      },
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
  };

  globalThis.chrome = mockChrome;
  const tag = ++bgInstanceSeq;
  await import(`${BACKGROUND_BUNDLE_URL}?inst=${tag}`);

  const sendMessage = (message, sender) =>
    new Promise((resolve) => {
      for (const fn of listeners.onMessage) {
        const ret = fn(message, sender, (resp) => resolve(resp));
        if (ret === true) return;
      }
    });

  const uiSender = {
    id: extId,
    url: `${extBase}approve.html`,
    origin: `chrome-extension://${extId}`,
    frameId: 0,
    tab: { id: 9001, url: `${extBase}approve.html` },
  };
  const sendUi = (action, extra = {}) =>
    sendMessage({ type: "ARC_PQ_UI_CMD", action, ...extra }, uiSender);
  const sendUiWithSender = (action, extra, customSender) =>
    sendMessage({ type: "ARC_PQ_UI_CMD", action, ...extra }, customSender);
  const sendPageRpc = (requestId, method, params, sender) =>
    sendMessage({ type: "ARC_PQ_PAGE_RPC", requestId, method, params }, sender);

  return {
    extId,
    extBase,
    localStore,
    sessionStore,
    listeners,
    createdWindows,
    removedWindows,
    getOffscreenCloseCount: () => offscreenCloseCount,
    getOffscreenCreateCount: () => offscreenCreateCount,
    setCryptoWorkerHook: (fn) => { cryptoWorkerHook = fn; },
    setWindowCreateHook: (fn) => { windowCreateHook = fn; },
    sendUi,
    sendUiWithSender,
    sendPageRpc,
    fireAlarm: (name) => {
      for (const fn of listeners.onAlarm) fn({ name });
    },
    fireTabRemoved: (tabId) => {
      for (const fn of listeners.onTabRemoved) fn(tabId);
    },
    fireTabUpdated: (tabId, changeInfo) => {
      for (const fn of listeners.onTabUpdated) fn(tabId, changeInfo);
    },
    fireWindowRemoved: (windowId) => {
      for (const fn of listeners.onWindowRemoved) fn(windowId);
    },
  };
}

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

test("G1 Origin Guard: rejects iframes, insecure http, file://, data:, null, mismatched origin, background tabs, and prerendered docs", () => {
  // Allowed top-level origins
  const okHttps = originMod.validateTrustedSender({
    tab: { id: 7, active: true },
    frameId: 0,
    documentId: "doc-1",
    documentLifecycle: "active",
    url: "https://trade.achswap.app/agent?foo=bar",
    origin: "https://trade.achswap.app",
  }, { requireActiveTab: true });
  assert.equal(okHttps.origin, "https://trade.achswap.app");
  assert.equal(okHttps.tabId, 7);
  assert.equal(okHttps.tabActive, true);
  assert.equal(okHttps.documentLifecycle, "active");

  const okLocal = originMod.validateTrustedSender({
    tab: { id: 8, active: true },
    frameId: 0,
    url: "http://localhost:3000/demo",
  }, { requireActiveTab: true });
  assert.equal(okLocal.origin, "http://localhost:3000");

  // Hostile cases (must all fail with -32004)
  const hostileSenders = [
    { label: "iframe (frameId=1)", sender: { tab: { id: 1, active: true }, frameId: 1, url: "https://trade.achswap.app/" } },
    { label: "missing frameId", sender: { tab: { id: 1, active: true }, url: "https://trade.achswap.app/" } },
    { label: "no tab", sender: { frameId: 0, url: "https://trade.achswap.app/" } },
    { label: "plain http non-localhost", sender: { tab: { id: 1, active: true }, frameId: 0, url: "http://evil.example.com/" } },
    { label: "file:// URL", sender: { tab: { id: 1, active: true }, frameId: 0, url: "file:///C:/Users/test.html" } },
    { label: "data: URL", sender: { tab: { id: 1, active: true }, frameId: 0, url: "data:text/html,<script>alert(1)</script>" } },
    { label: "chrome-extension URL", sender: { tab: { id: 1, active: true }, frameId: 0, url: "chrome-extension://abcdef/x.html" } },
    { label: "mismatched sender.origin", sender: { tab: { id: 1, active: true }, frameId: 0, url: "https://evil.com/", origin: "https://trade.achswap.app" } },
    { label: "prerendered document", sender: { tab: { id: 1, active: true }, frameId: 0, documentLifecycle: "prerender", url: "https://trade.achswap.app/" } },
  ];

  for (const h of hostileSenders) {
    assert.throws(
      () => originMod.validateTrustedSender(h.sender),
      (err) => err instanceof originMod.ArcPQRpcError && err.code === sdkMod.ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      `Expected -32004 for ${h.label}`,
    );
  }

  // EXT-04: Interactive requests must originate from an active foreground tab
  for (const bgSender of [
    { tab: { id: 1, active: false }, frameId: 0, url: "https://trade.achswap.app/" },
    { tab: { id: 1 }, frameId: 0, url: "https://trade.achswap.app/" },
    { tab: { id: 1, active: true }, frameId: 0, documentLifecycle: "cached", url: "https://trade.achswap.app/" },
  ]) {
    assert.throws(
      () => originMod.validateTrustedSender(bgSender, { requireActiveTab: true }),
      (err) => err instanceof originMod.ArcPQRpcError && err.code === sdkMod.ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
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
    hasInitializedVault: async () => true,
    getPermittedOrigins: async () => perms,
    revokeOrigin: async (o) => { delete perms[o]; },
    openApprovalPopup: async (rec) => { openedPopups.push(rec); },
    onPendingChanged: async () => {},
  };
  const sender = { tab: { id: 3, active: true }, frameId: 0, url: "https://app.example.com/swap" };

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
  assert.notEqual(pendingRec.requestId, "s-ok", "Registry MUST NOT be keyed on untrusted page requestId");
  assert.equal(pendingRec.origin, "https://app.example.com");
  assert.equal(pendingRec.payload.kind, "signStructured");
  assert.equal(pendingRec.payload.computedDigestHex, sdkMod.computeArcPQDigestV1(structured).digestHex);
  assert.equal(pendingRec.payload.untrustedHumanSummary, "Malicious claim: swap 1 USDC");
  reg.reject(pendingRec.requestId, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED, "Rejected");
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
  assert.notEqual(rawRec.requestId, "raw-ok");
  assert.equal(rawRec.payload.kind, "signRaw");
  assert.equal(rawRec.payload.isOpaqueBlindSign, true);
  reg.reject(rawRec.requestId, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED, "Rejected");
  await assert.rejects(() => rawPromise);
});

test("EXT-01: internalRequestId isolation, inFlight duplicate rejection, object identity, and post-sign revalidation", async () => {
  // 1. Registry-level inFlight & strict object identity check
  const reg = new regMod.PendingRequestRegistry();
  const sCtx = {
    origin: "https://trade.achswap.app",
    tabId: 2,
    frameId: 0,
    documentId: "d1",
    url: "https://trade.achswap.app/",
  };
  const r1 = reg.create("internal-uuid-1", sCtx, { kind: "connect", requestedSpecVersion: "0.1.0" });
  assert.equal(r1.record.inFlight, false);
  assert.strictEqual(reg.markInFlight("internal-uuid-1"), r1.record);
  assert.equal(r1.record.inFlight, true);
  assert.equal(reg.markInFlight("internal-uuid-1"), null, "Second markInFlight must fail immediately");
  // Strict object identity mismatch must NOT resolve
  const fakeClone = { ...r1.record };
  assert.equal(reg.resolve("internal-uuid-1", { ok: true }, sCtx.origin, fakeClone), false);
  assert.equal(reg.resolve("internal-uuid-1", { ok: true }, sCtx.origin, r1.record), true);
  await r1.promise;

  // 2. Full background service worker E2E: internalRequestId + duplicate APPROVE_REQUEST + post-sign lock/unlock generation revalidation
  const bg = await bootMockBackground();
  const initRes = await bg.sendUi("INIT_VAULT", { passphrase: "correct-horse-battery-staple" });
  assert.equal(initRes.ok, true);

  const pageSender = { tab: { id: 42, active: true }, frameId: 0, url: "https://dapp.example.com/trade" };

  // Connect with page-controlled requestId -> extension generates separate internalRequestId
  const connectPromise = bg.sendPageRpc("attacker-fixed-id", "arc_pq_connect", [], pageSender);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bg.createdWindows.length, 1);
  const connectInternalId = new URL(bg.createdWindows[0].url).searchParams.get("requestId");
  assert.ok(connectInternalId && connectInternalId !== "attacker-fixed-id");

  const approveConnect = await bg.sendUi("APPROVE_REQUEST", { requestId: connectInternalId });
  assert.equal(approveConnect.ok, true);
  const connectResp = await connectPromise;
  assert.equal(connectResp.ok, true);
  assert.equal(connectResp.requestId, "attacker-fixed-id");

  // Start structured signing and pause inside callCryptoWorker
  let resolveSlowSign;
  bg.setCryptoWorkerHook(async (payload) => {
    if (payload.op === "sign") {
      return await new Promise((resolve) => {
        resolveSlowSign = () =>
          resolve({ ok: true, result: { signatureHex: "0x" + "bb".repeat(7856), durationMs: 12000 } });
      });
    }
    return { ok: true, result: {} };
  });

  const structured = {
    chainId: 5042,
    verifyingContract: "0x0000000000000000000000000000000000005042",
    purpose: "EXT01_TEST",
    nonce: "1",
    deadline: "1893456000",
    payloadHash: "0x" + "cd".repeat(32),
    keyEpoch: "0",
  };
  const signPagePromise = bg.sendPageRpc("fixed-sign-id", "arc_pq_signStructured", [{ structured }], pageSender);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bg.createdWindows.length, 2);
  const signInternalId = new URL(bg.createdWindows[1].url).searchParams.get("requestId");
  assert.ok(signInternalId && signInternalId !== "fixed-sign-id");

  // Kick off APPROVE_REQUEST #1 (now paused inside callCryptoWorker with inFlight = true)
  const approve1Promise = bg.sendUi("APPROVE_REQUEST", { requestId: signInternalId });
  await new Promise((r) => setTimeout(r, 15));

  // Duplicate APPROVE_REQUEST #2 MUST be rejected immediately
  const approve2Resp = await bg.sendUi("APPROVE_REQUEST", { requestId: signInternalId });
  assert.equal(approve2Resp.ok, false);
  assert.match(approve2Resp.error, /already in progress/i);

  // Lock vault mid-signing -> must abort offscreen doc & bump vaultGeneration
  const lockResp = await bg.sendUi("LOCK_VAULT");
  assert.equal(lockResp.ok, true);
  assert.ok(bg.getOffscreenCloseCount() >= 1, "lockVault must call chrome.offscreen.closeDocument()");

  // Even if user unlocks again BEFORE delayed worker returns, vaultGeneration mismatch MUST discard signature!
  const unlockResp = await bg.sendUi("UNLOCK_VAULT", { passphrase: "correct-horse-battery-staple" });
  assert.equal(unlockResp.ok, true);

  resolveSlowSign();
  const approve1Resp = await approve1Promise;
  assert.equal(approve1Resp.ok, false, "Delayed signature after lock/unlock generation bump MUST be discarded");
  const signPageResp = await signPagePromise;
  assert.equal(signPageResp.ok, false);
  assert.equal(signPageResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED);
});

test("EXT-02: lock generation prevents stale session hydration and tab/alarm listeners await ensureInitialized", async () => {
  // 1. Stale wakeup hydration race against idle lock alarm
  let releaseSessionGet;
  const staleVault = vaultMod.createEmptyVaultPlaintext();
  const bg1 = await bootMockBackground({
    initialSession: {
      arc_pq_session_vault_v1: staleVault,
      arc_pq_session_dkey_v1: {
        keyHex: "0x" + "11".repeat(32),
        saltHex: "0x" + "22".repeat(16),
        iterations: 600_000,
      },
    },
    sessionGetHook: () =>
      new Promise((resolve) => {
        releaseSessionGet = resolve;
      }),
  });

  // Fire idle lock alarm BEFORE chrome.storage.session.get resolves!
  bg1.fireAlarm("arc_pq_idle_lock");
  releaseSessionGet();
  await new Promise((r) => setTimeout(r, 20));

  const stateAfterAlarm = await bg1.sendUi("GET_STATE");
  assert.equal(stateAfterAlarm.ok, true);
  assert.equal(stateAfterAlarm.result.unlocked, false, "Stale session hydration MUST NOT resurrect unlocked vault");
  assert.equal(bg1.sessionStore.has("arc_pq_session_vault_v1"), false);

  // 2. tabs.onRemoved fired during cold wakeup MUST await ensureInitialized before invalidating persisted requests
  let releaseTabSessionGet;
  const persistedPending = {
    requestId: "persisted-tab77-req",
    origin: "https://trade.achswap.app",
    tabId: 77,
    documentId: "doc-77",
    url: "https://trade.achswap.app/",
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    payload: { kind: "connect", requestedSpecVersion: "0.1.0" },
    inFlight: false,
  };
  const bg2 = await bootMockBackground({
    initialSession: {
      arc_pq_session_pending_v1: [persistedPending],
    },
    sessionGetHook: () =>
      new Promise((resolve) => {
        releaseTabSessionGet = resolve;
      }),
  });

  bg2.fireTabRemoved(77);
  releaseTabSessionGet();
  await new Promise((r) => setTimeout(r, 20));

  const stateAfterTabClose = await bg2.sendUi("GET_STATE");
  assert.equal(stateAfterTabClose.ok, true);
  assert.equal(stateAfterTabClose.result.pendingRequests.length, 0, "Tab close during wakeup must invalidate persisted request");
});

test("EXT-03: disabling developerMode rejects pending signRaw and dev-key requests and switches activeKeyId off dev key", async () => {
  const bg = await bootMockBackground();
  const initRes = await bg.sendUi("INIT_VAULT", { passphrase: "correct-horse-battery-staple" });
  assert.equal(initRes.ok, true);
  const normalKeyId = initRes.result.activeKeyId;
  const normalPublicKey = initRes.result.accounts[0].publicKey;

  // Enable dev mode & derive a deterministic dev test key (becomes activeKeyId)
  await bg.sendUi("UPDATE_SETTINGS", { developerMode: true });
  const devRes = await bg.sendUi("IMPORT_DEV_SEED_KEY", {
    label: "DEV KEY",
    seed48Hex: "0x" + "33".repeat(48),
  });
  assert.equal(devRes.ok, true);
  const devKeyId = devRes.result.activeKeyId;
  const devAccount = devRes.result.accounts.find((a) => a.keyId === devKeyId);
  assert.equal(devAccount.isDevTestKey, true);
  assert.notEqual(devKeyId, normalKeyId);

  // Connect origin
  const pageSender = { tab: { id: 55, active: true }, frameId: 0, url: "https://dev.example.com/" };
  const connP = bg.sendPageRpc("c-dev", "arc_pq_connect", [], pageSender);
  await new Promise((r) => setTimeout(r, 10));
  const connId = new URL(bg.createdWindows[0].url).searchParams.get("requestId");
  await bg.sendUi("APPROVE_REQUEST", { requestId: connId });
  await connP;

  const structured = {
    chainId: 5042,
    verifyingContract: "0x0000000000000000000000000000000000005042",
    purpose: "EXT03_TEST",
    nonce: "1",
    deadline: "1893456000",
    payloadHash: "0x" + "ef".repeat(32),
    keyEpoch: "0",
  };

  // Enqueue 3 pending requests: signRaw, dev-key signStructured, normal-key signStructured
  const rawP = bg.sendPageRpc("r1", "arc_pq_signRaw", [{ messageHex: "0xdeadbeef" }], pageSender);
  const devStructP = bg.sendPageRpc("r2", "arc_pq_signStructured", [{ structured, publicKey: devAccount.publicKey }], pageSender);
  const normStructP = bg.sendPageRpc("r3", "arc_pq_signStructured", [{ structured, publicKey: normalPublicKey }], pageSender);
  await new Promise((r) => setTimeout(r, 20));

  // Disable Developer Mode!
  const updated = await bg.sendUi("UPDATE_SETTINGS", { developerMode: false });
  assert.equal(updated.ok, true);
  assert.equal(updated.result.settings.developerMode, false);
  assert.equal(updated.result.activeKeyId, normalKeyId, "activeKeyId MUST switch away from dev test key to first non-dev key");

  // Pending signRaw and dev-key structured requests MUST be rejected with BLIND_SIGNING_DISABLED
  const rawResp = await rawP;
  assert.equal(rawResp.ok, false);
  assert.equal(rawResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED);

  const devStructResp = await devStructP;
  assert.equal(devStructResp.ok, false);
  assert.equal(devStructResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED);

  // Normal-key structured request remains pending until rejected/approved
  assert.equal(updated.result.pendingRequests.length, 1);
  assert.equal(updated.result.pendingRequests[0].payload.isDevTestKey, false);
  await bg.sendUi("REJECT_REQUEST", { requestId: updated.result.pendingRequests[0].requestId });
  const normResp = await normStructP;
  assert.equal(normResp.ok, false);
  assert.equal(normResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED);
});

test("EXT-04: rejects background tabs/prerender on interactive RPCs, serializes popups, and enforces 400ms clickjacking guard", async () => {
  const bg = await bootMockBackground();
  await bg.sendUi("INIT_VAULT", { passphrase: "correct-horse-battery-staple" });

  // Background tab (active: false) MUST be rejected on interactive methods with -32004
  const bgTabSender = { tab: { id: 9, active: false }, frameId: 0, url: "https://bg.example.com/" };
  const bgConnect = await bg.sendPageRpc("bg-1", "arc_pq_connect", [], bgTabSender);
  assert.equal(bgConnect.ok, false);
  assert.equal(bgConnect.error.code, sdkMod.ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME);

  // Prerendered document MUST be rejected with -32004
  const prerenderSender = {
    tab: { id: 10, active: true },
    frameId: 0,
    documentLifecycle: "prerender",
    url: "https://pre.example.com/",
  };
  const preConnect = await bg.sendPageRpc("pre-1", "arc_pq_connect", [], prerenderSender);
  assert.equal(preConnect.ok, false);
  assert.equal(preConnect.error.code, sdkMod.ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME);

  // Non-interactive getCapabilities from background tab still works
  const bgCaps = await bg.sendPageRpc("bg-cap", "arc_pq_getCapabilities", [], bgTabSender);
  assert.equal(bgCaps.ok, true);

  // Serialized approval popup queue: 2 concurrent connect requests spawn ONLY 1 window initially
  const fgSender = { tab: { id: 11, active: true }, frameId: 0, url: "https://fg.example.com/" };
  const p1 = bg.sendPageRpc("q1", "arc_pq_connect", [], fgSender);
  const p2 = bg.sendPageRpc("q2", "arc_pq_connect", [], fgSender);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bg.createdWindows.length, 1, "At most ONE approval popup may be open at a time");

  // Closing window #1 rejects request #1 with USER_REJECTED and opens window #2 for request #2
  bg.fireWindowRemoved(bg.createdWindows[0].id);
  const r1 = await p1;
  assert.equal(r1.ok, false);
  assert.equal(r1.error.code, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED);

  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bg.createdWindows.length, 2, "Queued request #2 must open once popup #1 closes");

  bg.fireWindowRemoved(bg.createdWindows[1].id);
  const r2 = await p2;
  assert.equal(r2.ok, false);
  assert.equal(r2.error.code, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED);

  // 400ms clickjacking guard constant pinned in approve.ts
  assert.equal(approveMod.APPROVE_GUARD_MS, 400);
});

test("EXT-05: uninitialized connect rejected, popup open failure cleans registry, and locked vault allows GET/REJECT pending", async () => {
  // 1. Direct RPC handler: uninitialized vault rejects arc_pq_connect with VAULT_LOCKED (4900)
  const reg = new regMod.PendingRequestRegistry();
  const sender = { tab: { id: 20, active: true }, frameId: 0, url: "https://app.example.com/" };
  await assert.rejects(
    () =>
      rpcMod.handlePageRpcRequest({
        method: "arc_pq_connect",
        sender,
        registry: reg,
        host: {
          getUnlockedVault: () => null,
          hasInitializedVault: async () => false,
          getPermittedOrigins: async () => ({}),
          revokeOrigin: async () => {},
          openApprovalPopup: async () => { throw new Error("Should not open"); },
          onPendingChanged: async () => {},
        },
      }),
    (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.VAULT_LOCKED,
  );
  assert.equal(reg.list().length, 0);

  // 2. Direct RPC handler: popup open failure cleans registry so records NEVER leak
  await assert.rejects(
    () =>
      rpcMod.handlePageRpcRequest({
        method: "arc_pq_connect",
        sender,
        registry: reg,
        host: {
          getUnlockedVault: () => null,
          hasInitializedVault: async () => true,
          getPermittedOrigins: async () => ({}),
          revokeOrigin: async () => {},
          openApprovalPopup: async () => { throw new Error("Chrome popup blocked"); },
          onPendingChanged: async () => {},
        },
      }),
    (e) => e.code === sdkMod.ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
  );
  assert.equal(reg.list().length, 0, "Failed popup open MUST clean up registry record");

  // 3. Full background E2E: uninitialized connect -> VAULT_LOCKED; initialized + locked -> GET_PENDING & REJECT work!
  const bg = await bootMockBackground();
  const uninitResp = await bg.sendPageRpc("u1", "arc_pq_connect", [], sender);
  assert.equal(uninitResp.ok, false);
  assert.equal(uninitResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.VAULT_LOCKED);
  assert.equal(bg.createdWindows.length, 0);

  await bg.sendUi("INIT_VAULT", { passphrase: "correct-horse-battery-staple" });
  await bg.sendUi("LOCK_VAULT");

  const lockedConnectP = bg.sendPageRpc("l1", "arc_pq_connect", [], sender);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bg.createdWindows.length, 1);
  const lockedInternalId = new URL(bg.createdWindows[0].url).searchParams.get("requestId");

  const getPendingResp = await bg.sendUi("GET_PENDING_REQUEST", { requestId: lockedInternalId });
  assert.equal(getPendingResp.ok, true, "GET_PENDING_REQUEST must succeed while vault is locked");
  assert.equal(getPendingResp.result.unlocked, false);
  assert.equal(getPendingResp.result.request.requestId, lockedInternalId);

  const rejectLockedResp = await bg.sendUi("REJECT_REQUEST", { requestId: lockedInternalId });
  assert.equal(rejectLockedResp.ok, true, "REJECT_REQUEST must succeed while vault is locked");

  const lockedConnectResp = await lockedConnectP;
  assert.equal(lockedConnectResp.ok, false);
  assert.equal(lockedConnectResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.USER_REJECTED);

  // 4. Trusted UI sender rules: approve.html popup window WITH sender.tab works; web/iframe/foreign senders rejected
  const approvePopupSender = {
    id: bg.extId,
    url: `${bg.extBase}approve.html?requestId=abc`,
    origin: `chrome-extension://${bg.extId}`,
    frameId: 0,
    tab: { id: 55, url: `${bg.extBase}approve.html?requestId=abc` },
  };
  assert.equal((await bg.sendUiWithSender("GET_STATE", {}, approvePopupSender)).ok, true);

  const actionPopupSender = {
    id: bg.extId,
    url: `${bg.extBase}popup.html`,
    origin: `chrome-extension://${bg.extId}`,
  };
  assert.equal((await bg.sendUiWithSender("GET_STATE", {}, actionPopupSender)).ok, true);

  for (const hostileSender of [
    { id: bg.extId, url: "https://evil.example/", origin: "https://evil.example", frameId: 0, tab: { id: 77, url: "https://evil.example/" } },
    { id: bg.extId, url: `${bg.extBase}approve.html`, origin: `chrome-extension://${bg.extId}`, frameId: 1, tab: { id: 55, url: `${bg.extBase}approve.html` } },
    { id: "foreign-extension-id", url: `${bg.extBase}approve.html`, frameId: 0 },
    { id: bg.extId, url: `${bg.extBase}offscreen.html`, origin: `chrome-extension://${bg.extId}` },
    { id: bg.extId, url: `${bg.extBase}popup.html`, origin: `chrome-extension://${bg.extId}`, tab: { id: 88, url: `${bg.extBase}popup.html` } },
  ]) {
    const denied = await bg.sendUiWithSender("GET_STATE", {}, hostileSender);
    assert.equal(denied.ok, false);
    assert.equal(denied.error, "Untrusted sender rejected");
  }
});

test("EXT-06: BigInt deadline comparison and uint256.max formatting avoid Date RangeError", () => {
  const maxUint256 = ((1n << 256n) - 1n).toString();
  const nowSec = 1_700_000_000;

  assert.equal(
    approveMod.formatDeadlineDisplay(maxUint256, nowSec),
    `${maxUint256} (FAR FUTURE / NO EFFECTIVE EXPIRY)`,
  );
  assert.equal(
    approveMod.formatDeadlineDisplay("8640000000001", nowSec),
    "8640000000001 (FAR FUTURE / NO EFFECTIVE EXPIRY)",
  );
  assert.equal(
    approveMod.formatDeadlineDisplay("8640000000000", nowSec),
    "8640000000000 (+275760-09-13T00:00:00.000Z)",
  );
  assert.equal(approveMod.formatDeadlineDisplay("0", nowSec), "0 (NO EXPIRY)");
  assert.equal(approveMod.formatDeadlineDisplay("1600000000", nowSec), "1600000000 (EXPIRED!)");
  assert.equal(
    approveMod.formatDeadlineDisplay("1893456000", nowSec),
    "1893456000 (2030-01-01T00:00:00.000Z)",
  );
});

test("EXT-07: unconnected arc_pq_getCapabilities hides developerModeEnabled while connected origin sees true", async () => {
  const vault = vaultMod.createEmptyVaultPlaintext();
  vault.settings.developerMode = true;
  const perms = {};
  const reg = new regMod.PendingRequestRegistry();
  const host = {
    getUnlockedVault: () => vault,
    hasInitializedVault: async () => true,
    getPermittedOrigins: async () => perms,
    revokeOrigin: async (o) => { delete perms[o]; },
    openApprovalPopup: async () => {},
    onPendingChanged: async () => {},
  };

  const unconnectedSender = { tab: { id: 1, active: true }, frameId: 0, url: "https://untrusted.example.com/" };
  const trustedSender = { tab: { id: 2, active: true }, frameId: 0, url: "https://connected.example.com/" };

  const capsUnconnected = await rpcMod.handlePageRpcRequest({
    method: "arc_pq_getCapabilities",
    sender: unconnectedSender,
    registry: reg,
    host,
  });
  assert.equal(capsUnconnected.developerModeEnabled, false, "Unconnected origin must never see developerModeEnabled=true");

  perms["https://connected.example.com"] = { connectedAt: new Date().toISOString() };
  const capsConnected = await rpcMod.handlePageRpcRequest({
    method: "arc_pq_getCapabilities",
    sender: trustedSender,
    registry: reg,
    host,
  });
  assert.equal(capsConnected.developerModeEnabled, true);

  // Other unconnected origins still see false
  const capsStillHidden = await rpcMod.handlePageRpcRequest({
    method: "arc_pq_getCapabilities",
    sender: unconnectedSender,
    registry: reg,
    host,
  });
  assert.equal(capsStillHidden.developerModeEnabled, false);
});

test("Hardening: validateStructuredRequest single-read getters + null-prototype decodedFields + offscreen/popup checks", () => {
  let purposeReads = 0;
  const hostileReq = {
    chainId: 5042,
    verifyingContract: "0x0000000000000000000000000000000000005042",
    get purpose() {
      purposeReads++;
      return purposeReads === 1 ? "SAFE_PURPOSE" : "MUTATED_EVIL_PURPOSE";
    },
    nonce: "1",
    deadline: "1893456000",
    payloadHash: "0x" + "12".repeat(32),
    keyEpoch: "0",
    decodedFields: JSON.parse('{"__proto__":"harmless","action":"swap"}'),
  };

  const validated = sdkMod.validateStructuredRequest(hostileReq);
  assert.equal(purposeReads, 1, "Each request field must be read exactly once");
  assert.equal(validated.purpose, "SAFE_PURPOSE");
  assert.equal(Object.getPrototypeOf(validated.decodedFields), null, "decodedFields copy must use Object.create(null)");
  assert.equal(validated.decodedFields.action, "swap");
  assert.equal(({}).harmless, undefined);

  // Verify offscreen sender URL prefix check and popup Playground DEV TEST KEY badge are present in built bundles
  const offscreenSrc = fs.readFileSync(path.join(EXT_DIST, "offscreen.js"), "utf8");
  assert.ok(offscreenSrc.includes("chrome.runtime.getURL"), "offscreen.js must verify chrome.runtime.getURL prefix");
  const popupSrc = fs.readFileSync(path.join(EXT_DIST, "popup.js"), "utf8");
  assert.ok(popupSrc.includes("isDevTestKey") && popupSrc.includes("DEV TEST KEY"));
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

test("Circle Official PQRegistry SDK encoders match register(bytes32,bytes) ABI byte-for-byte", () => {
  assert.equal(sdkMod.CIRCLE_PQ_REGISTRY_MAINNET, "0x878231F41DA08c3F5dE43a3dD552634262De2BD8");
  assert.equal(sdkMod.CIRCLE_PQ_SIGNATURE_LOG_ARC_MAINNET, "0xE87B0bd9e1e8a2Bee9dF891DbE562d132803CF07");
  assert.equal(
    sdkMod.CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
    "0x0000000000000000000000000000000000000000020000000000000000010001",
  );

  const pk = "0x468f5641ef7d64c6d895fc56c9693c6701b6b7201b175c932715deb031fb20bf";
  const tx = sdkMod.buildCirclePQRegistryRegisterTx(pk);
  assert.equal(tx.to, "0x878231F41DA08c3F5dE43a3dD552634262De2BD8");
  assert.equal(tx.value, "0x0");
  assert.equal(
    tx.data,
    "0x2a28e5a3" +
      "0000000000000000000000000000000000000000020000000000000000010001" +
      "0000000000000000000000000000000000000000000000000000000000000040" +
      "0000000000000000000000000000000000000000000000000000000000000020" +
      "468f5641ef7d64c6d895fc56c9693c6701b6b7201b175c932715deb031fb20bf",
  );
  assert.equal(sdkMod.encodeCirclePQRegistryRevokeCalldata(), "0xb6549f75");

  // Reject all-zero or wrong-length public keys
  assert.throws(() => sdkMod.encodeCirclePQRegistryRegisterCalldata("0x" + "00".repeat(32)));
  assert.throws(() => sdkMod.encodeCirclePQRegistryRegisterCalldata("0x1234"));

  // Circle read encoders & live Arc Mainnet getRegistration() struct decoder
  const account = "0x5820cdcEE868F395eB26fA9b00123f4b7530DC11";
  assert.equal(
    sdkMod.encodeCirclePQRegistrationCountCalldata(account),
    "0xec2e67c50000000000000000000000005820cdcee868f395eb26fa9b00123f4b7530dc11",
  );
  assert.equal(
    sdkMod.encodeCirclePQGetRegistrationCalldata(account, 0n),
    "0x209c79d50000000000000000000000005820cdcee868f395eb26fa9b00123f4b7530dc11" +
      "0000000000000000000000000000000000000000000000000000000000000000",
  );

  // Real live Arc Mainnet PQRegistry.getRegistration(0x5820..., 0) response (288 bytes)
  const liveCircleReturn =
    "0x" +
    "0000000000000000000000000000000000000000000000000000000000000020" +
    "00000000000000000000000000000000000000000000000000000000023446ba" +
    "000000000000000000000000000000000000000000000000000000006b24f1ff" +
    "0000000000000000000000000000000000000000000000000000000000000000" +
    "0000000000000000000000000000000000000000000000000000000000000001" +
    "0000000000000000000000000000000000000000020000000000000000010001" +
    "00000000000000000000000000000000000000000000000000000000000000c0" +
    "0000000000000000000000000000000000000000000000000000000000000020" +
    "468f5641ef7d64c6d895fc56c9693c6701b6b7201b175c932715deb031fb20bf";
  const decoded = sdkMod.decodeCirclePQRegistrationReturn(liveCircleReturn, 0n);
  assert.equal(decoded.blockNumber, 36980410n);
  assert.equal(decoded.timestamp, 1797583359n);
  assert.equal(decoded.isRevocation, false);
  assert.equal(decoded.fromEOA, true);
  assert.equal(decoded.scheme, sdkMod.CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S);
  assert.equal(decoded.payload, pk);
});

test("AchSwap AchPQKeyRegistry SDK encoders, demo-dapp Keccak-256 parity, and background SIGN_REGISTRY_DIGEST gates", async () => {
  const account = "0x5820cdcEE868F395eB26fA9b00123f4b7530DC11";
  const pk = "0x468f5641ef7d64c6d895fc56c9693c6701b6b7201b175c932715deb031fb20bf";
  const fakeSig = "0x" + "ab".repeat(7856);
  const deadline = 1893456000n;

  // registerKey(bytes,uint256,bytes): 4 + 96 (head) + 32 (pkLen) + 32 (pk) + 32 (sigLen) + 7872 (sigPad) = 8068 bytes
  const regTx = sdkMod.buildAchSwapRegisterKeyTx(pk, deadline, fakeSig);
  assert.equal(regTx.to, sdkMod.ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET);
  assert.equal(regTx.value, "0x0");
  assert.ok(regTx.data.startsWith("0x9c8bcd52"));
  assert.equal((regTx.data.length - 2) / 2, 8068);
  assert.equal(regTx.data.slice(10, 74), "0000000000000000000000000000000000000000000000000000000000000060");
  assert.equal(regTx.data.slice(138, 202), "00000000000000000000000000000000000000000000000000000000000000a0");

  // attest(address,bytes32,uint256,bytes): 4 + 128 (head) + 32 (sigLen) + 7872 (sigPad) = 8036 bytes
  const userHash = sdkMod.keccak256Utf8("Post-quantum verified on Arc Mainnet");
  const attTx = sdkMod.buildAchSwapAttestTx(account, userHash, deadline, fakeSig);
  assert.equal(attTx.to, sdkMod.ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET);
  assert.ok(attTx.data.startsWith("0x1e892bf3"));
  assert.equal((attTx.data.length - 2) / 2, 8036);
  assert.equal(attTx.data.slice(202, 266), "0000000000000000000000000000000000000000000000000000000000000080");

  // Verify standalone demo-dapp pure-JS keccak256Bytes matches SDK (@noble/hashes) byte-for-byte
  const demoMod = await import(`file:///${path.join(ROOT, "examples/demo-dapp/demo.js").replace(/\\/g, "/")}`);
  const hexOf = (u8) => "0x" + Buffer.from(u8).toString("hex");
  assert.equal(hexOf(demoMod.keccak256Bytes(new Uint8Array(0))), sdkMod.keccak256Utf8(""));
  assert.equal(
    hexOf(demoMod.keccak256Bytes(new TextEncoder().encode("Post-quantum verified on Arc Mainnet"))),
    userHash,
  );
  const regPayloadBytes = sdkMod.concatBytes(sdkMod.addressWord(account), sdkMod.hexToBytes(pk));
  assert.equal(
    hexOf(demoMod.keccak256Bytes(regPayloadBytes)),
    sdkMod.computeAchSwapRegisterPayloadHash(account, pk),
  );
  const attPayloadBytes = sdkMod.concatBytes(sdkMod.addressWord(account), sdkMod.hexToBytes(pk), sdkMod.hexToBytes(userHash));
  assert.equal(
    hexOf(demoMod.keccak256Bytes(attPayloadBytes)),
    sdkMod.computeAchSwapAttestPayloadHash(account, pk, userHash),
  );

  // Verify popup.js contains BOTH Arc Official and AchSwap registry targets
  const popupSrc = fs.readFileSync(path.join(EXT_DIST, "popup.js"), "utf8");
  assert.ok(popupSrc.includes("0x878231F41DA08c3F5dE43a3dD552634262De2BD8"));
  assert.ok(popupSrc.includes("0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf"));

  // Background UI commands: SET_UI_PREFS & SIGN_REGISTRY_DIGEST (blocks DEV TEST KEY & bad digests)
  const bg = await bootMockBackground();
  bg.setCryptoWorkerHook(async (payload) => {
    if (payload.op === "keygen") {
      return { ok: true, result: { publicKeyHex: pk, secretKeyHex: "0x" + "22".repeat(64) } };
    }
    if (payload.op === "sign") {
      return { ok: true, result: { signatureHex: fakeSig, durationMs: 12 } };
    }
    if (payload.op === "verify") {
      return { ok: true, result: { valid: true, durationMs: 2 } };
    }
    return { ok: false, error: "unexpected" };
  });

  const initRes = await bg.sendUi("INIT_VAULT", { passphrase: "correct-horse-battery-staple" });
  assert.equal(initRes.ok, true);
  assert.equal(initRes.result.uiPrefs.registryTarget, "arc");

  const prefRes = await bg.sendUi("SET_UI_PREFS", { registryTarget: "achswap", evmAddress: account });
  assert.equal(prefRes.ok, true);
  assert.equal(prefRes.result.uiPrefs.registryTarget, "achswap");
  assert.equal(prefRes.result.uiPrefs.evmAddress, account);

  const badPref = await bg.sendUi("SET_UI_PREFS", { evmAddress: "not-an-address" });
  assert.equal(badPref.ok, false);

  const signOk = await bg.sendUi("SIGN_REGISTRY_DIGEST", { digestHex: userHash });
  assert.equal(signOk.ok, true);
  assert.equal(signOk.result.signatureHex, fakeSig);

  const badDigest = await bg.sendUi("SIGN_REGISTRY_DIGEST", { digestHex: "0x1234" });
  assert.equal(badDigest.ok, false);

  // Dev test keys MUST be rejected from SIGN_REGISTRY_DIGEST
  await bg.sendUi("UPDATE_SETTINGS", { developerMode: true });
  await bg.sendUi("IMPORT_DEV_SEED_KEY", { label: "DEV", seed48Hex: "0x" + "33".repeat(48) });
  const devDenied = await bg.sendUi("SIGN_REGISTRY_DIGEST", { digestHex: userHash });
  assert.equal(devDenied.ok, false);
  assert.match(devDenied.error, /DEV TEST KEY/);
});
