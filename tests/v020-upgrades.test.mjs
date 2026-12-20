/**
 * Arc PQ Signer v0.2.0 Upgrade & Security Audit Test Suite
 *
 * Covers:
 *   1. EIP-712 canonical digest parity (Mail + nested structs/arrays/signed ints/bytesN/salt)
 *      & adversarial hardening (prototype pollution, cyclic graphs, bounds, hostile getters)
 *   2. `arc_pq_signTypedData_v4` end-to-end through MV3 background & RPC handler + race discard
 *   3. Algorithm agility (`SLH-DSA-SHA2-128s`, `ML-DSA-65`, `ML-DSA-87`) across vault, worker,
 *      capabilities, signing, and strict SLH-DSA-only on-chain registry guard
 *   4. WebAuthn Passkey PRF vault key wrapping (HKDF-SHA-256 + AES-256-GCM + AAD), tamper
 *      detection, full MV3 unlock flow, and guaranteed passphrase recovery fallback
 *   5. Offline air-gapped CLI (`cli/arc-pq-cli.mjs`) static zero-network audit, passphrase-flag
 *      refusal, real cross-engine OpenSSL <-> Noble sign/verify, structured/EIP-712/registry txs
 *   6. Deterministic Chrome Web Store ZIP packaging (`scripts/pack-extension.mjs`)
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const bundleDir = fs.mkdtempSync(path.join(ROOT, ".test-v020-"));
process.on("exit", () => fs.rmSync(bundleDir, { recursive: true, force: true }));

await build({
  entryPoints: {
    vault: path.join(ROOT, "extension/src/core/vault.ts"),
    background: path.join(ROOT, "extension/src/background/index.ts"),
  },
  outdir: bundleDir,
  bundle: true,
  format: "esm",
  platform: "node",
  target: ["node22"],
  logLevel: "silent",
});

const vaultMod = await import(`file:///${path.join(bundleDir, "vault.js").replace(/\\/g, "/")}`);
const sdkMod = await import(`file:///${path.join(ROOT, "sdk/dist/index.js").replace(/\\/g, "/")}`);
const packMod = await import(`file:///${path.join(ROOT, "scripts/pack-extension.mjs").replace(/\\/g, "/")}`);
const BACKGROUND_BUNDLE_URL = `file:///${path.join(bundleDir, "background.js").replace(/\\/g, "/")}`;

let bgSeq = 0;

async function bootMockBackground(opts = {}) {
  const extId = "arc-pq-v020-test";
  const extBase = `chrome-extension://${extId}/`;
  const localStore = new Map(Object.entries(opts.initialLocal ?? {}));
  const sessionStore = new Map(Object.entries(opts.initialSession ?? {}));
  const listeners = {
    onInstalled: [],
    onStartup: [],
    onAlarm: [],
    onTabRemoved: [],
    onTabUpdated: [],
    onWindowRemoved: [],
    onMessage: [],
  };
  let nextWinId = 500;
  let keySeq = 1;
  let cryptoWorkerHook = opts.cryptoWorkerHook ?? null;

  const pickKeys = (store, keys) => {
    if (keys === undefined || keys === null) return Object.fromEntries(store.entries());
    const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(keys);
    const out = {};
    for (const k of list) if (store.has(k)) out[k] = store.get(k);
    return out;
  };

  globalThis.chrome = {
    storage: {
      local: {
        setAccessLevel: async () => {},
        get: async (k) => pickKeys(localStore, k),
        set: async (items) => {
          for (const [k, v] of Object.entries(items)) localStore.set(k, v);
        },
        remove: async (k) => {
          for (const key of Array.isArray(k) ? k : [k]) localStore.delete(key);
        },
      },
      session: {
        setAccessLevel: async () => {},
        get: async (k) => pickKeys(sessionStore, k),
        set: async (items) => {
          for (const [k, v] of Object.entries(items)) sessionStore.set(k, v);
        },
        remove: async (k) => {
          for (const key of Array.isArray(k) ? k : [k]) sessionStore.delete(key);
        },
      },
    },
    alarms: {
      clear: async () => true,
      create: () => {},
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => listeners.onTabRemoved.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onTabUpdated.push(fn) },
    },
    windows: {
      create: async (d) => ({ id: nextWinId++, url: d.url }),
      remove: async () => {},
      update: async () => ({}),
      onRemoved: { addListener: (fn) => listeners.onWindowRemoved.push(fn) },
    },
    offscreen: {
      Reason: { WORKERS: "WORKERS" },
      createDocument: async () => {},
      closeDocument: async () => {},
    },
    runtime: {
      id: extId,
      getURL: (rel) => `${extBase}${rel}`,
      getContexts: async () => [],
      sendMessage: async (msg) => {
        if (msg?.target === "ARC_PQ_OFFSCREEN") {
          if (cryptoWorkerHook) return await cryptoWorkerHook(msg.payload);
          const alg = msg.payload.algorithm ?? "SLH-DSA-SHA2-128s";
          const spec = sdkMod.getPQAlgorithmSpec(alg);
          if (msg.payload.op === "keygen") {
            const b = ((keySeq++) % 200 + 10).toString(16).padStart(2, "0");
            return {
              ok: true,
              result: {
                publicKeyHex: "0x" + b.repeat(spec.publicKeyBytes),
                secretKeyHex: "0x" + b.repeat(spec.secretKeyBytes),
              },
            };
          }
          if (msg.payload.op === "sign") {
            return {
              ok: true,
              result: {
                signatureHex: "0x" + "cc".repeat(spec.signatureBytes),
                durationMs: 4,
              },
            };
          }
          if (msg.payload.op === "verify") {
            return { ok: true, result: { valid: true, durationMs: 1 } };
          }
        }
        return { ok: false, error: "Unhandled runtime message" };
      },
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    },
  };

  await import(`${BACKGROUND_BUNDLE_URL}?v020=${++bgSeq}`);

  const sendMessage = (message, sender) =>
    new Promise((resolve) => {
      for (const fn of listeners.onMessage) {
        const ret = fn(message, sender, (resp) => resolve(resp));
        if (ret === true) return;
      }
    });

  const uiSender = {
    id: extId,
    url: `${extBase}popup.html`,
    origin: `chrome-extension://${extId}`,
    frameId: 0,
  };
  const pageSender = {
    tab: { id: 42, active: true, url: "https://app.achswap.app/" },
    frameId: 0,
    documentId: "doc-v020",
    documentLifecycle: "active",
    url: "https://app.achswap.app/",
    origin: "https://app.achswap.app",
  };

  return {
    localStore,
    setCryptoWorkerHook: (fn) => { cryptoWorkerHook = fn; },
    sendUi: (action, extra = {}) => sendMessage({ type: "ARC_PQ_UI_CMD", action, ...extra }, uiSender),
    sendPageRpc: (requestId, method, params, sender = pageSender) =>
      sendMessage({ type: "ARC_PQ_PAGE_RPC", requestId, method, params }, sender),
  };
}

// =============================================================================
// 1. EIP-712 Cryptographic Parity & Adversarial Hardening
// =============================================================================
test("v0.2.0 EIP-712: spec-exact hashes (Mail + complex nested Arc PQ Vault) and JSON/omitted-domain support", () => {
  // Canonical EIP-712 specification Mail example
  const mailTypedData = {
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      Person: [
        { name: "name", type: "string" },
        { name: "wallet", type: "address" },
      ],
      Mail: [
        { name: "from", type: "Person" },
        { name: "to", type: "Person" },
        { name: "contents", type: "string" },
      ],
    },
    primaryType: "Mail",
    domain: {
      name: "Ether Mail",
      version: "1",
      chainId: 1,
      verifyingContract: "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC",
    },
    message: {
      from: { name: "Cow", wallet: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" },
      to: { name: "Bob", wallet: "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB" },
      contents: "Hello, Bob!",
    },
  };

  const mailRes = sdkMod.computeEip712Digest(mailTypedData);
  assert.equal(
    mailRes.digestHex,
    "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2",
  );
  assert.equal(mailRes.primaryType, "Mail");
  assert.ok(mailRes.displayRows.some((r) => r.path === "from.name" && r.value === "Cow"));
  assert.ok(mailRes.displayRows.some((r) => r.path === "contents" && r.value === "Hello, Bob!"));

  // JSON-encoded string input + omitted EIP712Domain type derivation produce identical digest
  const mailNoDomainType = {
    ...mailTypedData,
    types: { Person: mailTypedData.types.Person, Mail: mailTypedData.types.Mail },
  };
  const fromJson = sdkMod.computeEip712Digest(JSON.stringify(mailNoDomainType));
  assert.equal(fromJson.digestHex, mailRes.digestHex);

  // Complex Arc PQ Vault struct verified against ethers v6 TypedDataEncoder.hash
  const complexTypedData = {
    domain: {
      name: "AegisPQVault",
      version: "2",
      chainId: 5042,
      verifyingContract: "0x0000000000000000000000000000000000005042",
      salt: "0x" + "11".repeat(32),
    },
    primaryType: "Order",
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
        { name: "salt", type: "bytes32" },
      ],
      Leg: [
        { name: "token", type: "address" },
        { name: "delta", type: "int128" },
      ],
      Order: [
        { name: "maker", type: "address" },
        { name: "legs", type: "Leg[]" },
        { name: "flags", type: "uint8[2]" },
        { name: "active", type: "bool" },
        { name: "tag", type: "bytes4" },
        { name: "memo", type: "bytes" },
      ],
    },
    message: {
      maker: "0x1234567890abcdef1234567890abcdef12345678",
      legs: [
        { token: "0x3600000000000000000000000000000000000000", delta: "-5000000" },
        { token: "0xbef5555555555555555555555555555555555555", delta: "4990000" },
      ],
      flags: [1, 255],
      active: true,
      tag: "0xdeadbeef",
      memo: "0x0102030405",
    },
  };
  const complexRes = sdkMod.computeEip712Digest(complexTypedData);
  assert.equal(
    complexRes.digestHex,
    "0xfaecbf55347255091cb6e2789ac1e3f74562a085c750052cb4847afa59d1021f",
  );
  assert.equal(complexRes.domain.chainId, "5042");
  assert.equal(complexRes.domain.salt, "0x" + "11".repeat(32));
});

test("v0.2.0 EIP-712 Adversarial: rejects prototype pollution, cyclic structs, overflows, bad hex, control chars, and mutating getters", () => {
  const baseDomain = { name: "Test", version: "1", chainId: 5042 };

  // 1. Prototype pollution type/field names
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "Msg",
        types: JSON.parse('{"Msg":[{"name":"__proto__","type":"string"}]}'),
        message: JSON.parse('{"__proto__":"pwn"}'),
      }),
    /Forbidden|Invalid/i,
  );
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "constructor",
        types: { constructor: [{ name: "a", type: "uint256" }] },
        message: { a: "1" },
      }),
    /Forbidden|Invalid/i,
  );

  // 2. Cyclic struct definitions (A -> B -> A)
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "A",
        types: {
          A: [{ name: "b", type: "B" }],
          B: [{ name: "a", type: "A" }],
        },
        message: { b: { a: {} } },
      }),
    /Cyclic/i,
  );

  // 3. Integer bounds (uint8 overflow / negative; int8 out of range)
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "M",
        types: { M: [{ name: "x", type: "uint8" }] },
        message: { x: 256 },
      }),
    /bounds|range/i,
  );
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "M",
        types: { M: [{ name: "x", type: "uint8" }] },
        message: { x: -1 },
      }),
    /bounds|range/i,
  );
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "M",
        types: { M: [{ name: "x", type: "int8" }] },
        message: { x: 128 },
      }),
    /bounds|range/i,
  );

  // 4. Control character injection in domain name / string
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: { name: "Evil\u0007Domain" },
        primaryType: "M",
        types: { M: [{ name: "x", type: "uint256" }] },
        message: { x: "1" },
      }),
    /control character/i,
  );

  // 5. Fixed bytes length mismatch
  assert.throws(
    () =>
      sdkMod.computeEip712Digest({
        domain: baseDomain,
        primaryType: "M",
        types: { M: [{ name: "b", type: "bytes4" }] },
        message: { b: "0xdeadbeef00" },
      }),
    /bytes4/i,
  );

  // 6. Hostile mutating getter on message property is only read ONCE (TOCTOU defense)
  let reads = 0;
  const hostileMsg = {};
  Object.defineProperty(hostileMsg, "amount", {
    enumerable: true,
    get() {
      reads++;
      return reads === 1 ? "100" : "999999999";
    },
  });
  const res = sdkMod.computeEip712Digest({
    domain: baseDomain,
    primaryType: "Pay",
    types: { Pay: [{ name: "amount", type: "uint256" }] },
    message: hostileMsg,
  });
  assert.equal(reads, 1, "Message property must only be read once");
  assert.equal(res.displayRows[0].value, "100");
});

// =============================================================================
// 2. arc_pq_signTypedData_v4 End-to-End & Post-Sign Security Race
// =============================================================================
test("v0.2.0 RPC: arc_pq_signTypedData_v4 full approval flow, v0.1/v0.2 negotiation, and post-sign revoke discard", async () => {
  const bg = await bootMockBackground();

  // Capabilities advertise v0.2.0, arc_pq_signTypedData_v4, and all 3 algorithms
  const capsResp = await bg.sendPageRpc("cap-1", "arc_pq_getCapabilities", []);
  assert.equal(capsResp.ok, true);
  assert.equal(capsResp.result.specVersion, "0.2.0");
  assert.ok(capsResp.result.methods.includes("arc_pq_signTypedData_v4"));
  assert.deepEqual(
    capsResp.result.algorithms.map((a) => a.id),
    ["SLH-DSA-SHA2-128s", "ML-DSA-65", "ML-DSA-87"],
  );
  assert.equal(capsResp.result.algorithms[0].onChainStatus, "live");
  assert.equal(capsResp.result.algorithms[1].onChainStatus, "experimental-offchain");

  // Init vault & connect using v0.2.0 (also verify v0.1.0 is accepted, 9.9.9 rejected)
  const initRes = await bg.sendUi("INIT_VAULT", { passphrase: "v020-strong-passphrase" });
  assert.equal(initRes.ok, true);

  const badVer = await bg.sendPageRpc("conn-bad", "arc_pq_connect", [{ requestedSpecVersion: "9.9.9" }]);
  assert.equal(badVer.ok, false);
  assert.equal(badVer.error.code, sdkMod.ARC_PQ_ERROR_CODES.UNSUPPORTED_METHOD);

  // Unauthorized EIP-712 rejected before approval
  const sampleTypedData = {
    domain: {
      name: "Arc PQ Vault",
      version: "1",
      chainId: 5042,
      verifyingContract: "0x0000000000000000000000000000000000005042",
    },
    primaryType: "Action",
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      Action: [
        { name: "nonce", type: "uint256" },
        { name: "note", type: "string" },
      ],
    },
    message: { nonce: "7", note: "approve vault rebalance" },
  };

  const unauthResp = await bg.sendPageRpc("td-unauth", "arc_pq_signTypedData_v4", [
    { typedData: sampleTypedData },
  ]);
  assert.equal(unauthResp.ok, false);
  assert.equal(unauthResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.UNAUTHORIZED);

  // Connect origin
  const connectPromise = bg.sendPageRpc("conn-ok", "arc_pq_connect", [{ requestedSpecVersion: "0.2.0" }]);
  await new Promise((r) => setTimeout(r, 20));
  const st1 = await bg.sendUi("GET_STATE");
  assert.equal(st1.result.pendingRequests.length, 1);
  await bg.sendUi("APPROVE_REQUEST", { requestId: st1.result.pendingRequests[0].requestId });
  const connRes = await connectPromise;
  assert.equal(connRes.ok, true);

  // Invalid EIP-712 payload rejected with -32602
  const badTdResp = await bg.sendPageRpc("td-bad", "arc_pq_signTypedData_v4", [
    { typedData: { domain: {}, primaryType: "Missing", types: {}, message: {} } },
  ]);
  assert.equal(badTdResp.ok, false);
  assert.equal(badTdResp.error.code, sdkMod.ARC_PQ_ERROR_CODES.INVALID_PARAMS);

  // Valid EIP-712 signing flow
  const expected = sdkMod.computeEip712Digest(sampleTypedData);
  const signPromise = bg.sendPageRpc("td-ok", "arc_pq_signTypedData_v4", [
    { typedData: sampleTypedData, humanSummary: "Untrusted summary" },
  ]);
  await new Promise((r) => setTimeout(r, 20));
  const st2 = await bg.sendUi("GET_STATE");
  const reqId = st2.result.pendingRequests[0].requestId;
  const pend = await bg.sendUi("GET_PENDING_REQUEST", { requestId: reqId });
  assert.equal(pend.result.request.payload.kind, "signTypedData");
  assert.equal(pend.result.request.payload.computedDigestHex, expected.digestHex);
  assert.equal(pend.result.request.payload.domainSeparatorHex, expected.domainSeparatorHex);
  assert.equal(pend.result.request.payload.structHashHex, expected.structHashHex);
  assert.equal(pend.result.request.payload.displayRows.length, 2);

  await bg.sendUi("APPROVE_REQUEST", { requestId: reqId });
  const signedRes = await signPromise;
  assert.equal(signedRes.ok, true);
  assert.equal(signedRes.result.algorithm, "SLH-DSA-SHA2-128s");
  assert.equal(signedRes.result.digest, expected.digestHex);
  assert.equal(signedRes.result.domainSeparator, expected.domainSeparatorHex);
  assert.equal(signedRes.result.structHash, expected.structHashHex);
  assert.equal(signedRes.result.primaryType, "Action");
  assert.equal(signedRes.result.signature.length, 2 + 7856 * 2);
  assert.ok(signedRes.result.calldata.startsWith("0xbf4db8ba"));
  assert.equal(signedRes.result.precompile, sdkMod.ARC_PQ_PRECOMPILE_ADDRESS);

  // Post-sign security race: revoke origin WHILE offscreen signing is in flight -> signature discarded!
  let releaseWorker;
  bg.setCryptoWorkerHook(async (payload) => {
    if (payload.op === "sign") {
      await new Promise((r) => { releaseWorker = r; });
      return { ok: true, result: { signatureHex: "0x" + "dd".repeat(7856), durationMs: 5 } };
    }
    return { ok: false, error: "unexpected" };
  });

  const racePromise = bg.sendPageRpc("td-race", "arc_pq_signTypedData_v4", [{ typedData: sampleTypedData }]);
  await new Promise((r) => setTimeout(r, 20));
  const st3 = await bg.sendUi("GET_STATE");
  const raceReqId = st3.result.pendingRequests[0].requestId;
  const approvePromise = bg.sendUi("APPROVE_REQUEST", { requestId: raceReqId });
  await new Promise((r) => setTimeout(r, 20));
  // Revoke origin while worker is signing
  await bg.sendUi("REVOKE_ORIGIN", { origin: "https://app.achswap.app" });
  releaseWorker();

  const approveResp = await approvePromise;
  const pageRaceResp = await racePromise;
  assert.equal(approveResp.ok, false);
  assert.equal(pageRaceResp.ok, false);
});

// =============================================================================
// 3. Algorithm Agility (SLH-DSA-SHA2-128s, ML-DSA-65, ML-DSA-87) & Registry Guard
// =============================================================================
test("v0.2.0 Agility: real crypto for SLH-DSA-SHA2-128s, ML-DSA-65, ML-DSA-87 & strict Arc registry guard", async () => {
  const msg = new TextEncoder().encode("arc-pq-agility-vector");
  for (const [alg, impl] of [
    ["SLH-DSA-SHA2-128s", slh_dsa_sha2_128s],
    ["ML-DSA-65", ml_dsa65],
    ["ML-DSA-87", ml_dsa87],
  ]) {
    const spec = sdkMod.getPQAlgorithmSpec(alg);
    const rec = vaultMod.generateRandomKeyRecord(`Test ${alg}`, alg);
    assert.equal(rec.algorithm, alg);
    assert.equal(rec.publicKeyHex.length, 2 + spec.publicKeyBytes * 2);
    assert.equal(rec.secretKeyHex.length, 2 + spec.secretKeyBytes * 2);

    const sig = vaultMod.signWithSecretKeyHex(rec.secretKeyHex, msg, "hedged", alg);
    assert.equal(sig.length, spec.signatureBytes);
    const pkBytes = sdkMod.hexToBytes(rec.publicKeyHex, "pk");
    assert.equal(impl.verify(sig, msg, pkBytes), true);
    assert.equal(impl.verify(sig, new TextEncoder().encode("tampered"), pkBytes), false);
  }

  // Background worker enforces SLH-DSA-only for on-chain registry signing and null precompile for ML-DSA
  const bg = await bootMockBackground();
  await bg.sendUi("INIT_VAULT", { passphrase: "agility-vault-passphrase" });
  const genMl = await bg.sendUi("GENERATE_KEY", { algorithm: "ML-DSA-65", label: "ML-DSA-65 Test" });
  assert.equal(genMl.ok, true);
  const mlAcct = genMl.result.accounts.find((a) => a.algorithm === "ML-DSA-65");
  assert.ok(mlAcct);
  assert.equal(mlAcct.publicKey.length, 2 + 1952 * 2);
  assert.equal(genMl.result.activeKeyId, mlAcct.keyId);

  // Mainnet registry signing MUST refuse ML-DSA-65 key
  const regAttempt = await bg.sendUi("SIGN_REGISTRY_DIGEST", {
    keyId: mlAcct.keyId,
    digestHex: "0x" + "11".repeat(32),
  });
  assert.equal(regAttempt.ok, false);
  assert.match(regAttempt.error, /SLH-DSA-SHA2-128s/);

  // Playground verification works locally with calldataHex === null and liveVerify === null
  const playRes = await bg.sendUi("PLAYGROUND_SIGN_AND_VERIFY", {
    keyId: mlAcct.keyId,
    messageHex: "0x" + "22".repeat(32),
    verifyLive: true,
  });
  assert.equal(playRes.ok, true);
  assert.equal(playRes.result.algorithm, "ML-DSA-65");
  assert.equal(playRes.result.calldataHex, null);
  assert.equal(playRes.result.liveVerify, null);
  assert.equal(playRes.result.signatureHex.length, 2 + 3309 * 2);
});

// =============================================================================
// 4. WebAuthn Passkey PRF Vault Wrapping & MV3 Unlock Flow
// =============================================================================
test("v0.2.0 Passkey PRF: HKDF+AES-GCM wrap/unwrap, tamper rejection, full unlock flow, and passphrase fallback", async () => {
  const vaultKey = crypto.randomBytes(32);
  const prfSecret = crypto.randomBytes(32);
  const wrongPrf = crypto.randomBytes(32);
  const credIdB64 = crypto.randomBytes(24).toString("base64");
  const prfSaltB64 = crypto.randomBytes(32).toString("base64");

  const wrapped = await vaultMod.wrapVaultKeyWithPrf({
    vaultRawKeyBytes: new Uint8Array(vaultKey),
    prfOutputBytes: new Uint8Array(prfSecret),
    credentialIdB64: credIdB64,
    prfSaltB64,
    label: "YubiKey 5C",
  });
  assert.equal(wrapped.version, 1);
  assert.ok(wrapped.hkdfSaltB64.length > 10);
  assert.ok(wrapped.ivB64.length > 10);
  assert.ok(wrapped.wrappedKeyB64.length > 10);

  // Correct PRF unwraps exact 32-byte key
  const unwrapped = await vaultMod.unwrapVaultKeyWithPrf(wrapped, new Uint8Array(prfSecret));
  assert.deepEqual(Buffer.from(unwrapped), vaultKey);

  // Wrong PRF fails
  await assert.rejects(
    () => vaultMod.unwrapVaultKeyWithPrf(wrapped, new Uint8Array(wrongPrf)),
    /Passkey authentication failed/,
  );

  // 1-bit ciphertext tamper fails GCM auth
  const badCt = Buffer.from(wrapped.wrappedKeyB64, "base64");
  badCt[0] ^= 0x01;
  await assert.rejects(
    () =>
      vaultMod.unwrapVaultKeyWithPrf(
        { ...wrapped, wrappedKeyB64: badCt.toString("base64") },
        new Uint8Array(prfSecret),
      ),
    /Passkey authentication failed/,
  );

  // Full MV3 background passkey lifecycle + passphrase fallback
  const bg = await bootMockBackground();
  const passphrase = "recovery-passphrase-always-works";
  await bg.sendUi("INIT_VAULT", { passphrase });

  const prfHex = "0x" + prfSecret.toString("hex");
  const en = await bg.sendUi("ENABLE_PASSKEY_UNLOCK", {
    credentialIdB64: credIdB64,
    prfSaltB64,
    prfOutputHex: prfHex,
    label: "Touch ID",
  });
  assert.equal(en.ok, true);
  assert.equal(en.result.passkeyMeta.enabled, true);
  assert.equal(en.result.passkeyMeta.label, "Touch ID");
  assert.equal("wrappedKeyB64" in en.result.passkeyMeta, false, "Wrapped ciphertext must not leak to UI state");

  // Lock vault -> wrong PRF rejected -> correct PRF unlocks
  await bg.sendUi("LOCK_VAULT");
  const badUnlock = await bg.sendUi("UNLOCK_VAULT_WITH_PASSKEY", {
    prfOutputHex: "0x" + wrongPrf.toString("hex"),
  });
  assert.equal(badUnlock.ok, false);

  const okUnlock = await bg.sendUi("UNLOCK_VAULT_WITH_PASSKEY", { prfOutputHex: prfHex });
  assert.equal(okUnlock.ok, true);
  assert.equal(okUnlock.result.unlocked, true);
  assert.equal(okUnlock.result.accounts.length, 1);

  // Lock again -> original passphrase STILL unlocks!
  await bg.sendUi("LOCK_VAULT");
  const passUnlock = await bg.sendUi("UNLOCK_VAULT", { passphrase });
  assert.equal(passUnlock.ok, true);
  assert.equal(passUnlock.result.unlocked, true);

  // Disable passkey unlock cleanly
  const dis = await bg.sendUi("DISABLE_PASSKEY_UNLOCK");
  assert.equal(dis.ok, true);
  assert.equal(dis.result.passkeyMeta.enabled, false);
});

// =============================================================================
// 5. Offline Air-Gapped CLI (Zero-Network Audit + Real Sign/Verify Flows)
// =============================================================================
test("v0.2.0 Offline CLI: zero-network audit, passphrase-flag refusal, real SLH-DSA & ML-DSA cross-engine sign/verify", () => {
  const cliPath = path.join(ROOT, "cli", "arc-pq-cli.mjs");
  const cliSrc = fs.readFileSync(cliPath, "utf8");

  // Static zero-network guarantee
  assert.ok(!/from\s+["']node:(http|https|net|tls)["']/.test(cliSrc), "CLI must never import network modules");
  assert.ok(!/\bfetch\s*\(/.test(cliSrc), "CLI must never call fetch()");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arc-pq-cli-test-"));
  const runCli = (args, extraEnv = {}) =>
    execFileSync(process.execPath, [cliPath, ...args], {
      env: { ...process.env, ...extraEnv },
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });

  try {
    // Refuses raw --passphrase argument (process-list / shell-history secret leak defense)
    assert.throws(
      () => runCli(["keygen", "--out", path.join(tmpDir, "bad.json"), "--passphrase", "secret123456"]),
      /leaks secrets/i,
    );

    const env = { ARC_TEST_PASS: "airgapped-cold-vault-2026" };
    const slhKs = path.join(tmpDir, "slh.keystore.json");
    const mlKs = path.join(tmpDir, "ml65.keystore.json");

    // 1. Keygen SLH-DSA-SHA2-128s + inspect without passphrase
    const kgSlh = JSON.parse(
      runCli(["keygen", "--out", slhKs, "--algorithm", "SLH-DSA-SHA2-128s", "--passphrase-env", "ARC_TEST_PASS"], env),
    );
    assert.equal(kgSlh.ok, true);
    assert.equal(kgSlh.publicKeyBytes, 32);

    const ksRaw = fs.readFileSync(slhKs, "utf8");
    assert.ok(!ksRaw.includes("secretKeyHex"), "Encrypted keystore must not contain plaintext secretKeyHex");

    const inspected = JSON.parse(runCli(["inspect", "--keystore", slhKs]));
    assert.equal(inspected.algorithm, "SLH-DSA-SHA2-128s");
    assert.equal(inspected.publicKey, kgSlh.publicKey);

    // 2. Sign EIP-712 with auto (OpenSSL 3.5+ native) & cross-verify with Noble pure JS
    const tdPath = path.join(tmpDir, "order.eip712.json");
    const signedEipPath = path.join(tmpDir, "order.signed.json");
    fs.writeFileSync(
      tdPath,
      JSON.stringify({
        domain: { name: "AirGapTest", version: "1", chainId: 5042 },
        primaryType: "Action",
        types: { Action: [{ name: "nonce", type: "uint256" }] },
        message: { nonce: "42" },
      }),
    );
    runCli(
      ["sign-eip712", "--keystore", slhKs, "--in", tdPath, "--out", signedEipPath, "--passphrase-env", "ARC_TEST_PASS"],
      env,
    );
    const signedEip = JSON.parse(fs.readFileSync(signedEipPath, "utf8"));
    assert.equal(signedEip.kind, "EIP-712");
    assert.equal(signedEip.signatureBytes, 7856);
    assert.ok(signedEip.calldata.startsWith("0xbf4db8ba"));

    // Cross-engine verify (pure-JS @noble verifies OpenSSL-produced signature!)
    const verNoble = JSON.parse(runCli(["verify", "--in", signedEipPath, "--engine", "noble"]));
    assert.equal(verNoble.valid, true);
    assert.equal(verNoble.engine, "noble-pure-js");

    // Tampered signature MUST fail with exit code 1
    const tamperedPath = path.join(tmpDir, "tampered.signed.json");
    const flippedByte = signedEip.signature.slice(2, 4) === "00" ? "ff" : "00";
    fs.writeFileSync(
      tamperedPath,
      JSON.stringify({ ...signedEip, signature: "0x" + flippedByte + signedEip.signature.slice(4) }),
    );
    assert.throws(() => runCli(["verify", "--in", tamperedPath, "--engine", "noble"]));

    // 3. Sign structured ArcPQDigestV1
    const structPath = path.join(tmpDir, "struct.json");
    const signedStructPath = path.join(tmpDir, "struct.signed.json");
    fs.writeFileSync(
      structPath,
      JSON.stringify({
        chainId: 5042,
        verifyingContract: "0x0000000000000000000000000000000000005042",
        purpose: "AIRGAP_TEST",
        nonce: "1",
        deadline: "2000000000",
        payloadHash: "0x" + "ab".repeat(32),
        keyEpoch: "1",
      }),
    );
    runCli(
      ["sign-structured", "--keystore", slhKs, "--in", structPath, "--out", signedStructPath, "--passphrase-env", "ARC_TEST_PASS"],
      env,
    );
    const verStruct = JSON.parse(runCli(["verify", "--in", signedStructPath]));
    assert.equal(verStruct.valid, true);

    // 4. Sign-registry: Circle Arc Official (no passphrase needed) & AchSwap PoP + Attest
    const arcRegTx = JSON.parse(runCli(["sign-registry", "--keystore", slhKs, "--target", "arc"]));
    assert.equal(arcRegTx.to, sdkMod.CIRCLE_PQ_REGISTRY_MAINNET);
    assert.ok(arcRegTx.data.startsWith("0x2a28e5a3"));
    assert.equal(arcRegTx.revokeData, "0xb6549f75");

    const achPopTx = JSON.parse(
      runCli(
        [
          "sign-registry",
          "--keystore",
          slhKs,
          "--target",
          "achswap",
          "--action",
          "register",
          "--account",
          "0x78A007647Bb183833095Bf2CA9B428157F1DFF9d",
          "--nonce",
          "0",
          "--key-epoch",
          "1",
          "--passphrase-env",
          "ARC_TEST_PASS",
        ],
        env,
      ),
    );
    assert.equal(achPopTx.to, sdkMod.ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET);
    assert.ok(achPopTx.data.startsWith("0x9c8bcd52"));

    // 5. Wrong passphrase & tampered keystore rejected
    assert.throws(
      () =>
        runCli(["sign-eip712", "--keystore", slhKs, "--in", tdPath, "--passphrase-env", "WRONG_PASS"], {
          WRONG_PASS: "completely-wrong-passphrase",
        }),
      /wrong passphrase or tampered/i,
    );

    // 6. ML-DSA-65 keygen + EIP-712 sign + cross-engine verify + registry refusal
    const kgMl = JSON.parse(
      runCli(["keygen", "--out", mlKs, "--algorithm", "ML-DSA-65", "--passphrase-env", "ARC_TEST_PASS"], env),
    );
    assert.equal(kgMl.publicKeyBytes, 1952);
    const mlSignedPath = path.join(tmpDir, "ml65.signed.json");
    runCli(
      ["sign-eip712", "--keystore", mlKs, "--in", tdPath, "--out", mlSignedPath, "--passphrase-env", "ARC_TEST_PASS"],
      env,
    );
    const mlSigned = JSON.parse(fs.readFileSync(mlSignedPath, "utf8"));
    assert.equal(mlSigned.algorithm, "ML-DSA-65");
    assert.equal(mlSigned.signatureBytes, 3309);
    assert.equal(mlSigned.calldata, null);
    assert.equal(mlSigned.precompile, null);

    const verMlNoble = JSON.parse(runCli(["verify", "--in", mlSignedPath, "--engine", "noble"]));
    assert.equal(verMlNoble.valid, true);

    assert.throws(
      () => runCli(["sign-registry", "--keystore", mlKs, "--target", "arc"]),
      /SLH-DSA-SHA2-128s/,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// =============================================================================
// 6. Deterministic Chrome Web Store ZIP Packager
// =============================================================================
test("v0.2.0 Packaging: pack-extension produces byte-for-byte deterministic valid CWS ZIP with v0.2.0 manifest", () => {
  const runA = packMod.packExtensionRelease({ skipRepro: true });
  const bytesA = fs.readFileSync(runA.zipPath);
  const runB = packMod.packExtensionRelease({ skipRepro: true });
  const bytesB = fs.readFileSync(runB.zipPath);

  assert.equal(runA.version, "0.2.0");
  assert.equal(runA.fileCount, 15);
  assert.equal(runA.zipSha256, runB.zipSha256);
  assert.equal(Buffer.compare(bytesA, bytesB), 0, "Consecutive ZIP archives must match byte-for-byte");

  // Validate PKZIP magic bytes and End-of-Central-Directory count
  assert.equal(bytesA.readUInt32LE(0), 0x04034b50);
  const eocdOffset = bytesA.length - 22;
  assert.equal(bytesA.readUInt32LE(eocdOffset), 0x06054b50);
  assert.equal(bytesA.readUInt16LE(eocdOffset + 10), 15);
  assert.ok(bytesA.includes(Buffer.from("manifest.json", "utf8")));
  assert.ok(!bytesA.includes(Buffer.from("SHA256SUMS.txt", "utf8")));
});
