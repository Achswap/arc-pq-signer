/**
 * Gate G2 — Collision-Free Provider Discovery Interop Test
 *
 * Executes the real built `extension/dist/inpage.js` inside a simulated browser
 * global alongside mock EIP-6963 wallets (MetaMask, Rabby) and `window.ethereum`
 * to prove zero EIP-6963 / RainbowKit / Wagmi wallet-picker pollution.
 */

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const INPAGE_BUNDLE = path.resolve(__dirname, "..", "extension", "dist", "inpage.js");

test("G2 Interop: inpage.js announces strictly on arc-pq:* with zero EIP-6963 or window.ethereum collision", () => {
  const code = fs.readFileSync(INPAGE_BUNDLE, "utf8");

  const listeners = new Map();
  const dispatched = [];
  const posted = [];
  const mockEthereum = Object.freeze({ isMetaMask: true, request: async () => "0x13b2" });

  class FakeEvent {
    constructor(type) {
      this.type = type;
    }
  }
  class FakeCustomEvent extends FakeEvent {
    constructor(type, init) {
      super(type);
      this.detail = init?.detail;
    }
  }

  const fakeWindow = {
    ethereum: mockEthereum,
    location: { origin: "https://trade.achswap.app" },
    crypto,
    Event: FakeEvent,
    CustomEvent: FakeCustomEvent,
    setTimeout,
    clearTimeout,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const arr = listeners.get(type) || [];
      listeners.set(type, arr.filter((x) => x !== fn));
    },
    dispatchEvent(ev) {
      dispatched.push(ev);
      for (const fn of listeners.get(ev.type) || []) {
        fn(ev);
      }
      return true;
    },
    postMessage(msg, targetOrigin) {
      posted.push({ msg, targetOrigin });
    },
  };
  fakeWindow.window = fakeWindow;

  // Register a mock EIP-6963 MetaMask wallet BEFORE injecting Arc PQ Signer
  fakeWindow.addEventListener("eip6963:requestProvider", () => {
    fakeWindow.dispatchEvent(
      new FakeCustomEvent("eip6963:announceProvider", {
        detail: {
          info: { uuid: "mm-1", name: "MetaMask", rdns: "io.metamask", icon: "data:image/svg+xml," },
          provider: mockEthereum,
        },
      }),
    );
  });

  const eip6963Announces = [];
  const arcPqAnnounces = [];
  fakeWindow.addEventListener("eip6963:announceProvider", (ev) => eip6963Announces.push(ev.detail));
  fakeWindow.addEventListener("arc-pq:announceProvider", (ev) => arcPqAnnounces.push(ev.detail));

  // Execute the actual built MV3 inpage.js
  vm.runInNewContext(code, fakeWindow);

  // 1. Initial announcement fired ONLY on arc-pq:announceProvider
  assert.equal(arcPqAnnounces.length, 1);
  assert.equal(eip6963Announces.length, 0);
  assert.equal(arcPqAnnounces[0].info.rdns, "app.achswap.arc-pq-signer");
  assert.equal(arcPqAnnounces[0].info.experimental, true);
  assert.equal(arcPqAnnounces[0].info.specVersion, "0.2.0");
  assert.deepEqual([...arcPqAnnounces[0].info.algorithms], [
    "SLH-DSA-SHA2-128s",
    "ML-DSA-65",
    "ML-DSA-87",
  ]);
  assert.equal(Object.isFrozen(arcPqAnnounces[0].info), true);
  assert.equal(Object.isFrozen(arcPqAnnounces[0].provider), true);

  // 2. Requesting EIP-6963 providers triggers ONLY MetaMask (zero Arc PQ pollution!)
  fakeWindow.dispatchEvent(new FakeEvent("eip6963:requestProvider"));
  assert.equal(eip6963Announces.length, 1);
  assert.equal(eip6963Announces[0].info.rdns, "io.metamask");

  // 3. window.ethereum is 100% untouched
  assert.strictEqual(fakeWindow.ethereum, mockEthereum);

  // 4. Requesting arc-pq providers re-announces cleanly
  fakeWindow.dispatchEvent(new FakeEvent("arc-pq:requestProvider"));
  assert.equal(arcPqAnnounces.length, 2);

  // 5. Convenience handle window.arcPQ is frozen, non-writable, non-configurable
  const desc = Object.getOwnPropertyDescriptor(fakeWindow, "arcPQ");
  assert.ok(desc);
  assert.equal(desc.writable, false);
  assert.equal(desc.configurable, false);
  assert.equal(Object.isFrozen(fakeWindow.arcPQ), true);
  assert.equal(fakeWindow.arcPQ.isArcPQ, true);
});
