# Security Policy — Arc PQ Signer

> **Experimental Developer Companion — Non-Custodial by Design**  
> **Arc PQ Signer** is an experimental post-quantum (`SLH-DSA-SHA2-128s` / NIST FIPS 205) signing companion developed by **AchSwap** under the MIT License. It is intended for research, protocol integration testing, and opt-in application-layer post-quantum authorization — **not** as a standalone replacement for hardware security modules or audited production custody.

---

## 1. Threat Model & Trust Boundaries

```
Untrusted Zone (Web Page)        Bridge (Content Script)      Trusted Zone (MV3 Extension)
┌────────────────────────┐      ┌───────────────────────┐    ┌────────────────────────────────┐
│ dApp JS / Hostile Page │      │ Isolated Content World│    │ Background Service Worker      │
│  window.arcPQ (frozen) │─msg─▶│  Relays structured    │───▶│  Derives origin/tab/frame from │
│  arc-pq:* DOM events   │◀─msg─│  RPC envelopes only   │◀───│  Chrome MessageSender ONLY     │
│  (ALL DATA UNTRUSTED)  │      │  NO vault/storage     │    │  Rejects iframes & bad origins │
└────────────────────────┘      └───────────────────────┘    │  Computes canonical digest     │
                                                             │  Trusted chrome-extension://   │
                                                             │  Approval Popup + Crypto Worker│
                                                             │  AES-256-GCM Encrypted Vault   │
                                                             └────────────────────────────────┘
```

### Explicit Security Controls
1. **Untrusted Page Boundary:** Every value originating from the web page (`humanSummary`, `decodedFields`, event payloads, `window.arcPQ` wrappers) is treated as untrusted. `Object.freeze(window.arcPQ)` is convenience only, never authentication.
2. **Trusted Origin & Frame Derivation:** Origin, `tabId`, `frameId`, and `documentId` are derived exclusively from Chrome's `runtime.MessageSender`. Non-top-level iframes (`frameId !== 0`), `file://`, `data:`, `blob:`, opaque `"null"` origins, and non-HTTPS origins (except `http://localhost` and `http://127.0.0.1` for local development) are rejected with `-32004`.
3. **Request Binding & Navigation Race Defense:** Every pending approval request is bound to `(requestId, tabId, documentId, origin, expiresAt)` with a 5-minute TTL, rejects duplicate `requestId`s, and is immediately invalidated on tab closure or URL/document navigation.
4. **Storage Isolation:** Both `chrome.storage.local` and `chrome.storage.session` explicitly call `setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` on startup so content scripts can never read vault ciphertext or unlocked session state. Secret keys and vault ciphertext never cross page or content-script message channels.
5. **Authenticated Vault Encryption:** 64-byte `SLH-DSA-SHA2-128s` secret keys are encrypted at rest with versioned authenticated encryption: **PBKDF2-SHA-256 (600,000 iterations, random 16-byte salt)** → **AES-256-GCM (random 12-byte nonce per write)** via native browser WebCrypto (`crypto.subtle`).
6. **Trusted Digest Construction & Anti-Blind-Signing UI:** For `arc_pq_signStructured`, the extension computes the 32-byte `ArcPQDigestV1` digest itself from validated canonical fields and renders those exact fields in the trusted `chrome-extension://` approval window. Any site-supplied `humanSummary` or `decodedFields` is badged **UNTRUSTED SITE TEXT**. Raw/opaque signing (`arc_pq_signRaw`) is disabled by default, requires Developer Mode, displays an **OPAQUE / BLIND SIGNING** warning, and requires explicit checkbox acknowledgement plus fresh user approval.
7. **Developer Key Separation:** Deterministic test-seed keys are tagged `isDevTestKey: true`, isolated from randomly generated keys, prominently badged `DEV TEST KEY`, and gated behind Developer Mode.
8. **Strict MV3 Manifest & CSP:** Minimal permissions (`storage`, `alarms`, `offscreen`), `host_permissions` limited strictly to `https://rpc.mainnet.arc.io/*` for the built-in read-only precompile playground, strict CSP (`script-src 'self'; object-src 'self'`), zero remote code, zero `eval`, zero `wasm-unsafe-eval`.

---

## 2. Known Limitations (Honest Disclosure)

- **Browser / OS Compromise:** If the user's browser, OS, or another privileged extension is compromised, no browser-based software signer can guarantee key confidentiality. For high-value treasury operations, use air-gapped or hardware-isolated cold keys.
- **JavaScript Memory Erasure:** Although secret key `Uint8Array` buffers are overwritten with zeros (`.fill(0)`) immediately after signing and on lock/idle timeout as best-effort hygiene, JavaScript engines and garbage collectors **cannot guarantee complete physical memory erasure**.
- **ECDSA Independence:** Signing a payload with `SLH-DSA-SHA2-128s` does not change how existing EVM EOAs sign native transactions; EOA ownership remains ECDSA-dependent until protocol-level post-quantum account abstraction (e.g., EIP-8141) is finalized and deployed.
- **Read-Only Verification vs On-Chain Attestations:** The extension's built-in Playground performs read-only `eth_call` checks against `0x1800000000000000000000000000000000000004`. Read-only verification proves the signature matches the live Arc Mainnet precompile, but it does **not** broadcast a transaction or write an on-chain attestation.
- **Signing Latency:** Pure-JS `SLH-DSA-SHA2-128s` signing (`@noble/post-quantum@0.8.0`) takes ~1.3–1.5 seconds median on a laptop CPU (verified in `benchmarks/RESULTS.md`; longer on slower devices or under load). Signing runs off the UI thread so the popup remains responsive, and cryptographic parameters are never weakened for speed.

---

## 3. Reporting a Vulnerability

Please report security issues privately before public disclosure:
- **Email / Security Contact:** `security@achswap.app` (or GitHub Security Advisories on `github.com/Achswap/arc-pq-signer`)
- Include reproduction steps, affected version/commit, and impact assessment.
