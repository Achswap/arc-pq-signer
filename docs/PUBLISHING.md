# Publishing Guide — Arc PQ Signer (`v0.2.0`)

This guide contains the exact verification and publishing commands for:
1. Publishing **`@achswap/arc-pq-sdk`** to npm
2. Packaging and submitting **`Arc PQ Signer`** (`release/arc-pq-signer-v0.2.0-chrome.zip`) to the Chrome Web Store

---

## 0. Pre-Release Verification (Run Before Any Publish)

Run from the repository root (`arc-pq-signer/`):

```bash
npm run test
npm run test:vectors:live
npm run audit:licenses
npm run repro:check
npm run pack:extension
```

Confirm:
- `npm run test` passes (`check`, `build`, deterministic vectors, security gates, interop discovery, and `v0.2.0` upgrades suite).
- `npm run audit:licenses` reports `violations=0`.
- `npm run repro:check` reports `15/15 files matched byte-for-byte`.
- `npm run pack:extension` produces `release/arc-pq-signer-v0.2.0-chrome.zip` and `release/SHA256SUMS.txt`.

---

## 1. Publish `@achswap/arc-pq-sdk` to npm

### Prerequisites
- An npm account with publish access to the `@achswap` scope (2FA enabled recommended).

### Commands

```bash
# 1. Authenticate with npm (if not already logged in)
npm login
npm whoami

# 2. Build fresh SDK artifacts (ESM + .d.ts declarations)
npm run build:sdk

# 3. Inspect exact tarball contents before publishing
cd sdk
npm pack --dry-run

# 4. Publish publicly under the @achswap scope
npm publish --access public
```

Verify installation afterwards in a scratch directory:
```bash
npm view @achswap/arc-pq-sdk
```

---

## 2. Publish Chrome Extension to the Chrome Web Store

### Step A — Build the Deterministic Release Archive

From the repository root:

```bash
npm run pack:extension
```

Artifact to upload:
- `release/arc-pq-signer-v0.2.0-chrome.zip`
- SHA-256 checksum recorded in `release/SHA256SUMS.txt` (attach both to the GitHub Release `v0.2.0` so anyone can verify byte-for-byte reproducibility).

### Step B — Chrome Web Store Developer Dashboard Submission

Open https://chrome.google.com/webstore/devconsole and upload `release/arc-pq-signer-v0.2.0-chrome.zip`.

Use the following exact store listing fields:

- **Name:** `Arc PQ Signer`
- **Summary (<= 132 chars):**
  `Post-quantum signing companion for Arc (FIPS 205 SLH-DSA-SHA2-128s, EIP-712, FIPS 204 ML-DSA agility, passkey PRF) — by AchSwap.`
- **Category:** `Developer Tools` (or `Productivity`)
- **Privacy Policy URL:**
  `https://github.com/Achswap/arc-pq-signer/blob/main/PRIVACY.md`
- **Homepage / Support URL:**
  `https://github.com/Achswap/arc-pq-signer`

#### Permission Justifications (Copy-Paste for CWS Review Form)

- **Single purpose:**
  `Non-custodial post-quantum cryptographic key vault and signing companion for the Arc blockchain ecosystem (NIST FIPS 205 SLH-DSA-SHA2-128s and experimental FIPS 204 ML-DSA-65/87), exposing an isolated arc-pq:* provider without touching window.ethereum or EIP-6963.`
- **`storage`:**
  `Stores the user's locally encrypted post-quantum key vault (PBKDF2-SHA-256 + AES-256-GCM), optional WebAuthn PRF wrapped vault key envelope, user-approved site origins, and ephemeral unlocked session state.`
- **`alarms`:**
  `Enforces the user-configured idle auto-lock timeout inside the Manifest V3 service worker so unlocked vault keys are automatically zeroized after inactivity.`
- **`offscreen`:**
  `Runs CPU-intensive post-quantum key generation and signing (@noble/post-quantum) in an isolated offscreen worker document so the extension popup and browser UI never freeze.`
- **Host permission (`https://rpc.mainnet.arc.io/*`):**
  `Used strictly when the user manually triggers read-only JSON-RPC eth_call verification against Arc Mainnet's 0x1800000000000000000000000000000000000004 SLH-DSA precompile or read-only registry status/simulation against Circle's PQRegistry and AchSwap's AchPQKeyRegistry. Zero background polling and zero telemetry.`
- **Content scripts (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`):**
  `Announces the isolated collision-free arc-pq:announceProvider discovery channel to web apps so Arc dApps can request post-quantum signatures alongside existing EVM wallets without modifying window.ethereum or EIP-6963. Content scripts never read chrome.storage or private keys.`
- **Remote code declaration:**
  `No, I am not using remote code.` (Strict MV3 CSP `script-src 'self'`, zero eval, zero remote scripts.)
- **Data usage certification:**
  Check all boxes confirming zero personal data collection, zero selling/sharing, and zero telemetry.

#### Required Store Assets Checklist
- **Store icon:** `extension/assets/icons/icon128.png` (`128x128`)
- **Screenshots:** Capture at least 2–3 PNGs at `1280x800` (or `640x400`) showing:
  1. Keys tab (FIPS 205 + FIPS 204 algorithm selector + AES-256-GCM vault)
  2. Register tab (Arc Official Circle PQRegistry + AchSwap AchPQKeyRegistry dual selector)
  3. Trusted Approval popup (EIP-712 typed data + Chrome-verified origin)

---

## 3. Tag & Push GitHub Release (`v0.2.0`)

```bash
git push origin main
git tag -a v0.2.0 -m "Arc PQ Signer v0.2.0: EIP-712, ML-DSA agility, Passkey PRF, Air-gapped CLI, CWS packaging"
git push origin v0.2.0
```

Then upload `release/arc-pq-signer-v0.2.0-chrome.zip` and `release/SHA256SUMS.txt` to the GitHub Release page for `v0.2.0`.
