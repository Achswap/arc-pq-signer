# Privacy Policy — Arc PQ Signer

**Last updated:** 2026-12-20
**Maintainer:** AchSwap (`support@achswap.app`)
**Repository:** https://github.com/Achswap/arc-pq-signer

Arc PQ Signer is an open-source, non-custodial Chrome Manifest V3 extension for generating local post-quantum keypairs (NIST FIPS 205 `SLH-DSA-SHA2-128s` and experimental NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87`) and signing structured digests (`ArcPQDigestV1` and EIP-712 typed data) for the Arc ecosystem.

## 1. Data We Collect

**None.** Arc PQ Signer does **not** collect, transmit, sell, rent, or share any personal information, browsing history, IP addresses, wallet addresses, private keys, passphrases, analytics, crash reports, or telemetry.

- There are **zero** third-party analytics SDKs, ad networks, or remote trackers.
- There are **zero** remote scripts or CDN requests (enforced by a strict MV3 Content Security Policy: `script-src 'self'`).

## 2. Local Storage Only

All extension state stays strictly inside your local browser profile:

- **Encrypted Key Vault (`chrome.storage.local`):** Private post-quantum keys are encrypted locally using PBKDF2-HMAC-SHA-256 (600,000 iterations) and AES-256-GCM. Secret keys never leave the extension context and are never exposed to web pages.
- **Optional Passkey PRF Envelope (`chrome.storage.local`):** If you opt in to WebAuthn Passkey Unlock, only the WebAuthn credential ID, random salt, and HKDF-wrapped vault AES key ciphertext are stored locally. Biometrics never leave your authenticator.
- **Origin Permissions & UI Preferences (`chrome.storage.local`):** Stores the list of web origins you explicitly approve via `arc_pq_connect` and optional UI preferences (selected registry tab and optional Arc EVM address you enter for read-only registry lookups). You can revoke any origin or wipe the local vault at any time in **Settings**.
- **Ephemeral Unlocked Session (`chrome.storage.session`):** Cleared automatically when you click **Lock**, when the idle auto-lock timer expires, or when the browser closes.

## 3. Network Requests

The extension requests host permission strictly for one endpoint: `https://rpc.mainnet.arc.io/*`.

- No background polling or automatic network calls happen without user action.
- Network requests to `https://rpc.mainnet.arc.io` occur **only** when you explicitly click:
  - **Check** or **Build & Simulate** on the **Register** tab (read-only `eth_call` / `eth_estimateGas` against Circle's `PQRegistry` or AchSwap's `AchPQKeyRegistry`), or
  - **Sign & Verify** on the **Verify** tab with the live Arc Mainnet checkbox enabled (read-only `eth_call` against Arc's `0x1800000000000000000000000000000000000004` precompile).
- These requests transmit only the public call parameters needed for the read-only JSON-RPC call (public key, message digest, and signature — never private keys or passphrases).

## 4. Chrome Web Store Permission Justifications

- `storage`: Persist the locally encrypted vault, optional passkey wrapper, and user-approved origin permissions.
- `alarms`: Enforce automatic idle vault locking in MV3 service workers.
- `offscreen`: Run post-quantum key generation and signing inside a dedicated background worker so the popup UI stays responsive without blocking the main thread.
- `https://rpc.mainnet.arc.io/*`: Optional user-initiated read-only `eth_call` verification and registry simulation on Arc Mainnet (Chain ID 5042).

## 5. Contact

Questions or security disclosures: `support@achswap.app` or open an issue at https://github.com/Achswap/arc-pq-signer.
