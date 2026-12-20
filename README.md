# Arc PQ Signer

**Developed by AchSwap**

*An open-source post-quantum (**NIST FIPS 205 `SLH-DSA-SHA2-128s`** live on Arc Mainnet + experimental off-chain **NIST FIPS 204 `ML-DSA-65` / `ML-DSA-87`** agility) signing companion, **EIP-712 (`arc_pq_signTypedData_v4`)** + `ArcPQDigestV1` provider specification, TypeScript SDK, offline air-gapped CLI, Solidity verifier, and cross-language test vector suite for the Arc ecosystem.*

> **Experimental · Developer-first · Non-custodial by design · MIT License**  
> Free to use, zero fees, commercial reuse permitted under MIT. Not affiliated with or endorsed by Circle or Arc.

---

## Verified Arc Mainnet Precompile Target

Empirically verified via read-only `eth_call` / `eth_estimateGas` against live **Arc Mainnet (Chain ID `5042`, blocks `#36906019` and `#36906666`)**:

- **Precompile:** `0x1800000000000000000000000000000000000004`
- **Solidity Interface:** `verifySlhDsaSha2128s(bytes publicKey, bytes message, bytes signature) external view returns (bool)`
- **Selector:** `0xbf4db8ba`
- **Algorithm & Framing:** Pure NIST FIPS 205 `SLH-DSA-SHA2-128s`, empty context (`ctx = ""`), `pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`
- **Direct Verification Cost (32 B digest, 8,132 B calldata):** `382,528` gas (`~$0.00765` USDC at 20 gwei floor / `~$0.00956` USDC at 25 gwei)

## Deployed Contracts on Arc Mainnet (`5042`)

| Contract | Owner / Source | Address (Arc Mainnet `5042`) | Purpose |
|---|---|---|---|
| **Circle Official `PQRegistry`** | Circle ([`circlefin/evm-key-registry-contracts`](https://github.com/circlefin/evm-key-registry-contracts), immutable, cross-chain `CREATE2`) | [`0x878231F41DA08c3F5dE43a3dD552634262De2BD8`](https://arc.etherscan.io/address/0x878231F41DA08c3F5dE43a3dD552634262De2BD8) *(+ Arc `PQSignatureLog` `0xE87B…CF07`)* | **Official cross-chain recovery registry.** Anchors an account's raw 32-byte `SLH-DSA-SHA2-128s` public key (`scheme = 0x0000…0200…00010001`) via `register(scheme, payload)` without on-chain PQ verification. Supported directly by `@achswap/arc-pq-sdk`, extension popup, and demo dApp. |
| **AchSwap `AchPQKeyRegistry`** | AchSwap (MIT, immutable, zero custody, Sourcify `exact_match`) | [`0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf`](https://arc.etherscan.io/address/0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf) (block `#36962791`) | **Separate Arc-native precompile verification sandbox.** Calls Arc's `0x1800…0004` precompile on-chain to verify 7,856-byte FIPS 205 Proof-of-Possession (`registerKey`, [`0x71a0a206…dfd5cc`](https://arc.etherscan.io/tx/0x71a0a2060c45927322642ed52d72ac0e10a64b0f6da844f210f4430636dfd5cc)) and on-chain attestations (`attest`, [`0xa0ec8d5f…2b364c`](https://arc.etherscan.io/tx/0xa0ec8d5f9c7f0d9c5f76affe3e93263b31e7872996d701f66b3fbc4be42b364c)). |
| **AchSwap `AchPQSignatureEnforcer`** | AchSwap (MIT, immutable, zero admin, Sourcify `exact_match`) | [`0x079268D2B8f00d3E59EAbA52Cc1e1D3B583dcdBf`](https://arc.etherscan.io/address/0x079268D2B8f00d3E59EAbA52Cc1e1D3B583dcdBf) (block `#37004061`) | **MetaMask Delegation Framework v1.3.0 `ICaveatEnforcer`** bound to `DelegationManager` (`0xdb9B…7dB3`). Requires a valid 7,856-byte `SLH-DSA-SHA2-128s` signature verified by `0x1800…0004` on every delegated execution; supports pinned PQ keys, Circle's `PQRegistry`, and AchSwap's `AchPQKeyRegistry` (including EOA `keySubject` lookup for smart accounts). |

---

## Repository Structure

| Path | Description |
|---|---|
| `extension/` | Strict MV3 Chrome extension (`v0.2.0`): AES-256-GCM + PBKDF2-600k encrypted vault with optional **WebAuthn Passkey PRF unlock** (passphrase always retained as fallback), multi-algorithm keygen (`SLH-DSA-SHA2-128s` Arc-live + `ML-DSA-65`/`ML-DSA-87` off-chain), trusted **EIP-712 (`arc_pq_signTypedData_v4`)** & `ArcPQDigestV1` approval popups, dual-registry `Register` tab (**Arc Official** `0x8782…2BD8` & **AchSwap** `0xd360…b5cf`), and built-in read-only verifier |
| `cli/arc-pq-cli.mjs` | **Zero-network air-gapped CLI signer** (`npm run cli`): prefers native Node/OpenSSL 3.5+ (~570ms SLH-DSA, <1ms ML-DSA) with `@noble/post-quantum@0.8.0` fallback; PBKDF2-600k + AES-256-GCM encrypted keystores (`0600`), supports `keygen`, `inspect`, `sign-structured`, `sign-eip712`, `sign-registry` (Circle + AchSwap), and `verify` |
| `spec/ARC-PQ-PROVIDER-SPEC.md` | Experimental Proposal `v0.2.0` (backwards-compatible with `v0.1.0`) for collision-free `arc-pq:*` discovery, `ArcPQDigestV1`, `arc_pq_signTypedData_v4` (EIP-712), and versioned algorithm agility |
| `sdk/` | `@achswap/arc-pq-sdk` TypeScript library (provider discovery, `computeArcPQDigestV1`, spec-exact hardened `computeEip712Digest`, versioned `PQ_ALGORITHM_REGISTRY`, pluggable `ArcPQSignerBackend` interface for browser/CLI/HSM backends, Circle & AchSwap registry helpers, read-only `verifyOnArcPrecompile`) |
| `contracts/` | MIT Quantum Arc Solidity suite (`AchPQVerifier.sol`, `AchPQKeyRegistry.sol`, `AchPQSignatureEnforcer.sol`, `AchPQSafeGuard.sol`, interfaces, and `PRIVILEGED_SURFACE_INVENTORY.md`) matching the SDK byte-for-byte |
| `test-vectors/` | Deterministic positive & negative `SLH-DSA-SHA2-128s` + `ArcPQDigestV1` test vectors cross-verified across `@noble/post-quantum@0.8.0`, OpenSSL 3.5+, and Arc Mainnet |
| `benchmarks/` | Reproducible client/server `SLH-DSA-SHA2-128s`, `ML-DSA-65`, `ML-DSA-87`, KDF, and Arc gas/USDC cost benchmarks (`RESULTS.md`) |
| `examples/demo-dapp/` | Standalone zero-bundler developer demo dApp proving collision-free discovery alongside EIP-6963 wallets, EIP-712 & `ArcPQDigestV1` signing, and 1-click MetaMask registration & attestation for both Arc Official and AchSwap |
| `PRIVACY.md` & `docs/PUBLISHING.md` | Chrome Web Store privacy policy, deterministic `.zip` packager (`npm run pack:extension`), and exact npm & CWS release publishing runbook |
| `SECURITY.md` | Complete MV3, WebAuthn PRF, EIP-712, and offline CLI threat model, trust boundaries, and honest limitations |

---

## Reproducible Build & Verification

Requires Node.js `>= 22.0.0`.

```bash
npm ci
npm run check           # Strict TypeScript check across SDK + extension
npm run build           # Compiles SDK + deterministic MV3 bundle + SHA256SUMS.txt
npm run repro:check     # Verifies two clean consecutive builds match byte-for-byte
npm run audit:licenses  # Verifies every installed dependency has a permissive license
npm run test:vectors    # Cross-verifies all 8 vectors (@noble + OpenSSL 3.5+ + SDK)
npm run test:security   # Hostile-page, iframe, nav-race, vault, EIP-712, PRF, ML-DSA, CLI tests
npm run pack:extension  # Repro-verified deterministic Chrome Web Store .zip + SHA256SUMS.txt
```

### Offline Air-Gapped CLI Signer
Generate an encrypted keystore and sign `ArcPQDigestV1`, EIP-712 typed data, or Arc/AchSwap registry transactions completely offline (auto-uses native Node/OpenSSL 3.5+ when available):

```bash
npm run cli -- keygen --out ./my-arc-pq.keystore.json --algorithm SLH-DSA-SHA2-128s
npm run cli -- inspect --keystore ./my-arc-pq.keystore.json
npm run cli -- sign-eip712 --keystore ./my-arc-pq.keystore.json --in ./order.eip712.json --out ./signed.json
npm run cli -- verify --in ./signed.json
```

See [docs/PUBLISHING.md](docs/PUBLISHING.md) for npm (`@achswap/arc-pq-sdk`) and Chrome Web Store publishing commands.

To also cross-verify every test vector via read-only `eth_call` against live Arc Mainnet:

```bash
npm run test:vectors:live
```

### Loading the Extension in Chrome (Developer Testing)
1. Run `npm ci && npm run build`.
2. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**.
3. Select `extension/dist/`.

---

## Honest Limitations

- **Experimental software:** Intended for developer testing, protocol prototyping, and opt-in application-layer PQ authorization.
- **ECDSA accounts remain ECDSA-dependent:** Signing with `SLH-DSA-SHA2-128s` does not replace native EOA ECDSA signatures until protocol-level post-quantum account abstraction (e.g., EIP-8141) ships.
- **Read-only `eth_call` ≠ on-chain attestation:** Playground verification checks validity against Arc's live precompile without sending a transaction.
- **Browser / JS memory limits:** Secret key buffers are overwritten (`.fill(0)`) after use as best-effort hygiene, but JavaScript engines and compromised browsers/OSes cannot guarantee complete memory erasure.
- **Pure-JS signing latency:** `SLH-DSA-SHA2-128s` signing in pure JS (`@noble/post-quantum@0.8.0`) takes ~1.3–1.5 seconds median on a laptop CPU (executed off the UI thread in a dedicated Web Worker; cryptographic parameters are never weakened for speed).
