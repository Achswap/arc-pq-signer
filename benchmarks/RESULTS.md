# Benchmarks & Overhead Measurements (Gate `G3`)

All measurements below were collected using exact NIST FIPS 205 **`SLH-DSA-SHA2-128s`** (`pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`, Pure mode, empty context — live on Arc `0x1800...0004`) and NIST FIPS 204 **`ML-DSA-65`** (`pk = 1,952 B`, `sig = 3,309 B`) / **`ML-DSA-87`** (`pk = 2,592 B`, `sig = 4,627 B`, off-chain experimental agility) parameters. Cryptographic parameters are **never** weakened for performance.

---

## 1. Arc Mainnet On-Chain Verification Cost (`eth_estimateGas`, Read-Only)

Measured empirically against live **Arc Mainnet (Chain ID `5042`, blocks `#36906019` and `#36906666`)** at `0x1800000000000000000000000000000000000004` (`verifySlhDsaSha2128s(bytes,bytes,bytes)`, selector `0xbf4db8ba`):

| Payload | ABI Calldata Size | `eth_estimateGas` | EIP-2028 Intrinsic | EIP-7623 Floor | Implied Precompile Exec | Cost @ 20 gwei Floor | Cost @ 25 gwei Live |
|---|---:|---:|---:|---:|---:|---:|---:|
| 0 B message (valid) | 8,100 B | 382,115 | 147,948 | 338,370 | 234,167 | \$0.00764 USDC | \$0.00955 USDC |
| **32 B digest (valid)** | **8,132 B** | **382,528** | **148,352** | **339,380** | **234,176** | **\$0.00765 USDC** | **\$0.00956 USDC** |
| **32 B digest (invalid, 1-bit flip)** | **8,132 B** | **382,528** | **148,352** | **339,380** | **234,176** | **\$0.00765 USDC** | **\$0.00956 USDC** |
| 256 B message (valid) | 8,356 B | 386,171 | 151,924 | 348,310 | 234,247 | \$0.00772 USDC | \$0.00965 USDC |
| 1,024 B message (valid) | 9,124 B | 398,665 | 164,176 | 378,940 | 234,489 | \$0.00797 USDC | \$0.00997 USDC |

### Key Takeaways
- **Sub-cent verification on Arc:** Direct 32-byte digest verification costs **`\$0.00765–\$0.00956` USDC**.
- **Wrapper contract budget:** Adding outer Solidity ABI decoding, replay nonce storage, and domain checks puts single-signature wrapper transactions at roughly **`430k–520k` gas (`\$0.009–\$0.013` USDC)**, and a 2-of-3 governance quorum at **`800k–950k` gas (`\$0.016–\$0.024` USDC)**.
- **EIP-7623 does not bind for 32 B digests:** Always verify canonical 32-byte `ArcPQDigestV1` digests rather than multi-kilobyte raw payloads.

---

## 2. Client & Server Signing / Verification Latency

Measured single-threaded on an **AMD Ryzen 5 PRO 3500U w/ Radeon Vega Mobile Gfx** (4 cores / 8 threads, x64, Windows 11 build `26300`, 14 GB usable RAM, Node `v26.3.0`, OpenSSL `3.5.6`, `@noble/post-quantum@0.8.0`, warmups discarded before timing):

### 2.1 NIST FIPS 205 `SLH-DSA-SHA2-128s` (Arc Mainnet Live Precompile)

| Implementation | Operation | Iterations (`n`) | Min | Median | p95 | Max |
|---|---|---:|---:|---:|---:|---:|
| `@noble/post-quantum@0.8.0` (pure JS, MV3 worker) | `keygen` | 20 | 169.3 ms | **255.2 ms** | 346.7 ms | 363.2 ms |
| `@noble/post-quantum@0.8.0` (pure JS, MV3 worker) | `sign` (deterministic, 32 B) | 10 | 1,588.0 ms | **2,273.3 ms** | 3,610.4 ms | 3,610.4 ms |
| `@noble/post-quantum@0.8.0` (pure JS, MV3 worker) | `sign` (hedged, 32 B) | 10 | 1,318.9 ms | **1,874.9 ms** | 2,710.2 ms | 2,710.2 ms |
| `@noble/post-quantum@0.8.0` (pure JS, MV3 worker) | `verify` (32 B) | 100 | 1.1 ms | **1.3 ms** | 2.2 ms | 8.6 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli` default) | `keygen` | 30 | 76.0 ms | **98.4 ms** | 142.8 ms | 145.4 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli` default) | `sign` (32 B) | 25 | 535.9 ms | **611.1 ms** | 794.9 ms | 835.8 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli` default) | `verify` (32 B) | 100 | 0.4 ms | **0.5 ms** | 0.7 ms | 0.9 ms |

### 2.2 NIST FIPS 204 `ML-DSA-65` & `ML-DSA-87` (Off-Chain Experimental Agility)

| Implementation | Algorithm & Operation | Iterations (`n`) | Min | Median | p95 | Max |
|---|---|---:|---:|---:|---:|---:|
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-65 keygen` | 50 | 0.5 ms | **1.0 ms** | 1.5 ms | 2.7 ms |
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-65 sign` (32 B) | 50 | 0.7 ms | **1.9 ms** | 4.0 ms | 7.5 ms |
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-65 verify` (32 B) | 100 | 0.4 ms | **0.5 ms** | 0.9 ms | 1.1 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-65 keygen` | 100 | 0.3 ms | **0.3 ms** | 0.4 ms | 0.4 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-65 sign` (32 B) | 100 | 0.5 ms | **1.4 ms** | 3.7 ms | 7.6 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-65 verify` (32 B) | 100 | 0.3 ms | **0.3 ms** | 0.4 ms | 1.7 ms |
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-87 keygen` | 50 | 0.8 ms | **1.0 ms** | 1.4 ms | 1.5 ms |
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-87 sign` (32 B) | 50 | 0.9 ms | **1.5 ms** | 4.5 ms | 11.7 ms |
| `@noble/post-quantum@0.8.0` (pure JS) | `ML-DSA-87 verify` (32 B) | 100 | 0.7 ms | **0.9 ms** | 1.2 ms | 1.5 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-87 keygen` | 100 | 0.4 ms | **0.4 ms** | 0.6 ms | 0.7 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-87 sign` (32 B) | 100 | 0.8 ms | **1.8 ms** | 4.8 ms | 11.2 ms |
| OpenSSL `3.5.6` (native C, `arc-pq-cli`) | `ML-DSA-87 verify` (32 B) | 100 | 0.4 ms | **0.4 ms** | 0.8 ms | 1.2 ms |

### 2.3 Vault KDF

| Implementation | Operation | Iterations (`n`) | Min | Median | p95 | Max |
|---|---|---:|---:|---:|---:|---:|
| WebCrypto `PBKDF2-SHA-256` (600,000 iters) | vault unlock / KDF | 20 | 141.3 ms | **165.0 ms** | 196.0 ms | 202.8 ms |

### UX & Architecture Notes
- Upgrading from `@noble/post-quantum@0.5.4` to **`@noble/post-quantum@0.8.0`** cut pure-JS `SLH-DSA-SHA2-128s` signing from ~7–15 seconds down to **~1.3–2.3 s median** (varying with laptop thermal throttling; ~0.55–0.61 s via native OpenSSL 3.5.6 in `cli/arc-pq-cli.mjs`), with byte-for-byte identical deterministic test vectors.
- Pure-JS signing runs inside an **isolated MV3 Offscreen Document / Web Worker** so the browser UI and approval popup remain responsive with a clear progress indicator.
- Off-chain `ML-DSA-65` and `ML-DSA-87` sign in **~1.4–1.9 ms** (sub-2 ms in pure JS and native OpenSSL alike), preparing the extension, SDK, and CLI for future FIPS 204 precompiles or off-chain PQ co-signing.
- Run `npm run bench` (or `BENCH_ITERS=N npm run bench`) to reproduce all benchmarks on your own hardware.
