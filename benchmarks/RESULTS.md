# Benchmarks & Overhead Measurements (Gate `G3`)

All measurements below were collected using exact NIST FIPS 205 **`SLH-DSA-SHA2-128s`** parameters (`pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`, Pure mode, empty context). Cryptographic parameters are **never** weakened for performance.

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

| Implementation | Operation | Iterations (`n`) | Min | Median | p95 | Max |
|---|---|---:|---:|---:|---:|---:|
| `@noble/post-quantum@0.8.0` (pure JS, used in MV3 worker) | `keygen` | 20 | 157.2 ms | **163.8 ms** | 168.9 ms | 171.9 ms |
| `@noble/post-quantum@0.8.0` (pure JS, used in MV3 worker) | `sign` (deterministic, 32 B) | 10 | 1,250.8 ms | **1,305.7 ms** | 1,785.8 ms | 1,785.8 ms |
| `@noble/post-quantum@0.8.0` (pure JS, used in MV3 worker) | `sign` (hedged, 32 B) | 10 | 1,292.6 ms | **1,470.1 ms** | 1,914.7 ms | 1,914.7 ms |
| `@noble/post-quantum@0.8.0` (pure JS, used in MV3 worker) | `verify` (32 B) | 100 | 1.3 ms | **1.8 ms** | 3.4 ms | 10.0 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `keygen` | 30 | 77.4 ms | **84.9 ms** | 131.7 ms | 135.4 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `sign` (32 B) | 25 | 514.6 ms | **573.2 ms** | 659.0 ms | 692.0 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `verify` (32 B) | 100 | 0.5 ms | **0.5 ms** | 0.6 ms | 0.7 ms |
| WebCrypto `PBKDF2-SHA-256` (600,000 iters) | vault unlock / KDF | 20 | 143.2 ms | **149.6 ms** | 158.7 ms | 162.6 ms |

### UX & Architecture Notes
- Upgrading from `@noble/post-quantum@0.5.4` to **`@noble/post-quantum@0.8.0`** cut pure-JS `SLH-DSA-SHA2-128s` median latency on the same hardware by **7.3× for `keygen`** (`1,191.6 ms` → `163.8 ms`), **6.5× for deterministic `sign`** (`8,547.7 ms` → `1,305.7 ms`), **4.9× for hedged `sign`** (`7,135.7 ms` → `1,470.1 ms`), and **3.2× for `verify`** (`5.7 ms` → `1.8 ms`), with byte-for-byte identical deterministic test vectors.
- Pure-JS `SLH-DSA-SHA2-128s` signing runs inside an **isolated MV3 Offscreen Document / Web Worker** so the browser UI and approval popup remain responsive with a clear progress indicator (~1.3–1.5 s median on a laptop Ryzen 5 PRO 3500U, longer on slower CPUs or under load).
- Verification takes only ~1.8 ms median in JS (~0.5 ms in native C), enabling instant local pre-flight checks before any RPC or on-chain call.
- Run `npm run bench` (or `BENCH_ITERS=N npm run bench`) to reproduce signing, verification, and PBKDF2-SHA-256 (600,000 iterations) vault KDF benchmarks on your own hardware.
