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

Measured on Windows x64 workstation (Node `v26.3.0`, OpenSSL `3.5.6`, `@noble/post-quantum@0.5.4`, 5 iterations):

| Implementation | Operation | Min | Median | Max |
|---|---|---:|---:|---:|
| `@noble/post-quantum@0.5.4` (pure JS, used in MV3 worker) | `keygen` | 1,691 ms | **1,917 ms** | 1,998 ms |
| `@noble/post-quantum@0.5.4` (pure JS, used in MV3 worker) | `sign` (deterministic, 32 B) | 13,577 ms | **13,814 ms** | 14,549 ms |
| `@noble/post-quantum@0.5.4` (pure JS, used in MV3 worker) | `sign` (hedged, 32 B) | 12,621 ms | **13,128 ms** | 14,425 ms |
| `@noble/post-quantum@0.5.4` (pure JS, used in MV3 worker) | `verify` (32 B) | 5.3 ms | **5.3 ms** | 5.9 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `keygen` | 58.5 ms | **136.5 ms** | 146.2 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `sign` (32 B) | 829.1 ms | **994.7 ms** | 1,058.4 ms |
| OpenSSL `3.5.6` (native C, Node `node:crypto`) | `verify` (32 B) | 1.1 ms | **1.1 ms** | 1.3 ms |
| WebCrypto `PBKDF2-SHA-256` (600,000 iters, 3-iter run) | vault unlock / KDF | 319.0 ms | **375.5 ms** | 476.7 ms |

### UX & Architecture Notes
- Pure-JS `SLH-DSA-SHA2-128s` signing runs inside an **isolated MV3 Offscreen Document / Web Worker** so the browser UI and approval popup remain responsive with a clear progress indicator during the ~10–15 second signature computation.
- Verification takes only ~5 ms in JS (~1.1 ms in native C), enabling instant local pre-flight checks before any RPC or on-chain call.
- Run `npm run bench` to reproduce signing, verification, and PBKDF2-SHA-256 (600,000 iterations) vault KDF benchmarks on your own machine.
