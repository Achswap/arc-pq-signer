# Arc PQ Provider Specification (`arc-pq-v1`)

> **Status:** **Experimental Proposal (v0.2.0)** — Published by **AchSwap** under the MIT License.  
> Backwards-compatible with `v0.1.0` callers (`requestedSpecVersion: "0.1.0"` or `"0.2.0"`).  
> This document is **NOT** an adopted Ethereum Improvement Proposal (EIP), ERC, W3C standard, or Circle/Arc official specification. Interfaces may change before stabilization.

---

## 1. Motivation & Design Goals

Arc Mainnet (Chain ID `5042`) exposes an on-chain post-quantum signature verification precompile (`SLH-DSA-SHA2-128s`, NIST FIPS 205) at `0x1800000000000000000000000000000000000004`. Existing EVM wallets do not natively generate 7,856-byte `SLH-DSA-SHA2-128s` signatures.

This specification defines a minimal, open, collision-free companion provider interface so web applications on Arc can discover and request post-quantum signatures **without touching or polluting existing EIP-1193 / EIP-6963 EVM wallet flows**.

### Non-Goals & Trust Model
- **Not an EVM wallet:** Companion signers do **not** manage ECDSA keys, submit transactions, or emit `eip6963:announceProvider` events.
- **Untrusted page boundary:** All page-context scripts, `window` globals, custom DOM events, and site-supplied summaries are **untrusted**. `Object.freeze(window.arcPQ)` is convenience only — never a security boundary.
- **Trusted origin binding:** Conformant browser extensions MUST derive `origin`, `tabId`, `frameId`, and `documentId` exclusively from the browser's trusted extension messaging metadata (e.g., Chrome `runtime.MessageSender`), reject non-top-level frames (`frameId !== 0`), and reject insecure origins.
- **Honest scope:** A valid `SLH-DSA-SHA2-128s` signature proves authorization by the holder of the corresponding PQ key over a specific digest. It does not by itself eliminate ECDSA dependence on existing EVM accounts or guarantee device/OS security.

---

## 2. Verified Arc Mainnet Precompile Binding (Phase 0 Empirical Truth)

Empirically verified via read-only `eth_call` / `eth_estimateGas` against Arc Mainnet (Chain ID `5042`, blocks `#36906019` and `#36906666`):

- **Address:** `0x1800000000000000000000000000000000000004`
- **Algorithm:** Pure NIST FIPS 205 **`SLH-DSA-SHA2-128s`** with empty context (`ctx = ""`)
- **Sizes:** `publicKey` = **32 bytes**, `secretKey` = **64 bytes** (never leaves signer), `signature` = **7,856 bytes**
- **Solidity Interface:**
  ```solidity
  function verifySlhDsaSha2128s(
      bytes calldata publicKey,
      bytes calldata message,
      bytes calldata signature
  ) external view returns (bool);
  ```
- **Selector:** `0xbf4db8ba` (`keccak256("verifySlhDsaSha2128s(bytes,bytes,bytes)")[0..4]`)
- **Framing:** Pass the raw message `M` directly. The precompile applies Pure FIPS 205 framing (`0x00 || 0x00 || M`) internally. Passing pre-framed bytes, Internal-mode signatures, or non-empty context signatures returns `false`.
- **Error Semantics:**
  - Valid lengths (`pk == 32 B`, `sig == 7,856 B`) with invalid signature → returns 32-byte ABI `bool(false)` (does not revert).
  - Malformed calldata → reverts (`Input too short`, `Invalid selector`, `Execution reverted`, `Invalid verifying key length`, `Invalid signature length`).
  - Unassigned slots (`0x1800…0005`, `…0099`) → revert `OpcodeNotFound`.

---

## 3. Collision-Free Provider Discovery

To avoid colliding with RainbowKit, Wagmi, MetaMask, Rabby, Coinbase Wallet, or any EIP-6963 multi-wallet modal, companion signers MUST NOT emit `eip6963:announceProvider` or modify `window.ethereum`.

### 3.1 Custom Window Events
1. **Announcement (`arc-pq:announceProvider`):**
   On page load and whenever it receives `arc-pq:requestProvider`, a provider dispatches:
   ```ts
   window.dispatchEvent(
     new CustomEvent("arc-pq:announceProvider", {
       detail: Object.freeze({
         info: Object.freeze({
           uuid: string,          // RFC 4122 UUIDv4 unique per page-load injection
           name: string,          // e.g. "Arc PQ Signer"
           rdns: string,          // e.g. "app.achswap.arc-pq-signer"
           specVersion: "0.2.0",
           algorithms: Object.freeze(["SLH-DSA-SHA2-128s", "ML-DSA-65", "ML-DSA-87"]),
           experimental: true,
         }),
         provider, // Frozen ArcPQProvider handle
       }),
     })
   );
   ```
2. **Discovery Request (`arc-pq:requestProvider`):**
   A web application dispatches `window.dispatchEvent(new Event("arc-pq:requestProvider"))` after registering its listener for `arc-pq:announceProvider`.
3. **Convenience Global (`window.arcPQ`):**
   A single companion signer MAY additionally define a non-writable, non-configurable, frozen `window.arcPQ` pointing to its `provider` handle. Applications SHOULD prefer event-based discovery so multiple experimental PQ signers can coexist cleanly.

---

## 4. Canonical Domain-Separated Digest (`ArcPQDigestV1`)

For all structured signing requests (`arc_pq_signStructured`), **the trusted signer MUST compute the 32-byte digest itself** from validated structured fields and MUST display those exact fields to the user prior to approval. Sites cannot supply a pre-computed digest for structured signing.

### 4.1 Exact Preimage & Hash Definition
```text
DOMAIN_TAG = keccak256(utf8("ARC_PQ_SIGNER_V1"))
           = 0x... (computed identically in Solidity, TypeScript, and test vectors)

purposeHash = keccak256(utf8(purpose))

preimage (256 bytes, standard Solidity abi.encode):
  [  0.. 31] bytes32  DOMAIN_TAG
  [ 32.. 63] uint256  chainId             (big-endian uint256; Arc Mainnet = 5042)
  [ 64.. 95] address  verifyingContract   (12 zero bytes + 20-byte address)
  [ 96..127] bytes32  purposeHash         (keccak256(bytes(purpose)))
  [128..159] uint256  nonce               (big-endian uint256)
  [160..191] uint256  deadline            (big-endian uint256 Unix timestamp in seconds)
  [192..223] bytes32  payloadHash         (32-byte commitment to operation payload)
  [224..255] uint256  keyEpoch            (big-endian uint256; invalidates prior epochs)

digest (32 bytes) = keccak256(preimage)
```

Passing this 32-byte `digest` as `message` to `verifySlhDsaSha2128s(publicKey, digest, signature)` binds every signature to:
- Network (`chainId`),
- Target contract (`verifyingContract`),
- Operation domain (`purpose`),
- Replay counter (`nonce`),
- Expiry (`deadline`),
- Operation content (`payloadHash`), and
- Key lifecycle epoch (`keyEpoch`).

---

## 5. RPC Methods & Version Negotiation

Every method is invoked via:
```ts
provider.request<T>({ method: string, params?: unknown }): Promise<T>
```

### 5.1 `arc_pq_getCapabilities` (No Permission Required)
Returns signer capabilities without exposing any public keys or vault state:
```json
{
  "specVersion": "0.2.0",
  "signerName": "Arc PQ Signer",
  "signerVersion": "0.2.0",
  "experimental": true,
  "algorithms": [
    {
      "id": "SLH-DSA-SHA2-128s",
      "fips": "FIPS-205",
      "mode": "pure-empty-context",
      "publicKeyBytes": 32,
      "signatureBytes": 7856,
      "onChainStatus": "live",
      "precompile": {
        "chainId": 5042,
        "address": "0x1800000000000000000000000000000000000004",
        "selector": "0xbf4db8ba",
        "signature": "verifySlhDsaSha2128s(bytes,bytes,bytes)"
      }
    },
    {
      "id": "ML-DSA-65",
      "fips": "FIPS-204",
      "mode": "pure-empty-context",
      "publicKeyBytes": 1952,
      "signatureBytes": 3309,
      "onChainStatus": "experimental-offchain",
      "precompile": null
    },
    {
      "id": "ML-DSA-87",
      "fips": "FIPS-204",
      "mode": "pure-empty-context",
      "publicKeyBytes": 2592,
      "signatureBytes": 4627,
      "onChainStatus": "experimental-offchain",
      "precompile": null
    }
  ],
  "methods": [
    "arc_pq_getCapabilities",
    "arc_pq_connect",
    "arc_pq_disconnect",
    "arc_pq_getAccounts",
    "arc_pq_signStructured",
    "arc_pq_signTypedData_v4",
    "arc_pq_signRaw"
  ],
  "developerModeEnabled": false
}
```

### 5.2 `arc_pq_connect` (Requires Interactive User Approval)
Requests origin-scoped permission to read the selected PQ public key metadata.
- **Params:** `[{ requestedSpecVersion?: "0.1.0" | "0.2.0" }]`
- **Response:** `{ origin: string, accounts: ArcPQAccount[] }`
  where `ArcPQAccount` is:
  ```ts
  {
    keyId: string;           // Local non-secret key identifier
    label: string;           // User-chosen label
    algorithm: "SLH-DSA-SHA2-128s" | "ML-DSA-65" | "ML-DSA-87";
    publicKey: `0x${string}`;// 32B (SLH-DSA), 1,952B (ML-DSA-65), or 2,592B (ML-DSA-87) hex
    isDevTestKey: boolean;   // True if derived from deterministic developer test seed
    createdAt: string;       // ISO 8601
  }
  ```

### 5.3 `arc_pq_getAccounts` (Origin-Scoped)
Returns currently permitted `ArcPQAccount[]` for the calling origin, or `[]` if not connected or vault is locked. Never triggers an approval popup.

### 5.4 `arc_pq_disconnect`
Revokes permission for the calling origin immediately. Returns `{ disconnected: true }`.

### 5.5 `arc_pq_signStructured` (Always Requires Fresh Interactive Approval)
Signs a canonical `ArcPQDigestV1` computed inside the trusted extension.
- **Params:** `[{ publicKey?: "0x...", structured: ArcPQStructuredRequest, humanSummary?: string, hedging?: "hedged" | "deterministic" }]`
  ```ts
  interface ArcPQStructuredRequest {
    chainId: number;                // Positive integer, e.g. 5042
    verifyingContract: `0x${string}`; // 20-byte hex address
    purpose: string;                // 1..64 ASCII printable chars, e.g. "PLAYGROUND_ATTESTATION"
    nonce: string;                  // Decimal uint256 string (0..2^256-1)
    deadline: string;               // Decimal uint256 Unix seconds
    payloadHash: `0x${string}`;     // 32-byte hex (66 chars)
    keyEpoch: string;               // Decimal uint256 string
    decodedFields?: Record<string, string>; // Optional site-supplied display hints (badged UNTRUSTED)
  }
  ```
- **Security Rules:**
  - Extension MUST validate every field type and bound before opening the approval popup.
  - Extension MUST compute `digest = ArcPQDigestV1(...)` locally and display every canonical field independently.
  - Any `humanSummary` or `decodedFields` from the page MUST be visually labeled **UNTRUSTED SITE TEXT**.
  - Fresh click confirmation is required for every call (no silent signing).
- **Response:**
  ```ts
  {
    algorithm: "SLH-DSA-SHA2-128s" | "ML-DSA-65" | "ML-DSA-87";
    framing: "fips205-pure-empty-context" | "fips204-pure-empty-context";
    publicKey: `0x${string}`;       // 32 B / 1,952 B / 2,592 B
    digest: `0x${string}`;          // 32 bytes (computed by extension)
    signature: `0x${string}`;       // 7,856 B / 3,309 B / 4,627 B
    calldata: `0x${string}` | null; // 8,132 B for SLH-DSA-SHA2-128s; null for off-chain ML-DSA
    precompile: "0x1800000000000000000000000000000000000004" | null;
    selector: "0xbf4db8ba" | null;
    isDevTestKey: boolean;
  }
  ```

### 5.6 `arc_pq_signTypedData_v4` (Always Requires Fresh Interactive Approval)
Signs a standard **EIP-712** typed structured data payload computed inside the trusted extension (`keccak256(0x1901 || domainSeparator || structHash)`), allowing any EVM/Arc protocol with its own EIP-712 schema to obtain structured post-quantum signatures without a custom adapter or blind signing.
- **Params:** `[{ publicKey?: "0x...", typedData: Eip712TypedDataInput | string, humanSummary?: string, hedging?: "hedged" | "deterministic" }]`
- **Security Rules:**
  - Extension MUST parse, validate, and strictly bound `domain`, `primaryType`, `types`, and `message` (rejecting prototype-pollution keys, cyclic struct graphs, unknown types, out-of-range integer widths, oversized arrays/strings, and control characters).
  - Extension MUST compute `domainSeparator`, `structHash`, and `digest` locally and display the canonical domain fields, digests, and flattened typed message fields independently in the trusted `chrome-extension://` approval popup.
  - Any `humanSummary` from the page MUST be visually labeled **UNTRUSTED SITE TEXT**.
  - Fresh click confirmation is required for every call (no silent signing).
- **Response:**
  ```ts
  {
    algorithm: "SLH-DSA-SHA2-128s" | "ML-DSA-65" | "ML-DSA-87";
    framing: "fips205-pure-empty-context" | "fips204-pure-empty-context";
    publicKey: `0x${string}`;
    primaryType: string;
    domainSeparator: `0x${string}`; // 32 bytes
    structHash: `0x${string}`;      // 32 bytes
    digest: `0x${string}`;          // 32 bytes = keccak256(0x1901 || domainSeparator || structHash)
    signature: `0x${string}`;
    calldata: `0x${string}` | null;
    precompile: "0x1800000000000000000000000000000000000004" | null;
    selector: "0xbf4db8ba" | null;
    isDevTestKey: boolean;
  }
  ```

### 5.7 `arc_pq_signRaw` (Developer Mode Only · Opaque / Blind Signing)
Signs an arbitrary byte payload (`0..4096` bytes) directly with Pure FIPS 205 (`ctx = ""`).
- **Gating:** MUST be rejected with `-32001` unless **Developer Mode** is explicitly enabled in the extension.
- **UI Warning:** Approval popup MUST prominently flag **OPAQUE / BLIND SIGNING** and require an explicit checkbox acknowledgement in addition to clicking Approve.
- **Params:** `[{ publicKey?: "0x...", messageHex: "0x...", humanSummary?: string, hedging?: "hedged" | "deterministic" }]`
- **Response:** Same structure as `arc_pq_signStructured` (with `messageHex` instead of `digest`).

---

## 6. Standard Error Codes

| Code | Name | Meaning |
|---:|---|---|
| `4001` | `USER_REJECTED` | User rejected the connection or signature request |
| `4100` | `UNAUTHORIZED` | Origin has not been granted permission via `arc_pq_connect` |
| `4200` | `UNSUPPORTED_METHOD` | Unknown method, unsupported spec version, or unsupported algorithm |
| `4900` | `VAULT_LOCKED` | Signer vault is uninitialized or locked |
| `-32602` | `INVALID_PARAMS` | Schema validation failed (bad lengths, non-uint256, oversized payload) |
| `-32001` | `BLIND_SIGNING_DISABLED` | `arc_pq_signRaw` blocked because Developer Mode is disabled |
| `-32002` | `REQUEST_INVALIDATED` | Request expired (TTL), tab closed, or tab navigated before approval |
| `-32003` | `DUPLICATE_REQUEST` | Duplicate `requestId` or too many pending requests from origin |
| `-32004` | `UNTRUSTED_ORIGIN_OR_FRAME` | Request originated from an iframe (`frameId !== 0`) or disallowed origin |

---

## 7. Permission Lifecycle & Pending Request Binding

1. Permissions are keyed strictly by trusted `origin` (scheme + host + port) from `MessageSender.url`.
2. Users can revoke any single origin or revoke all origins from the extension Permissions view, or a site can call `arc_pq_disconnect`.
3. Every pending interactive request is bound to `(requestId, tabId, documentId, origin, expiresAt)`.
4. If the originating tab closes, navigates to a different URL/document, or exceeds the 5-minute TTL, the pending request MUST be invalidated immediately and rejected with `-32002`.
