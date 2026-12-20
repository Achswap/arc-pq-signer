import type { PQAlgorithmId } from "./algorithms.js";
import type { HexString } from "./types.js";

/**
 * Pluggable post-quantum signer backend interface.
 *
 * Allows applications, relayers, and wallets to swap seamlessly between:
 *   - Browser extension (`Arc PQ Signer` MV3 offscreen worker)
 *   - Offline / air-gapped CLI (`arc-pq-cli` using OpenSSL 3.5+ or `@noble/post-quantum@0.8.0`)
 *   - Server-side Node OpenSSL 3.5+ co-signer
 *   - Future hardware wallet / HSM backends once FIPS 205/204 hardware support ships
 */
export interface ArcPQSignerBackendInfo {
  readonly backendId: string;
  readonly name: string;
  readonly custodyModel: "browser-vault" | "offline-cli" | "server-cosigner" | "hsm";
  readonly algorithms: readonly PQAlgorithmId[];
}

export interface ArcPQSignerPublicKey {
  readonly keyId: string;
  readonly algorithm: PQAlgorithmId;
  readonly publicKey: HexString;
}

export interface ArcPQSignDigestParams {
  readonly keyId?: string;
  readonly digest: Uint8Array;
  readonly hedging?: "hedged" | "deterministic";
}

export interface ArcPQSignDigestOutput {
  readonly algorithm: PQAlgorithmId;
  readonly publicKey: HexString;
  readonly signature: Uint8Array;
}

export interface ArcPQVerifyDigestParams {
  readonly algorithm: PQAlgorithmId;
  readonly publicKey: Uint8Array;
  readonly digest: Uint8Array;
  readonly signature: Uint8Array;
}

export interface ArcPQSignerBackend {
  readonly info: ArcPQSignerBackendInfo;
  getPublicKey(keyId?: string): Promise<ArcPQSignerPublicKey>;
  signDigest(params: ArcPQSignDigestParams): Promise<ArcPQSignDigestOutput>;
  verifyDigest(params: ArcPQVerifyDigestParams): Promise<boolean>;
}
