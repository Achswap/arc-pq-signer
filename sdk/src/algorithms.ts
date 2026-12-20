import {
  ARC_MAINNET_CHAIN_ID,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  ARC_PQ_VERIFY_SIGNATURE,
  CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  SLH_DSA_PUBLIC_KEY_BYTES,
  SLH_DSA_SECRET_KEY_BYTES,
  SLH_DSA_SEED_BYTES,
  SLH_DSA_SIGNATURE_BYTES,
} from "./constants.js";
import type { HexString } from "./types.js";

/**
 * Versioned post-quantum algorithm identifiers supported by Arc PQ Signer.
 *
 * - `SLH-DSA-SHA2-128s` (NIST FIPS 205): LIVE on Arc Mainnet precompile `0x1800...0004`
 *   and Circle's on-chain PQRegistry.
 * - `ML-DSA-65` / `ML-DSA-87` (NIST FIPS 204): Experimental off-chain / forward-compatible
 *   algorithm agility. Arc Mainnet does not yet expose an on-chain ML-DSA verification
 *   precompile; these schemes are explicitly marked `experimental-offchain`.
 */
export type PQAlgorithmId = "SLH-DSA-SHA2-128s" | "ML-DSA-65" | "ML-DSA-87";

export type PQAlgorithmFraming =
  | "fips205-pure-empty-context"
  | "fips204-pure-empty-context";

export interface PQAlgorithmPrecompileBinding {
  readonly chainId: number;
  readonly address: HexString;
  readonly selector: HexString;
  readonly signature: string;
}

export interface PQAlgorithmSpec {
  readonly id: PQAlgorithmId;
  readonly fips: "FIPS-205" | "FIPS-204";
  readonly mode: "pure-empty-context";
  readonly framing: PQAlgorithmFraming;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  readonly seedBytes: number;
  readonly onChainStatus: "live" | "experimental-offchain";
  readonly precompile: PQAlgorithmPrecompileBinding | null;
  readonly circleSchemeCode: HexString | null;
}

export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952 as const;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032 as const;
export const ML_DSA_65_SIGNATURE_BYTES = 3309 as const;
export const ML_DSA_65_SEED_BYTES = 32 as const;

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592 as const;
export const ML_DSA_87_SECRET_KEY_BYTES = 4896 as const;
export const ML_DSA_87_SIGNATURE_BYTES = 4627 as const;
export const ML_DSA_87_SEED_BYTES = 32 as const;

export const PQ_ALGORITHM_REGISTRY: Readonly<Record<PQAlgorithmId, PQAlgorithmSpec>> = Object.freeze({
  "SLH-DSA-SHA2-128s": Object.freeze({
    id: "SLH-DSA-SHA2-128s",
    fips: "FIPS-205",
    mode: "pure-empty-context",
    framing: "fips205-pure-empty-context",
    publicKeyBytes: SLH_DSA_PUBLIC_KEY_BYTES,
    secretKeyBytes: SLH_DSA_SECRET_KEY_BYTES,
    signatureBytes: SLH_DSA_SIGNATURE_BYTES,
    seedBytes: SLH_DSA_SEED_BYTES,
    onChainStatus: "live",
    precompile: Object.freeze({
      chainId: ARC_MAINNET_CHAIN_ID,
      address: ARC_PQ_PRECOMPILE_ADDRESS,
      selector: ARC_PQ_VERIFY_SELECTOR,
      signature: ARC_PQ_VERIFY_SIGNATURE,
    }),
    circleSchemeCode: CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S,
  }),
  "ML-DSA-65": Object.freeze({
    id: "ML-DSA-65",
    fips: "FIPS-204",
    mode: "pure-empty-context",
    framing: "fips204-pure-empty-context",
    publicKeyBytes: ML_DSA_65_PUBLIC_KEY_BYTES,
    secretKeyBytes: ML_DSA_65_SECRET_KEY_BYTES,
    signatureBytes: ML_DSA_65_SIGNATURE_BYTES,
    seedBytes: ML_DSA_65_SEED_BYTES,
    onChainStatus: "experimental-offchain",
    precompile: null,
    circleSchemeCode: null,
  }),
  "ML-DSA-87": Object.freeze({
    id: "ML-DSA-87",
    fips: "FIPS-204",
    mode: "pure-empty-context",
    framing: "fips204-pure-empty-context",
    publicKeyBytes: ML_DSA_87_PUBLIC_KEY_BYTES,
    secretKeyBytes: ML_DSA_87_SECRET_KEY_BYTES,
    signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
    seedBytes: ML_DSA_87_SEED_BYTES,
    onChainStatus: "experimental-offchain",
    precompile: null,
    circleSchemeCode: null,
  }),
});

export const SUPPORTED_PQ_ALGORITHM_IDS: readonly PQAlgorithmId[] = Object.freeze([
  "SLH-DSA-SHA2-128s",
  "ML-DSA-65",
  "ML-DSA-87",
]);

export function isPQAlgorithmId(value: unknown): value is PQAlgorithmId {
  return (
    typeof value === "string" &&
    Object.prototype.hasOwnProperty.call(PQ_ALGORITHM_REGISTRY, value)
  );
}

export function getPQAlgorithmSpec(id: PQAlgorithmId): PQAlgorithmSpec {
  if (!isPQAlgorithmId(id)) {
    throw new Error(`Unsupported post-quantum algorithm: ${String(id)}`);
  }
  return PQ_ALGORITHM_REGISTRY[id];
}

export function listPQAlgorithmSpecs(): readonly PQAlgorithmSpec[] {
  return SUPPORTED_PQ_ALGORITHM_IDS.map((id) => PQ_ALGORITHM_REGISTRY[id]);
}
