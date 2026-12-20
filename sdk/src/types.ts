import type { PQAlgorithmFraming, PQAlgorithmId, PQAlgorithmPrecompileBinding } from "./algorithms.js";
import type { Eip712TypedData } from "./eip712.js";

export type HexString = `0x${string}`;

export interface ArcPQProviderInfo {
  readonly uuid: string;
  readonly name: string;
  readonly rdns: string;
  readonly specVersion: string;
  readonly algorithms: readonly string[];
  readonly experimental: boolean;
}

export interface ArcPQAlgorithmCapability {
  readonly id: PQAlgorithmId;
  readonly fips: "FIPS-205" | "FIPS-204";
  readonly mode: "pure-empty-context";
  readonly publicKeyBytes: number;
  readonly signatureBytes: number;
  readonly onChainStatus: "live" | "experimental-offchain";
  readonly precompile: PQAlgorithmPrecompileBinding | null;
}

export interface ArcPQCapabilities {
  readonly specVersion: string;
  readonly supportedSpecVersions?: readonly string[];
  readonly signerName: string;
  readonly signerVersion: string;
  readonly experimental: boolean;
  readonly algorithms: readonly ArcPQAlgorithmCapability[];
  readonly methods: readonly string[];
  readonly developerModeEnabled: boolean;
}

export interface ArcPQAccount {
  readonly keyId: string;
  readonly label: string;
  readonly algorithm: PQAlgorithmId;
  readonly publicKey: HexString;
  readonly isDevTestKey: boolean;
  readonly createdAt: string;
}

export interface ArcPQStructuredRequest {
  readonly chainId: number;
  readonly verifyingContract: HexString;
  readonly purpose: string;
  readonly nonce: string;
  readonly deadline: string;
  readonly payloadHash: HexString;
  readonly keyEpoch: string;
  readonly decodedFields?: Readonly<Record<string, string>>;
}

export interface ArcPQSignStructuredParams {
  readonly publicKey?: HexString;
  readonly structured: ArcPQStructuredRequest;
  readonly humanSummary?: string;
  readonly hedging?: "hedged" | "deterministic";
}

export interface ArcPQSignTypedDataParams {
  readonly publicKey?: HexString;
  readonly typedData: Eip712TypedData | string;
  readonly humanSummary?: string;
  readonly hedging?: "hedged" | "deterministic";
}

export interface ArcPQSignRawParams {
  readonly publicKey?: HexString;
  readonly messageHex: HexString;
  readonly humanSummary?: string;
  readonly hedging?: "hedged" | "deterministic";
}

export interface ArcPQStructuredSignatureResult {
  readonly algorithm: PQAlgorithmId;
  readonly framing: PQAlgorithmFraming;
  readonly publicKey: HexString;
  readonly digest: HexString;
  readonly signature: HexString;
  readonly calldata: HexString | null;
  readonly precompile: HexString | null;
  readonly selector: HexString | null;
  readonly isDevTestKey: boolean;
}

export interface ArcPQTypedDataSignatureResult {
  readonly algorithm: PQAlgorithmId;
  readonly framing: PQAlgorithmFraming;
  readonly publicKey: HexString;
  readonly primaryType: string;
  readonly domainSeparator: HexString;
  readonly structHash: HexString;
  readonly digest: HexString;
  readonly signature: HexString;
  readonly calldata: HexString | null;
  readonly precompile: HexString | null;
  readonly selector: HexString | null;
  readonly isDevTestKey: boolean;
}

export interface ArcPQRawSignatureResult {
  readonly algorithm: PQAlgorithmId;
  readonly framing: PQAlgorithmFraming;
  readonly publicKey: HexString;
  readonly messageHex: HexString;
  readonly signature: HexString;
  readonly calldata: HexString | null;
  readonly precompile: HexString | null;
  readonly selector: HexString | null;
  readonly isDevTestKey: boolean;
}

export interface ArcPQProvider {
  readonly isArcPQ: true;
  readonly specVersion: string;
  readonly rdns: string;
  request<T = unknown>(args: { method: string; params?: unknown }): Promise<T>;
}

export interface ArcPQAnnounceDetail {
  readonly info: ArcPQProviderInfo;
  readonly provider: ArcPQProvider;
}

export interface ArcPQPrecompileVerifyResult {
  readonly verified: boolean;
  readonly mode: "read-only-eth-call";
  readonly isOnChainAttestation: false;
  readonly precompile: HexString;
  readonly selector: HexString;
  readonly calldataBytes: number;
  readonly returnHex?: HexString;
  readonly revertReason?: string;
}

export type ArcPQRegistryTarget = "arc" | "achswap";

export interface CirclePQRegistrationRecord {
  readonly index: bigint;
  readonly blockNumber: bigint;
  readonly timestamp: bigint;
  readonly isRevocation: boolean;
  readonly fromEOA: boolean;
  readonly scheme: HexString;
  readonly payload: HexString;
}

export interface CirclePQRegistryStatus {
  readonly registry: HexString;
  readonly account: HexString;
  readonly count: bigint;
  readonly latest: CirclePQRegistrationRecord | null;
}

export interface AchSwapPQRegistryStatus {
  readonly registry: HexString;
  readonly account: HexString;
  readonly activeKey: HexString | null;
  readonly registered: boolean;
  readonly tombstoned: boolean;
  readonly keyEpoch: bigint;
  readonly nonce: bigint;
}

export interface ArcRpcSimulationResult {
  readonly ok: boolean;
  readonly to: HexString;
  readonly dataBytes: number;
  readonly returnHex?: HexString;
  readonly estimatedGas?: bigint;
  readonly error?: string;
}
