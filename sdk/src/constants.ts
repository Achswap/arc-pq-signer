export const ARC_MAINNET_CHAIN_ID = 5042 as const;
export const ARC_MAINNET_RPC_URL = "https://rpc.mainnet.arc.io" as const;

export const ARC_PQ_PRECOMPILE_ADDRESS =
  "0x1800000000000000000000000000000000000004" as const;

export const ARC_PQ_VERIFY_SIGNATURE =
  "verifySlhDsaSha2128s(bytes,bytes,bytes)" as const;

export const ARC_PQ_VERIFY_SELECTOR = "0xbf4db8ba" as const;

/**
 * Circle's official immutable onchain PQRegistry (CREATE2 address identical across
 * supported EVM mainnets including Arc 5042 & Base 8453) and Arc-only PQSignatureLog.
 * Source: https://github.com/circlefin/evm-key-registry-contracts
 */
export const CIRCLE_PQ_REGISTRY_MAINNET =
  "0x878231F41DA08c3F5dE43a3dD552634262De2BD8" as const;
export const CIRCLE_PQ_REGISTRY_TESTNET =
  "0x316987154ce657B7Fb0BA56F67Fb784966774A5e" as const;
export const CIRCLE_PQ_SIGNATURE_LOG_ARC_MAINNET =
  "0xE87B0bd9e1e8a2Bee9dF891DbE562d132803CF07" as const;
/** Predefined Circle PQRegistry `bytes32` scheme code for pure FIPS 205 SLH-DSA-SHA2-128s. */
export const CIRCLE_PQ_SCHEME_SLH_DSA_SHA2_128S =
  "0x0000000000000000000000000000000000000000020000000000000000010001" as const;
export const CIRCLE_PQ_REGISTER_SELECTOR = "0x2a28e5a3" as const;
export const CIRCLE_PQ_REVOKE_SELECTOR = "0xb6549f75" as const;
export const CIRCLE_PQ_REGISTRATION_COUNT_SELECTOR = "0xec2e67c5" as const;
export const CIRCLE_PQ_GET_REGISTRATION_SELECTOR = "0x209c79d5" as const;

/** AchSwap's separate Arc-native precompile verification sandbox (distinct from Circle's PQRegistry). */
export const ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET =
  "0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf" as const;
export const ACHSWAP_PQ_ACTIVE_KEY_SELECTOR = "0x228a4fed" as const;
export const ACHSWAP_PQ_KEY_EPOCH_SELECTOR = "0x81f5a3e8" as const;
export const ACHSWAP_PQ_NONCES_SELECTOR = "0x7ecebe00" as const;
export const ACHSWAP_PQ_REGISTER_KEY_SELECTOR = "0x9c8bcd52" as const;
export const ACHSWAP_PQ_ATTEST_SELECTOR = "0x1e892bf3" as const;
export const ACHSWAP_PQ_PURPOSE_REGISTER_POP = "ACH_PQ_KEY_REGISTER_POP" as const;
export const ACHSWAP_PQ_PURPOSE_ATTEST = "ACH_PQ_ATTESTATION" as const;

export const ARC_PQ_ALGORITHM_ID = "SLH-DSA-SHA2-128s" as const;
export const ARC_PQ_FRAMING = "fips205-pure-empty-context" as const;
export const ARC_PQ_SPEC_VERSION = "0.2.0" as const;
export const ARC_PQ_SUPPORTED_SPEC_VERSIONS = ["0.1.0", "0.2.0"] as const;
export const ARC_PQ_DOMAIN_STRING = "ARC_PQ_SIGNER_V1" as const;

export const SLH_DSA_PUBLIC_KEY_BYTES = 32 as const;
export const SLH_DSA_SECRET_KEY_BYTES = 64 as const;
export const SLH_DSA_SIGNATURE_BYTES = 7856 as const;
export const SLH_DSA_SEED_BYTES = 48 as const;

export const ARC_PQ_EVENT_REQUEST = "arc-pq:requestProvider" as const;
export const ARC_PQ_EVENT_ANNOUNCE = "arc-pq:announceProvider" as const;

export const ARC_PQ_ERROR_CODES = {
  USER_REJECTED: 4001,
  UNAUTHORIZED: 4100,
  UNSUPPORTED_METHOD: 4200,
  VAULT_LOCKED: 4900,
  INVALID_PARAMS: -32602,
  BLIND_SIGNING_DISABLED: -32001,
  REQUEST_INVALIDATED: -32002,
  DUPLICATE_REQUEST: -32003,
  UNTRUSTED_ORIGIN_OR_FRAME: -32004,
} as const;
