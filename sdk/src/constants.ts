export const ARC_MAINNET_CHAIN_ID = 5042 as const;
export const ARC_MAINNET_RPC_URL = "https://rpc.mainnet.arc.io" as const;

export const ARC_PQ_PRECOMPILE_ADDRESS =
  "0x1800000000000000000000000000000000000004" as const;

export const ARC_PQ_VERIFY_SIGNATURE =
  "verifySlhDsaSha2128s(bytes,bytes,bytes)" as const;

export const ARC_PQ_VERIFY_SELECTOR = "0xbf4db8ba" as const;

export const ARC_PQ_ALGORITHM_ID = "SLH-DSA-SHA2-128s" as const;
export const ARC_PQ_FRAMING = "fips205-pure-empty-context" as const;
export const ARC_PQ_SPEC_VERSION = "0.1.0" as const;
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
