import {
  ARC_MAINNET_RPC_URL,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
} from "./constants.js";
import { bytesToHex, encodeVerifySlhDsaCalldata, parseVerifyBoolReturn } from "./encoding.js";
import type { ArcPQPrecompileVerifyResult, HexString } from "./types.js";

export interface VerifyOnArcOptions {
  readonly publicKey: Uint8Array | HexString;
  readonly message: Uint8Array | HexString;
  readonly signature: Uint8Array | HexString;
  readonly rpcUrl?: string;
  readonly blockTag?: string;
  readonly fetchImpl?: typeof fetch;
}

/**
 * Performs a FREE, read-only `eth_call` against Arc Mainnet's PQ Signature Verify
 * precompile (`0x1800000000000000000000000000000000000004`).
 *
 * IMPORTANT: Read-only verification confirms cryptographic validity against Arc's
 * execution layer, but does NOT send a transaction or create an on-chain attestation.
 */
export async function verifyOnArcPrecompile(
  options: VerifyOnArcOptions,
): Promise<ArcPQPrecompileVerifyResult> {
  const calldata = encodeVerifySlhDsaCalldata(
    options.publicKey,
    options.message,
    options.signature,
  );
  const rpcUrl = options.rpcUrl ?? ARC_MAINNET_RPC_URL;
  const blockTag = options.blockTag ?? "latest";
  const fetcher = options.fetchImpl ?? globalThis.fetch;

  const response = await fetcher(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: ARC_PQ_PRECOMPILE_ADDRESS, data: bytesToHex(calldata) }, blockTag],
    }),
  });

  if (!response.ok) {
    throw new Error(`Arc RPC HTTP ${response.status}`);
  }

  const json = (await response.json()) as {
    result?: string;
    error?: { code?: number; message?: string };
  };

  if (json.error) {
    return {
      verified: false,
      mode: "read-only-eth-call",
      isOnChainAttestation: false,
      precompile: ARC_PQ_PRECOMPILE_ADDRESS,
      selector: ARC_PQ_VERIFY_SELECTOR,
      calldataBytes: calldata.length,
      revertReason: json.error.message ?? "RPC execution reverted",
    };
  }

  const parsed = typeof json.result === "string" ? parseVerifyBoolReturn(json.result) : null;
  return {
    verified: parsed === true,
    mode: "read-only-eth-call",
    isOnChainAttestation: false,
    precompile: ARC_PQ_PRECOMPILE_ADDRESS,
    selector: ARC_PQ_VERIFY_SELECTOR,
    calldataBytes: calldata.length,
    ...(typeof json.result === "string" ? { returnHex: json.result as HexString } : {}),
  };
}
