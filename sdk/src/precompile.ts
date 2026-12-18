import {
  ACHSWAP_PQ_ACTIVE_KEY_SELECTOR,
  ACHSWAP_PQ_KEY_EPOCH_SELECTOR,
  ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET,
  ACHSWAP_PQ_NONCES_SELECTOR,
  ARC_MAINNET_RPC_URL,
  ARC_PQ_PRECOMPILE_ADDRESS,
  ARC_PQ_VERIFY_SELECTOR,
  CIRCLE_PQ_REGISTRY_MAINNET,
} from "./constants.js";
import {
  bytesToHex,
  decodeCirclePQRegistrationReturn,
  encodeAddressArgCall,
  encodeCirclePQGetRegistrationCalldata,
  encodeCirclePQRegistrationCountCalldata,
  encodeVerifySlhDsaCalldata,
  hexToBytes,
  isHexString,
  parseVerifyBoolReturn,
  readUint256Word,
} from "./encoding.js";
import type {
  AchSwapPQRegistryStatus,
  ArcPQPrecompileVerifyResult,
  ArcRpcSimulationResult,
  CirclePQRegistryStatus,
  HexString,
} from "./types.js";

export interface VerifyOnArcOptions {
  readonly publicKey: Uint8Array | HexString;
  readonly message: Uint8Array | HexString;
  readonly signature: Uint8Array | HexString;
  readonly rpcUrl?: string;
  readonly blockTag?: string;
  readonly fetchImpl?: typeof fetch;
}

export interface ArcRpcReadOptions {
  readonly rpcUrl?: string;
  readonly blockTag?: string;
  readonly fetchImpl?: typeof fetch;
}

const ZERO_BYTES32 = `0x${"00".repeat(32)}` as HexString;

async function arcJsonRpc(
  method: string,
  params: unknown[],
  options: ArcRpcReadOptions = {},
): Promise<{ result?: string; error?: { code?: number; message?: string; data?: string } }> {
  const rpcUrl = options.rpcUrl ?? ARC_MAINNET_RPC_URL;
  const fetcher = options.fetchImpl ?? globalThis.fetch;
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });

  let response = await fetcher(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  });
  if (response.status === 429) {
    await new Promise((r) => setTimeout(r, 500));
    response = await fetcher(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
  }
  if (!response.ok) {
    throw new Error(`Arc RPC HTTP ${response.status}`);
  }
  return (await response.json()) as {
    result?: string;
    error?: { code?: number; message?: string; data?: string };
  };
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
  const blockTag = options.blockTag ?? "latest";
  const json = await arcJsonRpc(
    "eth_call",
    [{ to: ARC_PQ_PRECOMPILE_ADDRESS, data: bytesToHex(calldata) }, blockTag],
    options,
  );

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

/**
 * Reads an account's latest registration from Circle's official immutable `PQRegistry`
 * (`0x878231F41DA08c3F5dE43a3dD552634262De2BD8`) via read-only `eth_call`.
 */
export async function readCirclePQRegistryOnArc(
  account: HexString,
  options: ArcRpcReadOptions & { readonly registry?: HexString } = {},
): Promise<CirclePQRegistryStatus> {
  const registry = options.registry ?? CIRCLE_PQ_REGISTRY_MAINNET;
  const blockTag = options.blockTag ?? "latest";
  const countRes = await arcJsonRpc(
    "eth_call",
    [{ to: registry, data: encodeCirclePQRegistrationCountCalldata(account) }, blockTag],
    options,
  );
  if (countRes.error || !isHexString(countRes.result)) {
    throw new Error(countRes.error?.message || "Failed to read Circle PQRegistry registrationCount");
  }
  const countBytes = hexToBytes(countRes.result, "registrationCount");
  if (countBytes.length < 32) {
    throw new Error("Invalid registrationCount return length");
  }
  const count = readUint256Word(countBytes, 0);
  if (count === 0n) {
    return {
      registry,
      account: account.toLowerCase() as HexString,
      count,
      latest: null,
    };
  }
  const latestIndex = count - 1n;
  const latestRes = await arcJsonRpc(
    "eth_call",
    [{ to: registry, data: encodeCirclePQGetRegistrationCalldata(account, latestIndex) }, blockTag],
    options,
  );
  if (latestRes.error || !isHexString(latestRes.result)) {
    throw new Error(latestRes.error?.message || "Failed to read Circle PQRegistry getRegistration");
  }
  const latest = decodeCirclePQRegistrationReturn(latestRes.result, latestIndex);
  return {
    registry,
    account: account.toLowerCase() as HexString,
    count,
    latest,
  };
}

/**
 * Reads an account's live status (`activeKey`, `keyEpoch`, `nonces`) from AchSwap's
 * `AchPQKeyRegistry` (`0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf`) on Arc Mainnet.
 */
export async function readAchSwapPQRegistryOnArc(
  account: HexString,
  options: ArcRpcReadOptions & { readonly registry?: HexString } = {},
): Promise<AchSwapPQRegistryStatus> {
  const registry = options.registry ?? ACHSWAP_PQ_KEY_REGISTRY_ARC_MAINNET;
  const blockTag = options.blockTag ?? "latest";
  const [keyRes, epochRes, nonceRes] = await Promise.all([
    arcJsonRpc("eth_call", [{ to: registry, data: encodeAddressArgCall(ACHSWAP_PQ_ACTIVE_KEY_SELECTOR, account) }, blockTag], options),
    arcJsonRpc("eth_call", [{ to: registry, data: encodeAddressArgCall(ACHSWAP_PQ_KEY_EPOCH_SELECTOR, account) }, blockTag], options),
    arcJsonRpc("eth_call", [{ to: registry, data: encodeAddressArgCall(ACHSWAP_PQ_NONCES_SELECTOR, account) }, blockTag], options),
  ]);

  if (keyRes.error || !isHexString(keyRes.result)) {
    throw new Error(keyRes.error?.message || "Failed to read AchPQKeyRegistry.activeKey");
  }
  if (epochRes.error || !isHexString(epochRes.result)) {
    throw new Error(epochRes.error?.message || "Failed to read AchPQKeyRegistry.keyEpoch");
  }
  if (nonceRes.error || !isHexString(nonceRes.result)) {
    throw new Error(nonceRes.error?.message || "Failed to read AchPQKeyRegistry.nonces");
  }

  const rawKey = keyRes.result.toLowerCase() as HexString;
  const keyEpoch = readUint256Word(hexToBytes(epochRes.result, "keyEpoch"), 0);
  const nonce = readUint256Word(hexToBytes(nonceRes.result, "nonce"), 0);
  const registered = rawKey !== ZERO_BYTES32;
  const tombstoned = !registered && keyEpoch > 0n;

  return {
    registry,
    account: account.toLowerCase() as HexString,
    activeKey: registered ? rawKey : null,
    registered,
    tombstoned,
    keyEpoch,
    nonce,
  };
}

/**
 * Simulates a registry transaction via read-only `eth_call` + `eth_estimateGas`
 * on Arc Mainnet (`https://rpc.mainnet.arc.io`). Zero gas spent.
 */
export async function simulateCallOnArc(
  tx: { readonly to: HexString; readonly data: HexString; readonly from?: HexString },
  options: ArcRpcReadOptions = {},
): Promise<ArcRpcSimulationResult> {
  const blockTag = options.blockTag ?? "latest";
  const callObj: Record<string, string> = { to: tx.to, data: tx.data };
  if (tx.from) callObj.from = tx.from;
  const dataBytes = hexToBytes(tx.data, "data").length;

  const callRes = await arcJsonRpc("eth_call", [callObj, blockTag], options);
  if (callRes.error) {
    return {
      ok: false,
      to: tx.to,
      dataBytes,
      error: callRes.error.message || "Simulation reverted",
    };
  }

  let estimatedGas: bigint | undefined;
  try {
    const gasRes = await arcJsonRpc("eth_estimateGas", [callObj], options);
    if (!gasRes.error && typeof gasRes.result === "string" && /^0x[0-9a-fA-F]+$/.test(gasRes.result)) {
      estimatedGas = BigInt(gasRes.result);
    }
  } catch {
    // Gas estimation is best-effort after eth_call succeeds
  }

  return {
    ok: true,
    to: tx.to,
    dataBytes,
    ...(isHexString(callRes.result) ? { returnHex: callRes.result } : {}),
    ...(estimatedGas !== undefined ? { estimatedGas } : {}),
  };
}
