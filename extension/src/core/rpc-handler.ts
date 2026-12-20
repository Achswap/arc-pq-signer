/**
 * Pure RPC request dispatcher for Arc PQ Signer.
 *
 * Enforces every Gate G1 invariant:
 *   - Trusted sender origin/tab/frame validation (never trusts page-claimed origin)
 *   - Origin-scoped permissions
 *   - Trusted extension-side canonical digest computation for `arc_pq_signStructured`
 *   - Developer Mode gating + opaque blind-signing flag for `arc_pq_signRaw`
 *   - Bounded input validation (no giant allocations or control chars)
 *   - Zero leakage of secret keys or vault ciphertext
 */

import {
  ARC_PQ_ERROR_CODES,
  ARC_PQ_SPEC_VERSION,
  ARC_PQ_SUPPORTED_SPEC_VERSIONS,
  computeArcPQDigestV1,
  computeEip712Digest,
  hexToBytes,
  isHexString,
  listPQAlgorithmSpecs,
  type ArcPQAccount,
  type ArcPQCapabilities,
  type HexString,
} from "../../../sdk/src/index.js";
import {
  ArcPQRpcError,
  validateTrustedSender,
  type MinimalMessageSender,
  type TrustedSenderContext,
} from "./origin-guard.js";
import type {
  PendingRequestPayload,
  PendingRequestRecord,
  PendingRequestRegistry,
} from "./request-registry.js";
import { toPublicAccount, type VaultKeyRecord, type VaultPlaintext } from "./vault.js";

export const MAX_RAW_MESSAGE_BYTES = 4096;
export const MAX_HUMAN_SUMMARY_CHARS = 280;

const INTERACTIVE_METHODS = new Set([
  "arc_pq_connect",
  "arc_pq_signStructured",
  "arc_pq_signTypedData_v4",
  "arc_pq_signRaw",
]);

export interface RpcEngineHost {
  getUnlockedVault(): VaultPlaintext | null;
  hasInitializedVault(): Promise<boolean>;
  getPermittedOrigins(): Promise<Record<string, { connectedAt: string; keyIds?: string[] }>>;
  revokeOrigin(origin: string): Promise<void>;
  openApprovalPopup(request: PendingRequestRecord): Promise<void>;
  onPendingChanged(): Promise<void>;
}

async function enqueueInteractiveRequest(args: {
  internalRequestId: string;
  trusted: TrustedSenderContext;
  payload: PendingRequestPayload;
  registry: PendingRequestRegistry;
  host: RpcEngineHost;
  now: number;
}): Promise<unknown> {
  const { internalRequestId, trusted, payload, registry, host, now } = args;
  const { record, promise } = registry.create(internalRequestId, trusted, payload, now);
  // Prevent unhandled rejection if the record is rejected while awaiting popup launch.
  promise.catch(() => {});
  try {
    await host.onPendingChanged();
    await host.openApprovalPopup(record);
  } catch (err) {
    const code =
      err instanceof ArcPQRpcError ? err.code : ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED;
    const msg = err instanceof Error ? err.message : "Failed to open approval popup";
    registry.reject(record.requestId, code, msg);
    await host.onPendingChanged().catch(() => {});
  }
  return promise;
}

function sanitizeUntrustedSummary(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new ArcPQRpcError(ARC_PQ_ERROR_CODES.INVALID_PARAMS, "humanSummary must be a string");
  }
  const cleaned = raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "").trim();
  if (!cleaned) return null;
  if (cleaned.length > MAX_HUMAN_SUMMARY_CHARS) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.INVALID_PARAMS,
      `humanSummary exceeds ${MAX_HUMAN_SUMMARY_CHARS} characters`,
    );
  }
  return cleaned;
}

function parseHedging(raw: unknown): "hedged" | "deterministic" {
  if (raw === undefined || raw === "hedged") return "hedged";
  if (raw === "deterministic") return "deterministic";
  throw new ArcPQRpcError(
    ARC_PQ_ERROR_CODES.INVALID_PARAMS,
    'hedging must be "hedged" or "deterministic"',
  );
}

function resolveSigningKey(
  vault: VaultPlaintext,
  requestedPublicKey?: unknown,
): VaultKeyRecord {
  const usableKeys = vault.settings.developerMode
    ? vault.keys
    : vault.keys.filter((k) => !k.isDevTestKey);

  if (usableKeys.length === 0) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.VAULT_LOCKED,
      "No active SLH-DSA key available in vault",
    );
  }

  if (requestedPublicKey !== undefined) {
    if (typeof requestedPublicKey !== "string" || !isHexString(requestedPublicKey)) {
      throw new ArcPQRpcError(ARC_PQ_ERROR_CODES.INVALID_PARAMS, "Invalid publicKey hex");
    }
    const lower = requestedPublicKey.toLowerCase();
    const match = usableKeys.find((k) => k.publicKeyHex.toLowerCase() === lower);
    if (!match) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.UNAUTHORIZED,
        "Requested publicKey is not available in this signer (or requires Developer Mode)",
      );
    }
    return match;
  }

  const active = usableKeys.find((k) => k.keyId === vault.activeKeyId) ?? usableKeys[0]!;
  return active;
}

export function buildCapabilities(developerModeEnabled: boolean): ArcPQCapabilities {
  return {
    specVersion: ARC_PQ_SPEC_VERSION,
    supportedSpecVersions: [...ARC_PQ_SUPPORTED_SPEC_VERSIONS],
    signerName: "Arc PQ Signer",
    signerVersion: "0.2.0",
    experimental: true,
    algorithms: listPQAlgorithmSpecs().map((spec) => ({
      id: spec.id,
      fips: spec.fips,
      mode: spec.mode,
      publicKeyBytes: spec.publicKeyBytes,
      signatureBytes: spec.signatureBytes,
      onChainStatus: spec.onChainStatus,
      precompile: spec.precompile,
    })),
    methods: [
      "arc_pq_getCapabilities",
      "arc_pq_connect",
      "arc_pq_disconnect",
      "arc_pq_getAccounts",
      "arc_pq_signStructured",
      "arc_pq_signTypedData_v4",
      "arc_pq_signRaw",
    ],
    developerModeEnabled,
  };
}

export async function handlePageRpcRequest(args: {
  /** Trusted extension-generated internal request ID; if omitted, a fresh CSPRNG UUID is generated. */
  internalRequestId?: string;
  /** Untrusted page-supplied requestId (NEVER used as a registry key). */
  requestId?: string;
  method: string;
  params?: unknown;
  sender: MinimalMessageSender | undefined;
  registry: PendingRequestRegistry;
  host: RpcEngineHost;
  now?: number;
}): Promise<unknown> {
  const { method, params, sender, registry, host } = args;
  const internalRequestId = args.internalRequestId || globalThis.crypto.randomUUID();
  const now = args.now ?? Date.now();
  const trusted = validateTrustedSender(sender, {
    requireActiveTab: INTERACTIVE_METHODS.has(method),
  });

  const vault = host.getUnlockedVault();

  if (method === "arc_pq_getCapabilities") {
    const perms = await host.getPermittedOrigins();
    const isPermitted = Boolean(perms[trusted.origin]);
    return buildCapabilities(isPermitted && Boolean(vault?.settings.developerMode));
  }

  if (method === "arc_pq_disconnect") {
    await host.revokeOrigin(trusted.origin);
    registry.invalidateByOrigin(trusted.origin, "Origin disconnected");
    await host.onPendingChanged();
    return { disconnected: true };
  }

  if (method === "arc_pq_getAccounts") {
    const perms = await host.getPermittedOrigins();
    if (!perms[trusted.origin] || !vault) {
      return [] satisfies ArcPQAccount[];
    }
    const visible = vault.settings.developerMode
      ? vault.keys
      : vault.keys.filter((k) => !k.isDevTestKey);
    return visible.map(toPublicAccount);
  }

  if (method === "arc_pq_connect") {
    const first = Array.isArray(params) ? (params[0] as Record<string, unknown> | undefined) : undefined;
    const requestedSpecVersion =
      typeof first?.requestedSpecVersion === "string"
        ? first.requestedSpecVersion
        : ARC_PQ_SPEC_VERSION;
    if (!(ARC_PQ_SUPPORTED_SPEC_VERSIONS as readonly string[]).includes(requestedSpecVersion)) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.UNSUPPORTED_METHOD,
        `Unsupported spec version: ${requestedSpecVersion} (supported: ${ARC_PQ_SUPPORTED_SPEC_VERSIONS.join(", ")})`,
      );
    }

    if (!(await host.hasInitializedVault())) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.VAULT_LOCKED,
        "Arc PQ Signer vault is not initialized. Open the extension to create a vault first.",
      );
    }

    return enqueueInteractiveRequest({
      internalRequestId,
      trusted,
      payload: { kind: "connect", requestedSpecVersion },
      registry,
      host,
      now,
    });
  }

  if (
    method === "arc_pq_signStructured" ||
    method === "arc_pq_signTypedData_v4" ||
    method === "arc_pq_signRaw"
  ) {
    const perms = await host.getPermittedOrigins();
    if (!perms[trusted.origin]) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.UNAUTHORIZED,
        `Origin ${trusted.origin} is not connected. Call arc_pq_connect first.`,
      );
    }
    if (!vault) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.VAULT_LOCKED,
        "Arc PQ Signer vault is locked. Unlock the extension and retry.",
      );
    }

    const first = Array.isArray(params) ? (params[0] as Record<string, unknown> | undefined) : undefined;
    if (!first || typeof first !== "object") {
      throw new ArcPQRpcError(ARC_PQ_ERROR_CODES.INVALID_PARAMS, "Missing request parameters object");
    }

    const keyRecord = resolveSigningKey(vault, first.publicKey);
    const untrustedHumanSummary = sanitizeUntrustedSummary(first.humanSummary);
    const hedging = parseHedging(first.hedging);

    if (method === "arc_pq_signStructured") {
      let computed: ReturnType<typeof computeArcPQDigestV1>;
      try {
        computed = computeArcPQDigestV1(first.structured as never);
      } catch (err) {
        throw new ArcPQRpcError(
          ARC_PQ_ERROR_CODES.INVALID_PARAMS,
          err instanceof Error ? err.message : "Invalid structured signing payload",
        );
      }

      return enqueueInteractiveRequest({
        internalRequestId,
        trusted,
        payload: {
          kind: "signStructured",
          keyId: keyRecord.keyId,
          algorithm: keyRecord.algorithm,
          publicKey: keyRecord.publicKeyHex,
          isDevTestKey: keyRecord.isDevTestKey,
          structured: {
            chainId: computed.validated.chainId,
            verifyingContract: computed.validated.verifyingContract,
            purpose: computed.validated.purpose,
            nonce: computed.validated.nonce.toString(),
            deadline: computed.validated.deadline.toString(),
            payloadHash: computed.validated.payloadHash,
            keyEpoch: computed.validated.keyEpoch.toString(),
            ...(computed.validated.decodedFields
              ? { decodedFields: computed.validated.decodedFields }
              : {}),
          },
          computedDigestHex: computed.digestHex,
          untrustedHumanSummary,
          hedging,
        },
        registry,
        host,
        now,
      });
    }

    if (method === "arc_pq_signTypedData_v4") {
      let computed: ReturnType<typeof computeEip712Digest>;
      try {
        computed = computeEip712Digest(first.typedData as never);
      } catch (err) {
        throw new ArcPQRpcError(
          ARC_PQ_ERROR_CODES.INVALID_PARAMS,
          err instanceof Error ? err.message : "Invalid EIP-712 typedData payload",
        );
      }

      return enqueueInteractiveRequest({
        internalRequestId,
        trusted,
        payload: {
          kind: "signTypedData",
          keyId: keyRecord.keyId,
          algorithm: keyRecord.algorithm,
          publicKey: keyRecord.publicKeyHex,
          isDevTestKey: keyRecord.isDevTestKey,
          primaryType: computed.primaryType,
          domain: computed.domain,
          domainSeparatorHex: computed.domainSeparatorHex,
          structHashHex: computed.structHashHex,
          computedDigestHex: computed.digestHex,
          encodedType: computed.encodedType,
          displayRows: computed.displayRows,
          displayTruncated: computed.displayTruncated,
          untrustedHumanSummary,
          hedging,
        },
        registry,
        host,
        now,
      });
    }

    // arc_pq_signRaw — gated strictly behind Developer Mode
    if (!vault.settings.developerMode) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED,
        "Raw/opaque signing (arc_pq_signRaw) is disabled. Enable Developer Mode in Arc PQ Signer settings to permit blind signing.",
      );
    }
    if (typeof first.messageHex !== "string" || !isHexString(first.messageHex)) {
      throw new ArcPQRpcError(ARC_PQ_ERROR_CODES.INVALID_PARAMS, "messageHex must be a valid 0x hex string");
    }
    const msgBytes = hexToBytes(first.messageHex, "messageHex");
    if (msgBytes.length > MAX_RAW_MESSAGE_BYTES) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.INVALID_PARAMS,
        `Raw message exceeds ${MAX_RAW_MESSAGE_BYTES} byte limit`,
      );
    }

    return enqueueInteractiveRequest({
      internalRequestId,
      trusted,
      payload: {
        kind: "signRaw",
        keyId: keyRecord.keyId,
        algorithm: keyRecord.algorithm,
        publicKey: keyRecord.publicKeyHex,
        isDevTestKey: keyRecord.isDevTestKey,
        messageHex: first.messageHex.toLowerCase() as HexString,
        messageByteLength: msgBytes.length,
        untrustedHumanSummary,
        hedging,
        isOpaqueBlindSign: true,
      },
      registry,
      host,
      now,
    });
  }

  throw new ArcPQRpcError(
    ARC_PQ_ERROR_CODES.UNSUPPORTED_METHOD,
    `Unsupported method: ${String(method)}`,
  );
}
