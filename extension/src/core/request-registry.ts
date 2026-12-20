/**
 * Pending interactive request registry bound to (requestId, tabId, documentId, origin, expiresAt).
 *
 * Defenses:
 *   - Rejects duplicate requestIds (-32003)
 *   - Caps pending requests per origin (3) and globally (12) against popup DoS (-32003)
 *   - Auto-expires pending requests after TTL (5 min) (-32002)
 *   - Immediately invalidates pending requests on tab close or navigation (-32002)
 *   - Supports serialization into chrome.storage.session for MV3 SW restarts
 */

import {
  ARC_PQ_ERROR_CODES,
  type ArcPQStructuredRequest,
  type Eip712DisplayRow,
  type HexString,
  type PQAlgorithmId,
  type ValidatedEip712Domain,
} from "../../../sdk/src/index.js";
import { ArcPQRpcError, type TrustedSenderContext } from "./origin-guard.js";

export const REQUEST_TTL_MS = 5 * 60 * 1000;
export const MAX_PENDING_PER_ORIGIN = 3;
export const MAX_PENDING_GLOBAL = 12;

export type PendingRequestPayload =
  | {
      readonly kind: "connect";
      readonly requestedSpecVersion: string;
    }
  | {
      readonly kind: "signStructured";
      readonly keyId: string;
      readonly algorithm?: PQAlgorithmId;
      readonly publicKey: HexString;
      readonly isDevTestKey: boolean;
      readonly structured: ArcPQStructuredRequest;
      readonly computedDigestHex: HexString;
      readonly untrustedHumanSummary: string | null;
      readonly hedging: "hedged" | "deterministic";
    }
  | {
      readonly kind: "signTypedData";
      readonly keyId: string;
      readonly algorithm: PQAlgorithmId;
      readonly publicKey: HexString;
      readonly isDevTestKey: boolean;
      readonly primaryType: string;
      readonly domain: ValidatedEip712Domain;
      readonly domainSeparatorHex: HexString;
      readonly structHashHex: HexString;
      readonly computedDigestHex: HexString;
      readonly encodedType: string;
      readonly displayRows: readonly Eip712DisplayRow[];
      readonly displayTruncated: boolean;
      readonly untrustedHumanSummary: string | null;
      readonly hedging: "hedged" | "deterministic";
    }
  | {
      readonly kind: "signRaw";
      readonly keyId: string;
      readonly algorithm?: PQAlgorithmId;
      readonly publicKey: HexString;
      readonly isDevTestKey: boolean;
      readonly messageHex: HexString;
      readonly messageByteLength: number;
      readonly untrustedHumanSummary: string | null;
      readonly hedging: "hedged" | "deterministic";
      readonly isOpaqueBlindSign: true;
    };

export interface PendingRequestRecord {
  readonly requestId: string;
  readonly origin: string;
  readonly tabId: number;
  readonly documentId: string | null;
  readonly url: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly payload: PendingRequestPayload;
  inFlight: boolean;
}

type ResolverEntry = {
  resolve: (value: unknown) => void;
  reject: (err: ArcPQRpcError) => void;
};

export class PendingRequestRegistry {
  private readonly records = new Map<string, PendingRequestRecord>();
  private readonly resolvers = new Map<string, ResolverEntry>();

  create(
    requestId: string,
    sender: TrustedSenderContext,
    payload: PendingRequestPayload,
    now: number = Date.now(),
  ): { record: PendingRequestRecord; promise: Promise<unknown> } {
    this.pruneExpired(now);

    if (!requestId || typeof requestId !== "string" || requestId.length > 128) {
      throw new ArcPQRpcError(ARC_PQ_ERROR_CODES.INVALID_PARAMS, "Invalid requestId");
    }
    if (this.records.has(requestId)) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.DUPLICATE_REQUEST,
        `Duplicate pending requestId: ${requestId}`,
      );
    }
    if (this.records.size >= MAX_PENDING_GLOBAL) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.DUPLICATE_REQUEST,
        "Too many pending requests; resolve or reject existing requests first",
      );
    }
    let originCount = 0;
    for (const r of this.records.values()) {
      if (r.origin === sender.origin) originCount++;
    }
    if (originCount >= MAX_PENDING_PER_ORIGIN) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.DUPLICATE_REQUEST,
        "Too many pending requests for this origin",
      );
    }

    const record: PendingRequestRecord = {
      requestId,
      origin: sender.origin,
      tabId: sender.tabId,
      documentId: sender.documentId,
      url: sender.url,
      createdAt: now,
      expiresAt: now + REQUEST_TTL_MS,
      payload,
      inFlight: false,
    };

    let entry!: ResolverEntry;
    const promise = new Promise<unknown>((resolve, reject) => {
      entry = { resolve, reject };
    });

    this.records.set(requestId, record);
    this.resolvers.set(requestId, entry);
    return { record, promise };
  }

  get(requestId: string, now: number = Date.now()): PendingRequestRecord | null {
    this.pruneExpired(now);
    return this.records.get(requestId) ?? null;
  }

  hasLiveResolver(requestId: string): boolean {
    return this.resolvers.has(requestId);
  }

  markInFlight(requestId: string, now: number = Date.now()): PendingRequestRecord | null {
    this.pruneExpired(now);
    const rec = this.records.get(requestId);
    if (!rec || rec.inFlight) return null;
    rec.inFlight = true;
    return rec;
  }

  list(now: number = Date.now()): PendingRequestRecord[] {
    this.pruneExpired(now);
    return Array.from(this.records.values());
  }

  resolve(
    requestId: string,
    value: unknown,
    expectedOrigin?: string,
    expectedRecord?: PendingRequestRecord,
  ): boolean {
    const rec = this.records.get(requestId);
    if (!rec) return false;
    if (expectedRecord && rec !== expectedRecord) {
      return false;
    }
    if (expectedOrigin && rec.origin !== expectedOrigin) {
      return false;
    }
    this.records.delete(requestId);
    const entry = this.resolvers.get(requestId);
    this.resolvers.delete(requestId);
    entry?.resolve(value);
    return true;
  }

  reject(requestId: string, code: number, message: string): boolean {
    const rec = this.records.get(requestId);
    if (!rec) return false;
    this.records.delete(requestId);
    const entry = this.resolvers.get(requestId);
    this.resolvers.delete(requestId);
    entry?.reject(new ArcPQRpcError(code, message));
    return true;
  }

  pruneExpired(now: number = Date.now()): string[] {
    const expired: string[] = [];
    for (const [id, rec] of this.records.entries()) {
      if (now >= rec.expiresAt) {
        expired.push(id);
        this.reject(
          id,
          ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED,
          "Request expired before approval",
        );
      }
    }
    return expired;
  }

  invalidateByTab(tabId: number, reason = "Originating tab closed or navigated"): string[] {
    const invalidated: string[] = [];
    for (const [id, rec] of this.records.entries()) {
      if (rec.tabId === tabId) {
        invalidated.push(id);
        this.reject(id, ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED, reason);
      }
    }
    return invalidated;
  }

  invalidateByOrigin(origin: string, reason = "Origin permission revoked"): string[] {
    const invalidated: string[] = [];
    for (const [id, rec] of this.records.entries()) {
      if (rec.origin === origin) {
        invalidated.push(id);
        this.reject(id, ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED, reason);
      }
    }
    return invalidated;
  }

  invalidateDeveloperModeRequests(
    reason = "Developer Mode disabled",
  ): string[] {
    const invalidated: string[] = [];
    for (const [id, rec] of this.records.entries()) {
      const isDevOnly =
        rec.payload.kind === "signRaw" ||
        ("isDevTestKey" in rec.payload && rec.payload.isDevTestKey === true);
      if (isDevOnly) {
        invalidated.push(id);
        this.reject(id, ARC_PQ_ERROR_CODES.BLIND_SIGNING_DISABLED, reason);
      }
    }
    return invalidated;
  }

  invalidateAll(reason = "Vault locked"): string[] {
    const ids = Array.from(this.records.keys());
    for (const id of ids) {
      this.reject(id, ARC_PQ_ERROR_CODES.REQUEST_INVALIDATED, reason);
    }
    return ids;
  }

  toSnapshot(): PendingRequestRecord[] {
    return Array.from(this.records.values());
  }

  restoreSnapshot(records: PendingRequestRecord[], now: number = Date.now()): void {
    this.records.clear();
    for (const rec of records) {
      if (rec && typeof rec.requestId === "string" && now < rec.expiresAt) {
        this.records.set(rec.requestId, { ...rec, inFlight: false });
      }
    }
  }
}
