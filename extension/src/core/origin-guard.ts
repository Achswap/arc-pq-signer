/**
 * Trusted Chrome MessageSender origin and frame validator.
 *
 * SECURITY RULE: Origin, tabId, frameId, and documentId MUST come strictly from
 * Chrome's runtime.MessageSender — NEVER from page-supplied message fields.
 */

import { ARC_PQ_ERROR_CODES } from "../../../sdk/src/index.js";

export interface MinimalMessageSender {
  readonly tab?: { readonly id?: number; readonly url?: string; readonly active?: boolean };
  readonly frameId?: number;
  readonly documentId?: string;
  readonly documentLifecycle?: string;
  readonly url?: string;
  readonly origin?: string;
}

export interface TrustedSenderContext {
  readonly origin: string;
  readonly tabId: number;
  readonly frameId: 0;
  readonly documentId: string | null;
  readonly url: string;
  readonly tabActive?: boolean;
  readonly documentLifecycle?: string;
}

export interface ValidateSenderOptions {
  readonly requireActiveTab?: boolean;
}

export class ArcPQRpcError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = "ArcPQRpcError";
    this.code = code;
  }
}

const LOCALHOST_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isAllowedOriginUrl(rawUrl: string): { allowed: boolean; origin: string; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, origin: "", reason: "Malformed sender URL" };
  }

  if (parsed.origin === "null" || !parsed.origin) {
    return { allowed: false, origin: "", reason: "Opaque or null origin rejected" };
  }

  if (parsed.protocol === "https:") {
    if (!parsed.hostname) {
      return { allowed: false, origin: "", reason: "Missing hostname" };
    }
    return { allowed: true, origin: parsed.origin };
  }

  if (parsed.protocol === "http:" && LOCALHOST_HOSTS.has(parsed.hostname.toLowerCase())) {
    return { allowed: true, origin: parsed.origin };
  }

  return {
    allowed: false,
    origin: "",
    reason: `Disallowed protocol/host: ${parsed.protocol}//${parsed.hostname}`,
  };
}

export function validateTrustedSender(
  sender: MinimalMessageSender | undefined,
  options?: ValidateSenderOptions,
): TrustedSenderContext {
  if (!sender || !sender.tab || typeof sender.tab.id !== "number" || sender.tab.id < 0) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      "Requests must originate from a browser tab",
    );
  }

  if (sender.frameId !== 0) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      "Requests from iframes or subframes are rejected",
    );
  }

  const documentLifecycle =
    typeof sender.documentLifecycle === "string" && sender.documentLifecycle.length > 0
      ? sender.documentLifecycle
      : undefined;

  if (documentLifecycle === "prerender") {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      "Requests from prerendered documents are rejected",
    );
  }

  if (options?.requireActiveTab) {
    if (sender.tab.active !== true) {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
        "Interactive approval requests must originate from the active foreground tab",
      );
    }
    if (documentLifecycle !== undefined && documentLifecycle !== "active") {
      throw new ArcPQRpcError(
        ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
        `Interactive approval requests are rejected for documentLifecycle=${documentLifecycle}`,
      );
    }
  }

  const rawUrl = sender.url;
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      "Missing trusted sender URL",
    );
  }

  const check = isAllowedOriginUrl(rawUrl);
  if (!check.allowed) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      check.reason ?? "Origin not allowed",
    );
  }

  // If Chrome also provides sender.origin, verify it agrees with sender.url's origin.
  if (sender.origin && sender.origin !== check.origin) {
    throw new ArcPQRpcError(
      ARC_PQ_ERROR_CODES.UNTRUSTED_ORIGIN_OR_FRAME,
      "Sender origin mismatch",
    );
  }

  return {
    origin: check.origin,
    tabId: sender.tab.id,
    frameId: 0,
    documentId: typeof sender.documentId === "string" && sender.documentId.length > 0
      ? sender.documentId
      : null,
    url: rawUrl,
    tabActive: sender.tab.active,
    documentLifecycle,
  };
}
