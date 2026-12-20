import {
  ARC_PQ_EVENT_ANNOUNCE,
  ARC_PQ_EVENT_REQUEST,
  ARC_PQ_SPEC_VERSION,
} from "./constants.js";
import { SUPPORTED_PQ_ALGORITHM_IDS } from "./algorithms.js";
import type {
  ArcPQAccount,
  ArcPQAnnounceDetail,
  ArcPQCapabilities,
  ArcPQProvider,
  ArcPQRawSignatureResult,
  ArcPQSignRawParams,
  ArcPQSignStructuredParams,
  ArcPQSignTypedDataParams,
  ArcPQStructuredSignatureResult,
  ArcPQTypedDataSignatureResult,
} from "./types.js";

declare global {
  interface Window {
    arcPQ?: ArcPQProvider;
  }
}

function isValidAnnounceDetail(detail: unknown): detail is ArcPQAnnounceDetail {
  if (!detail || typeof detail !== "object") return false;
  const d = detail as Record<string, unknown>;
  const info = d.info as Record<string, unknown> | undefined;
  const provider = d.provider as Record<string, unknown> | undefined;
  return Boolean(
    info &&
      typeof info.uuid === "string" &&
      typeof info.name === "string" &&
      typeof info.rdns === "string" &&
      provider &&
      provider.isArcPQ === true &&
      typeof provider.request === "function",
  );
}

/**
 * Discovers installed Arc PQ companion signers using collision-free
 * `arc-pq:requestProvider` / `arc-pq:announceProvider` events (isolated from
 * EIP-6963 and `window.ethereum`).
 */
export async function discoverArcPQProviders(
  options: { timeoutMs?: number } = {},
): Promise<ArcPQAnnounceDetail[]> {
  if (typeof window === "undefined") return [];
  const timeoutMs = options.timeoutMs ?? 250;
  const seen = new Map<string, ArcPQAnnounceDetail>();

  const onAnnounce = (event: Event) => {
    const custom = event as CustomEvent<unknown>;
    if (!isValidAnnounceDetail(custom.detail)) return;
    seen.set(custom.detail.info.uuid, custom.detail);
  };

  window.addEventListener(ARC_PQ_EVENT_ANNOUNCE, onAnnounce);
  try {
    window.dispatchEvent(new Event(ARC_PQ_EVENT_REQUEST));
    await new Promise((resolve) => setTimeout(resolve, timeoutMs));
  } finally {
    window.removeEventListener(ARC_PQ_EVENT_ANNOUNCE, onAnnounce);
  }

  // Fallback to convenience global if no event announcer responded
  if (
    seen.size === 0 &&
    window.arcPQ &&
    window.arcPQ.isArcPQ === true &&
    typeof window.arcPQ.request === "function"
  ) {
    seen.set("window.arcPQ", {
      info: {
        uuid: "window.arcPQ",
        name: "Arc PQ Signer",
        rdns: window.arcPQ.rdns || "app.achswap.arc-pq-signer",
        specVersion: window.arcPQ.specVersion || ARC_PQ_SPEC_VERSION,
        algorithms: [...SUPPORTED_PQ_ALGORITHM_IDS],
        experimental: true,
      },
      provider: window.arcPQ,
    });
  }

  return Array.from(seen.values());
}

export class ArcPQClient {
  readonly provider: ArcPQProvider;

  constructor(provider: ArcPQProvider) {
    this.provider = provider;
  }

  getCapabilities(): Promise<ArcPQCapabilities> {
    return this.provider.request<ArcPQCapabilities>({
      method: "arc_pq_getCapabilities",
    });
  }

  connect(): Promise<{ origin: string; accounts: ArcPQAccount[] }> {
    return this.provider.request<{ origin: string; accounts: ArcPQAccount[] }>({
      method: "arc_pq_connect",
      params: [{ requestedSpecVersion: ARC_PQ_SPEC_VERSION }],
    });
  }

  getAccounts(): Promise<ArcPQAccount[]> {
    return this.provider.request<ArcPQAccount[]>({
      method: "arc_pq_getAccounts",
    });
  }

  disconnect(): Promise<{ disconnected: boolean }> {
    return this.provider.request<{ disconnected: boolean }>({
      method: "arc_pq_disconnect",
    });
  }

  signStructured(
    params: ArcPQSignStructuredParams,
  ): Promise<ArcPQStructuredSignatureResult> {
    return this.provider.request<ArcPQStructuredSignatureResult>({
      method: "arc_pq_signStructured",
      params: [params],
    });
  }

  signTypedDataV4(
    params: ArcPQSignTypedDataParams,
  ): Promise<ArcPQTypedDataSignatureResult> {
    return this.provider.request<ArcPQTypedDataSignatureResult>({
      method: "arc_pq_signTypedData_v4",
      params: [params],
    });
  }

  signRaw(params: ArcPQSignRawParams): Promise<ArcPQRawSignatureResult> {
    return this.provider.request<ArcPQRawSignatureResult>({
      method: "arc_pq_signRaw",
      params: [params],
    });
  }
}
