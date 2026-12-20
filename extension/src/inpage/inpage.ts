/**
 * MAIN-world Provider Injection for Arc PQ Signer.
 *
 * Collision-free discovery:
 *   - Uses dedicated `arc-pq:announceProvider` / `arc-pq:requestProvider` events
 *   - Defines frozen convenience handle `window.arcPQ` (convenience ONLY, not security)
 *   - NEVER touches `window.ethereum` or emits `eip6963:announceProvider`
 */

import {
  ARC_PQ_EVENT_ANNOUNCE,
  ARC_PQ_EVENT_REQUEST,
  ARC_PQ_SPEC_VERSION,
} from "../../../sdk/src/constants.js";
import { SUPPORTED_PQ_ALGORITHM_IDS } from "../../../sdk/src/algorithms.js";

const CHANNEL = "arc-pq-bridge-v1";
const REQUEST_TIMEOUT_MS = 6 * 60 * 1000;

interface PendingClientCall {
  resolve: (val: unknown) => void;
  reject: (err: Error & { code?: number }) => void;
  timer: ReturnType<typeof setTimeout>;
}

(() => {
  if (typeof window === "undefined") return;
  if ((window as unknown as Record<string, unknown>).__ARC_PQ_SIGNER_INJECTED__) return;
  Object.defineProperty(window, "__ARC_PQ_SIGNER_INJECTED__", {
    value: true,
    writable: false,
    configurable: false,
    enumerable: false,
  });

  const pending = new Map<string, PendingClientCall>();

  window.addEventListener("message", (event: MessageEvent<unknown>) => {
    if (event.source !== window) return;
    const data = event.data as Record<string, unknown> | null;
    if (!data || typeof data !== "object") return;
    if (data.channel !== CHANNEL || data.direction !== "ext-to-page") return;
    const requestId = data.requestId;
    if (typeof requestId !== "string") return;

    const entry = pending.get(requestId);
    if (!entry) return;
    pending.delete(requestId);
    clearTimeout(entry.timer);

    if (data.ok) {
      entry.resolve(data.result);
    } else {
      const errObj = data.error as { code?: number; message?: string } | undefined;
      const err = new Error(errObj?.message || "Arc PQ Signer request failed") as Error & {
        code?: number;
      };
      err.code = typeof errObj?.code === "number" ? errObj.code : -32000;
      entry.reject(err);
    }
  });

  const provider = Object.freeze({
    isArcPQ: true as const,
    specVersion: ARC_PQ_SPEC_VERSION,
    rdns: "app.achswap.arc-pq-signer",
    request<T = unknown>(args: { method: string; params?: unknown }): Promise<T> {
      if (!args || typeof args.method !== "string") {
        return Promise.reject(Object.assign(new Error("Invalid RPC request"), { code: -32602 }));
      }
      const requestId =
        typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `${Date.now()}-${Math.random().toString(16).slice(2)}`;

      return new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(requestId);
          reject(
            Object.assign(new Error("Arc PQ Signer request timed out"), { code: -32002 }),
          );
        }, REQUEST_TIMEOUT_MS);

        pending.set(requestId, {
          resolve: resolve as (val: unknown) => void,
          reject,
          timer,
        });

        const targetOrigin =
          window.location.origin && window.location.origin !== "null"
            ? window.location.origin
            : "*";

        window.postMessage(
          {
            channel: CHANNEL,
            direction: "page-to-ext",
            requestId,
            method: args.method,
            params: args.params,
          },
          targetOrigin,
        );
      });
    },
  });

  const uuid =
    typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : "00000000-0000-4000-8000-000000005042";

  const detail = Object.freeze({
    info: Object.freeze({
      uuid,
      name: "Arc PQ Signer",
      rdns: "app.achswap.arc-pq-signer",
      specVersion: ARC_PQ_SPEC_VERSION,
      algorithms: Object.freeze([...SUPPORTED_PQ_ALGORITHM_IDS]),
      experimental: true,
    }),
    provider,
  });

  const announce = () => {
    window.dispatchEvent(new CustomEvent(ARC_PQ_EVENT_ANNOUNCE, { detail }));
  };

  try {
    if (!("arcPQ" in window)) {
      Object.defineProperty(window, "arcPQ", {
        value: provider,
        writable: false,
        configurable: false,
        enumerable: true,
      });
    }
  } catch {
    // Page froze window; event-based discovery still functions
  }

  window.addEventListener(ARC_PQ_EVENT_REQUEST, announce);
  announce();
})();
