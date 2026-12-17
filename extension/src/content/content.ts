/**
 * Isolated-world Content Script Bridge for Arc PQ Signer.
 *
 * Strictly relays validated RPC envelopes between the page's MAIN world and
 * the trusted MV3 Background Service Worker. Never accesses vault storage or
 * trusts origin strings supplied by page code (background derives origin from
 * Chrome's MessageSender).
 */

const CHANNEL = "arc-pq-bridge-v1";

interface PageEnvelope {
  channel: string;
  direction: string;
  requestId: string;
  method: string;
  params?: unknown;
}

window.addEventListener("message", (event: MessageEvent<unknown>) => {
  if (event.source !== window) return;
  const data = event.data as Partial<PageEnvelope> | null;
  if (!data || typeof data !== "object") return;
  if (data.channel !== CHANNEL || data.direction !== "page-to-ext") return;
  if (typeof data.requestId !== "string" || typeof data.method !== "string") return;

  const requestId = data.requestId;
  const method = data.method;
  const params = data.params;

  chrome.runtime.sendMessage(
    {
      type: "ARC_PQ_PAGE_RPC",
      requestId,
      method,
      params,
    },
    (response: { ok?: boolean; result?: unknown; error?: { code: number; message: string } } | undefined) => {
      const lastErr = chrome.runtime.lastError;
      const targetOrigin =
        window.location.origin && window.location.origin !== "null"
          ? window.location.origin
          : "*";

      if (lastErr || !response) {
        window.postMessage(
          {
            channel: CHANNEL,
            direction: "ext-to-page",
            requestId,
            ok: false,
            error: {
              code: -32002,
              message: lastErr?.message || "Extension disconnected",
            },
          },
          targetOrigin,
        );
        return;
      }

      window.postMessage(
        {
          channel: CHANNEL,
          direction: "ext-to-page",
          requestId,
          ok: Boolean(response.ok),
          result: response.result,
          error: response.error,
        },
        targetOrigin,
      );
    },
  );
});
