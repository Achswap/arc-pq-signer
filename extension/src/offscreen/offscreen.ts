/**
 * MV3 Offscreen Document hosting the dedicated FIPS 205 Web Worker.
 * Only accepts messages originating from this extension's own background worker.
 */

let worker: Worker | null = null;
const inflight = new Map<string, (resp: { ok: boolean; result?: unknown; error?: string }) => void>();

function getWorker(): Worker {
  if (!worker) {
    worker = new Worker(chrome.runtime.getURL("pq-worker.js"), { type: "module" });
    worker.onmessage = (event: MessageEvent<{ id: string; ok: boolean; result?: unknown; error?: string }>) => {
      const { id, ok, result, error } = event.data;
      const resolve = inflight.get(id);
      if (resolve) {
        inflight.delete(id);
        resolve({ ok, result, error });
      }
    };
    worker.onerror = (err) => {
      for (const [id, resolve] of inflight.entries()) {
        inflight.delete(id);
        resolve({ ok: false, error: err.message || "PQ worker crashed" });
      }
      worker?.terminate();
      worker = null;
    };
  }
  return worker;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.tab) {
    return false;
  }
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  const extPrefix = chrome.runtime.getURL("");
  if (sender.url && !sender.url.startsWith(extPrefix)) {
    return false;
  }
  if (!message || message.target !== "ARC_PQ_OFFSCREEN" || !message.payload) {
    return false;
  }

  const id = crypto.randomUUID();
  inflight.set(id, sendResponse);
  getWorker().postMessage({ ...message.payload, id });
  return true;
});
