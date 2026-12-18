// Standalone zero-bundler demo dApp for Arc PQ Signer.
// Serve via `npx serve .` or `http://localhost` (file:// origins are intentionally rejected).

const PRECOMPILE = "0x1800000000000000000000000000000000000004";
const CIRCLE_PQ_REGISTRY = "0x878231F41DA08c3F5dE43a3dD552634262De2BD8";
const CIRCLE_SCHEME_SLH_DSA_SHA2_128S = "0000000000000000000000000000000000000000020000000000000000010001";
const RPC_URL = "https://rpc.mainnet.arc.io";

let provider = null;
let connectedAccounts = [];
let lastSigned = null;
const eip6963Seen = [];
const arcPqSeen = [];

const outEl = document.getElementById("output");
const colEl = document.getElementById("collision-status");

function log(label, data) {
  outEl.textContent = `${label}\n${typeof data === "string" ? data : JSON.stringify(data, null, 2)}`;
}

window.addEventListener("eip6963:announceProvider", (ev) => {
  eip6963Seen.push(ev.detail?.info?.rdns || "unknown");
  updateCollisionStatus();
});

window.addEventListener("arc-pq:announceProvider", (ev) => {
  if (ev.detail?.provider?.isArcPQ) {
    provider = ev.detail.provider;
    if (!arcPqSeen.includes(ev.detail.info.rdns)) {
      arcPqSeen.push(ev.detail.info.rdns);
    }
    updateCollisionStatus();
  }
});

function updateCollisionStatus() {
  const polluted = eip6963Seen.some((r) => r.includes("arc-pq"));
  colEl.textContent = `arc-pq providers: [${arcPqSeen.join(", ") || "none"}] | EIP-6963 wallets: [${eip6963Seen.join(", ") || "none"}] | EIP-6963 polluted: ${polluted}`;
}

document.getElementById("btn-discover").addEventListener("click", async () => {
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  window.dispatchEvent(new Event("arc-pq:requestProvider"));
  await new Promise((r) => setTimeout(r, 200));
  if (!provider && window.arcPQ?.isArcPQ) {
    provider = window.arcPQ;
  }
  if (!provider) {
    log("No Arc PQ Signer detected", "Load extension/dist as an unpacked MV3 extension in Chrome and serve this page over http://localhost or https://.");
    return;
  }
  const caps = await provider.request({ method: "arc_pq_getCapabilities" });
  log("Capabilities", caps);
});

document.getElementById("btn-connect").addEventListener("click", async () => {
  if (!provider) return log("Error", "Discover provider first");
  try {
    const res = await provider.request({ method: "arc_pq_connect", params: [{ requestedSpecVersion: "0.1.0" }] });
    connectedAccounts = Array.isArray(res?.accounts) ? res.accounts : [];
    log("Connected", res);
  } catch (err) {
    log("Connect Error", { code: err.code, message: err.message });
  }
});

document.getElementById("btn-sign").addEventListener("click", async () => {
  if (!provider) return log("Error", "Discover & connect first");
  try {
    const payloadBytes = new TextEncoder().encode(`demo-attestation-${Date.now()}`);
    const digestBuf = await crypto.subtle.digest("SHA-256", payloadBytes);
    const payloadHash =
      "0x" + Array.from(new Uint8Array(digestBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");

    const res = await provider.request({
      method: "arc_pq_signStructured",
      params: [
        {
          structured: {
            chainId: 5042,
            verifyingContract: "0x0000000000000000000000000000000000005042",
            purpose: "DEMO_DAPP_ATTESTATION",
            nonce: String(Date.now()),
            deadline: String(Math.floor(Date.now() / 1000) + 3600),
            payloadHash,
            keyEpoch: "0",
          },
          humanSummary: "Demo dApp structured post-quantum test signature (untrusted site summary).",
        },
      ],
    });
    lastSigned = res;
    log("Signed (7,856-byte SLH-DSA-SHA2-128s)", {
      ...res,
      signature: `${res.signature.slice(0, 34)}... (${(res.signature.length - 2) / 2} bytes)`,
      calldata: `${res.calldata.slice(0, 34)}... (${(res.calldata.length - 2) / 2} bytes)`,
    });
  } catch (err) {
    log("Sign Error", { code: err.code, message: err.message });
  }
});

document.getElementById("btn-verify").addEventListener("click", async () => {
  if (!lastSigned) return log("Error", "Sign a structured digest first");
  const resp = await fetch(RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: PRECOMPILE, data: lastSigned.calldata }, "latest"],
    }),
  });
  const json = await resp.json();
  const valid = json.result === "0x0000000000000000000000000000000000000000000000000000000000000001";
  log("Arc Mainnet Read-Only eth_call Verification (NOT an on-chain attestation)", {
    verified: valid,
    precompile: PRECOMPILE,
    returnHex: json.result,
    error: json.error || null,
  });
});

document.getElementById("btn-register-circle").addEventListener("click", async () => {
  if (!provider) return log("Error", "Discover & connect Arc PQ Signer first");
  const acct = connectedAccounts[0];
  if (!acct?.publicKey) return log("Error", "No active SLH-DSA-SHA2-128s public key connected");
  if (acct.isDevTestKey) return log("Refused", "Never register a deterministic DEV TEST KEY in Circle's mainnet PQRegistry");
  if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected for broadcasting PQRegistry.register()");

  try {
    const pkHex = acct.publicKey.slice(2).toLowerCase();
    if (pkHex.length !== 64) throw new Error("Expected 32-byte SLH-DSA public key");
    // register(bytes32 scheme, bytes payload) -> selector 0x2a28e5a3
    const data =
      "0x2a28e5a3" +
      CIRCLE_SCHEME_SLH_DSA_SHA2_128S +
      "0000000000000000000000000000000000000000000000000000000000000040" +
      "0000000000000000000000000000000000000000000000000000000000000020" +
      pkHex;

    const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
    const txHash = await window.ethereum.request({
      method: "eth_sendTransaction",
      params: [{ from, to: CIRCLE_PQ_REGISTRY, data }],
    });
    log("Registered SLH-DSA-SHA2-128s Key in Circle Official PQRegistry", {
      registry: CIRCLE_PQ_REGISTRY,
      scheme: "0x" + CIRCLE_SCHEME_SLH_DSA_SHA2_128S,
      publicKey: acct.publicKey,
      from,
      txHash,
      arcscan: `https://arc.etherscan.io/tx/${txHash}`,
    });
  } catch (err) {
    log("PQRegistry Register Error", { code: err?.code, message: err?.message || String(err) });
  }
});

document.getElementById("btn-disconnect").addEventListener("click", async () => {
  if (!provider) return;
  const res = await provider.request({ method: "arc_pq_disconnect" });
  log("Disconnected", res);
});
