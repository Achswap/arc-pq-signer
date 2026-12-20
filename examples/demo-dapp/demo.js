// Standalone zero-bundler demo dApp for Arc PQ Signer.
// Supports BOTH Arc Official (Circle PQRegistry) and AchSwap (AchPQKeyRegistry).
// Serve via `npx serve .` or `http://localhost` (file:// origins are intentionally rejected).

const PRECOMPILE = "0x1800000000000000000000000000000000000004";
const CIRCLE_PQ_REGISTRY = "0x878231F41DA08c3F5dE43a3dD552634262De2BD8";
const CIRCLE_SCHEME_SLH_DSA_SHA2_128S = "0000000000000000000000000000000000000000020000000000000000010001";
const ACHSWAP_PQ_REGISTRY = "0xd3603c7C55352bc18081AEeD5bDA11E5b869b5cf";
const RPC_URL = "https://rpc.mainnet.arc.io";

// Compact zero-dependency Ethereum Keccak-256 (FIPS 202 padding 0x01, rate = 136 bytes)
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, s) => ((x << BigInt(s)) | (x >> BigInt(64 - s))) & MASK64;

export function keccak256Bytes(input) {
  const rate = 136;
  const st = new BigUint64Array(25);
  const padLen = rate - (input.length % rate);
  const padded = new Uint8Array(input.length + padLen);
  padded.set(input);
  padded[input.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  const bc = new BigUint64Array(5);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) lane |= BigInt(padded[off + i * 8 + b]) << BigInt(b * 8);
      st[i] ^= lane;
    }
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = KECCAK_PILN[i];
        bc[0] = st[j];
        st[j] = rotl64(t, KECCAK_ROTC[i]);
        t = bc[0];
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
      st[0] ^= KECCAK_RC[r];
    }
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = st[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number(lane & 0xffn);
      lane >>= 8n;
    }
  }
  return out;
}

const bytesToHex = (b) => "0x" + Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
const hexToBytes = (h) => {
  const s = h.startsWith("0x") ? h.slice(2) : h;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const padAddr32 = (addr) => addr.toLowerCase().replace(/^0x/, "").padStart(64, "0");
const padUint32 = (n) => BigInt(n).toString(16).padStart(64, "0");
const padRight32Hex = (hexNoPrefix) => {
  const rem = hexNoPrefix.length % 64;
  return rem === 0 ? hexNoPrefix : hexNoPrefix + "0".repeat(64 - rem);
};

async function arcEthCall(to, data) {
  const resp = await fetch(RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
  });
  const json = await resp.json();
  if (json.error) throw new Error(json.error.message || "RPC error");
  return json.result;
}

let provider = null;
let connectedAccounts = [];
let lastSigned = null;
const eip6963Seen = [];
const arcPqSeen = [];

const outEl = typeof document !== "undefined" ? document.getElementById("output") : null;
const colEl = typeof document !== "undefined" ? document.getElementById("collision-status") : null;

function log(label, data) {
  if (!outEl) return;
  outEl.textContent = `${label}\n${typeof data === "string" ? data : JSON.stringify(data, null, 2)}`;
}

function updateCollisionStatus() {
  if (!colEl) return;
  const polluted = eip6963Seen.some((r) => r.includes("arc-pq"));
  colEl.textContent = `arc-pq providers: [${arcPqSeen.join(", ") || "none"}] | EIP-6963 wallets: [${eip6963Seen.join(", ") || "none"}] | EIP-6963 polluted: ${polluted}`;
}

if (typeof window !== "undefined") {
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

  // Dual-registry tab switch (Arc Official | AchSwap)
  const tabArc = document.getElementById("tab-arc");
  const tabAch = document.getElementById("tab-achswap");
  const panelArc = document.getElementById("panel-arc");
  const panelAch = document.getElementById("panel-achswap");

  tabArc?.addEventListener("click", () => {
    tabArc.className = "active-arc";
    tabAch.className = "";
    panelArc.classList.remove("hidden");
    panelAch.classList.add("hidden");
  });
  tabAch?.addEventListener("click", () => {
    tabAch.className = "active-ach";
    tabArc.className = "";
    panelAch.classList.remove("hidden");
    panelArc.classList.add("hidden");
  });

  document.getElementById("btn-discover")?.addEventListener("click", async () => {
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

  document.getElementById("btn-connect")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover provider first");
    try {
      const res = await provider.request({ method: "arc_pq_connect", params: [{ requestedSpecVersion: "0.2.0" }] });
      connectedAccounts = Array.isArray(res?.accounts) ? res.accounts : [];
      log("Connected", res);
    } catch (err) {
      log("Connect Error", { code: err.code, message: err.message });
    }
  });

  document.getElementById("btn-sign")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover & connect first");
    try {
      const payloadHash = bytesToHex(keccak256Bytes(new TextEncoder().encode(`demo-attestation-${Date.now()}`)));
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
        calldata: res.calldata ? `${res.calldata.slice(0, 34)}... (${(res.calldata.length - 2) / 2} bytes)` : null,
      });
    } catch (err) {
      log("Sign Error", { code: err.code, message: err.message });
    }
  });

  document.getElementById("btn-sign-eip712")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover & connect first");
    try {
      const deadline = String(Math.floor(Date.now() / 1000) + 3600);
      const res = await provider.request({
        method: "arc_pq_signTypedData_v4",
        params: [
          {
            typedData: {
              domain: {
                name: "Arc PQ Vault Demo",
                version: "1",
                chainId: 5042,
                verifyingContract: "0x0000000000000000000000000000000000005042",
              },
              primaryType: "PQVaultOrder",
              types: {
                EIP712Domain: [
                  { name: "name", type: "string" },
                  { name: "version", type: "string" },
                  { name: "chainId", type: "uint256" },
                  { name: "verifyingContract", type: "address" },
                ],
                Leg: [
                  { name: "token", type: "address" },
                  { name: "amount", type: "uint256" },
                ],
                PQVaultOrder: [
                  { name: "maker", type: "address" },
                  { name: "nonce", type: "uint256" },
                  { name: "deadline", type: "uint256" },
                  { name: "legs", type: "Leg[]" },
                ],
              },
              message: {
                maker: "0x000000000000000000000000000000000000dEaD",
                nonce: String(Date.now()),
                deadline,
                legs: [
                  { token: "0x3600000000000000000000000000000000000000", amount: "10000000" },
                ],
              },
            },
            humanSummary: "Demo EIP-712 PQVaultOrder (untrusted site display text)",
          },
        ],
      });
      lastSigned = res;
      log(`Signed EIP-712 (${res.algorithm})`, {
        ...res,
        signature: `${res.signature.slice(0, 34)}... (${(res.signature.length - 2) / 2} bytes)`,
        calldata: res.calldata ? `${res.calldata.slice(0, 34)}... (${(res.calldata.length - 2) / 2} bytes)` : null,
      });
    } catch (err) {
      log("EIP-712 Sign Error", { code: err.code, message: err.message });
    }
  });

  document.getElementById("btn-verify")?.addEventListener("click", async () => {
    if (!lastSigned) return log("Error", "Sign a structured or EIP-712 digest first");
    if (!lastSigned.calldata) {
      return log("Off-Chain Signature", `Algorithm ${lastSigned.algorithm} is off-chain experimental and has no Arc 0x1800...0004 precompile calldata.`);
    }
    const resultHex = await arcEthCall(PRECOMPILE, lastSigned.calldata);
    const valid = resultHex === "0x0000000000000000000000000000000000000000000000000000000000000001";
    log("Arc Mainnet Read-Only eth_call Verification (NOT an on-chain attestation)", {
      verified: valid,
      precompile: PRECOMPILE,
      returnHex: resultHex,
    });
  });

  // --- Arc Official (Circle PQRegistry) ---
  document.getElementById("btn-check-arc")?.addEventListener("click", async () => {
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");
    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const countHex = await arcEthCall(CIRCLE_PQ_REGISTRY, "0xec2e67c5" + padAddr32(from));
      const count = BigInt(countHex);
      if (count === 0n) {
        return log("Arc Official (Circle PQRegistry) Status", { account: from, registry: CIRCLE_PQ_REGISTRY, registered: false, count: 0 });
      }
      const latestHex = await arcEthCall(CIRCLE_PQ_REGISTRY, "0x209c79d5" + padAddr32(from) + padUint32(count - 1n));
      const h = latestHex.slice(2);
      const blockNumber = BigInt("0x" + h.slice(64, 128)).toString();
      const isRevocation = BigInt("0x" + h.slice(192, 256)) !== 0n;
      const scheme = "0x" + h.slice(320, 384);
      const payloadLen = Number(BigInt("0x" + h.slice(448, 512)));
      const payload = "0x" + h.slice(512, 512 + payloadLen * 2);
      log("Arc Official (Circle PQRegistry) Status", {
        account: from,
        registry: CIRCLE_PQ_REGISTRY,
        count: count.toString(),
        isRevocation,
        blockNumber,
        scheme,
        publicKey: payload,
      });
    } catch (err) {
      log("Arc Official Status Error", err?.message || String(err));
    }
  });

  document.getElementById("btn-register-circle")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover & connect Arc PQ Signer first");
    const acct = connectedAccounts[0];
    if (!acct?.publicKey) return log("Error", "No active SLH-DSA-SHA2-128s public key connected");
    if (acct.isDevTestKey) return log("Refused", "Never register a deterministic DEV TEST KEY in Circle's mainnet PQRegistry");
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");

    try {
      const pkHex = acct.publicKey.slice(2).toLowerCase();
      if (pkHex.length !== 64) throw new Error("Expected 32-byte SLH-DSA public key");
      const data =
        "0x2a28e5a3" +
        CIRCLE_SCHEME_SLH_DSA_SHA2_128S +
        padUint32(64) +
        padUint32(32) +
        pkHex;

      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [{ from, to: CIRCLE_PQ_REGISTRY, data }],
      });
      log("Registered in Arc Official PQRegistry (Circle)", {
        registry: CIRCLE_PQ_REGISTRY,
        scheme: "0x" + CIRCLE_SCHEME_SLH_DSA_SHA2_128S,
        publicKey: acct.publicKey,
        from,
        txHash,
        arcscan: `https://arc.etherscan.io/tx/${txHash}`,
      });
    } catch (err) {
      log("Arc Official Register Error", { code: err?.code, message: err?.message || String(err) });
    }
  });

  document.getElementById("btn-revoke-circle")?.addEventListener("click", async () => {
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");
    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [{ from, to: CIRCLE_PQ_REGISTRY, data: "0xb6549f75" }],
      });
      log("Revoked Key in Arc Official PQRegistry", {
        registry: CIRCLE_PQ_REGISTRY,
        from,
        txHash,
        arcscan: `https://arc.etherscan.io/tx/${txHash}`,
      });
    } catch (err) {
      log("Arc Official Revoke Error", { code: err?.code, message: err?.message || String(err) });
    }
  });

  // --- AchSwap (AchPQKeyRegistry · 0x1800...0004 On-Chain Verification) ---
  async function readAchSwapStatus(from) {
    const [keyHex, epochHex, nonceHex] = await Promise.all([
      arcEthCall(ACHSWAP_PQ_REGISTRY, "0x228a4fed" + padAddr32(from)),
      arcEthCall(ACHSWAP_PQ_REGISTRY, "0x81f5a3e8" + padAddr32(from)),
      arcEthCall(ACHSWAP_PQ_REGISTRY, "0x7ecebe00" + padAddr32(from)),
    ]);
    const activeKey = keyHex.toLowerCase();
    const zero = "0x" + "00".repeat(32);
    return {
      account: from,
      registry: ACHSWAP_PQ_REGISTRY,
      registered: activeKey !== zero,
      activeKey: activeKey === zero ? null : activeKey,
      keyEpoch: BigInt(epochHex),
      nonce: BigInt(nonceHex),
    };
  }

  document.getElementById("btn-check-achswap")?.addEventListener("click", async () => {
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");
    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const status = await readAchSwapStatus(from);
      log("AchSwap (AchPQKeyRegistry) Status", {
        ...status,
        keyEpoch: status.keyEpoch.toString(),
        nonce: status.nonce.toString(),
      });
    } catch (err) {
      log("AchSwap Status Error", err?.message || String(err));
    }
  });

  document.getElementById("btn-register-achswap")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover & connect Arc PQ Signer first");
    const acct = connectedAccounts[0];
    if (!acct?.publicKey) return log("Error", "No active SLH-DSA-SHA2-128s public key connected");
    if (acct.isDevTestKey) return log("Refused", "Never enroll a deterministic DEV TEST KEY on mainnet");
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");

    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const status = await readAchSwapStatus(from);
      if (status.registered || status.keyEpoch > 0n) {
        return log("Already Initialized", "This address already enrolled on AchPQKeyRegistry. Use 'Post On-Chain Attestation' instead.");
      }

      const pkHex = acct.publicKey.slice(2).toLowerCase();
      const payloadHash = bytesToHex(keccak256Bytes(hexToBytes(padAddr32(from) + pkHex)));
      const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
      const nextEpoch = status.keyEpoch + 1n;

      const signed = await provider.request({
        method: "arc_pq_signStructured",
        params: [
          {
            publicKey: acct.publicKey,
            structured: {
              chainId: 5042,
              verifyingContract: ACHSWAP_PQ_REGISTRY,
              purpose: "ACH_PQ_KEY_REGISTER_POP",
              nonce: status.nonce.toString(),
              deadline: deadline.toString(),
              payloadHash,
              keyEpoch: nextEpoch.toString(),
            },
            humanSummary: `Enroll SLH-DSA-SHA2-128s public key on AchSwap AchPQKeyRegistry for ${from}`,
          },
        ],
      });

      const sigHex = signed.signature.slice(2).toLowerCase();
      const data =
        "0x9c8bcd52" +
        padUint32(96) +
        padUint32(deadline) +
        padUint32(160) +
        padUint32(32) +
        pkHex +
        padUint32(sigHex.length / 2) +
        padRight32Hex(sigHex);

      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [{ from, to: ACHSWAP_PQ_REGISTRY, data }],
      });
      log("Enrolled Key on AchSwap AchPQKeyRegistry (0x1800…0004 verified)", {
        registry: ACHSWAP_PQ_REGISTRY,
        publicKey: acct.publicKey,
        from,
        txHash,
        arcscan: `https://arc.etherscan.io/tx/${txHash}`,
      });
    } catch (err) {
      log("AchSwap registerKey Error", { code: err?.code, message: err?.message || String(err) });
    }
  });

  document.getElementById("btn-attest-achswap")?.addEventListener("click", async () => {
    if (!provider) return log("Error", "Discover & connect Arc PQ Signer first");
    const acct = connectedAccounts[0];
    if (!acct?.publicKey) return log("Error", "No active SLH-DSA-SHA2-128s public key connected");
    if (acct.isDevTestKey) return log("Refused", "Never attest with a deterministic DEV TEST KEY on mainnet");
    if (!window.ethereum?.request) return log("Error", "No EVM wallet (MetaMask/Rabby) detected");

    try {
      const [from] = await window.ethereum.request({ method: "eth_requestAccounts" });
      const status = await readAchSwapStatus(from);
      if (!status.registered || !status.activeKey) {
        return log("Not Enrolled", "Enroll your PQ key on AchSwap first before posting an attestation.");
      }

      const stmt = (document.getElementById("input-statement")?.value || "Post-quantum verified on Arc Mainnet").trim();
      const userPayloadHash = bytesToHex(keccak256Bytes(new TextEncoder().encode(stmt)));
      const boundPayloadHash = bytesToHex(
        keccak256Bytes(hexToBytes(padAddr32(from) + status.activeKey.slice(2) + userPayloadHash.slice(2))),
      );
      const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);

      const signed = await provider.request({
        method: "arc_pq_signStructured",
        params: [
          {
            publicKey: status.activeKey,
            structured: {
              chainId: 5042,
              verifyingContract: ACHSWAP_PQ_REGISTRY,
              purpose: "ACH_PQ_ATTESTATION",
              nonce: status.nonce.toString(),
              deadline: deadline.toString(),
              payloadHash: boundPayloadHash,
              keyEpoch: status.keyEpoch.toString(),
            },
            humanSummary: `On-chain PQ attestation on AchSwap: "${stmt}"`,
          },
        ],
      });

      const sigHex = signed.signature.slice(2).toLowerCase();
      const data =
        "0x1e892bf3" +
        padAddr32(from) +
        userPayloadHash.slice(2) +
        padUint32(deadline) +
        padUint32(128) +
        padUint32(sigHex.length / 2) +
        padRight32Hex(sigHex);

      const txHash = await window.ethereum.request({
        method: "eth_sendTransaction",
        params: [{ from, to: ACHSWAP_PQ_REGISTRY, data }],
      });
      log("Posted On-Chain Attestation on AchSwap (0x1800…0004 verified)", {
        registry: ACHSWAP_PQ_REGISTRY,
        statement: stmt,
        payloadHash: userPayloadHash,
        from,
        txHash,
        arcscan: `https://arc.etherscan.io/tx/${txHash}`,
      });
    } catch (err) {
      log("AchSwap attest Error", { code: err?.code, message: err?.message || String(err) });
    }
  });

  document.getElementById("btn-disconnect")?.addEventListener("click", async () => {
    if (!provider) return;
    const res = await provider.request({ method: "arc_pq_disconnect" });
    log("Disconnected", res);
  });
}
