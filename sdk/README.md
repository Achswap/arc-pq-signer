# `@achswap/arc-pq-sdk`

TypeScript SDK for integrating **Arc PQ Signer** — collision-free post-quantum discovery (`arc-pq:*`), canonical `ArcPQDigestV1` and **EIP-712 Typed Data (`arc_pq_signTypedData_v4`)** digest builders, versioned algorithm agility (`SLH-DSA-SHA2-128s` live on Arc `0x1800...0004`, plus experimental off-chain `ML-DSA-65` & `ML-DSA-87`), pluggable `ArcPQSignerBackend` interface, and dual-registry helpers for **Circle Official `PQRegistry`** and **AchSwap `AchPQKeyRegistry`**.

## Install

```bash
npm install @achswap/arc-pq-sdk
```

## Quick Start

```ts
import {
  discoverArcPQProviders,
  ArcPQClient,
  computeEip712Digest,
  verifyOnArcPrecompile,
} from "@achswap/arc-pq-sdk";

const providers = await discoverArcPQProviders();
const client = new ArcPQClient(providers[0].provider);

const { accounts } = await client.connect("0.2.0");

// Sign standard EIP-712 typed data with post-quantum signature
const signed = await client.signTypedDataV4({
  typedData: {
    domain: {
      name: "My Arc PQ Protocol",
      version: "1",
      chainId: 5042,
      verifyingContract: "0x0000000000000000000000000000000000005042",
    },
    primaryType: "Action",
    types: {
      EIP712Domain: [
        { name: "name", type: "string" },
        { name: "version", type: "string" },
        { name: "chainId", type: "uint256" },
        { name: "verifyingContract", type: "address" },
      ],
      Action: [
        { name: "actor", type: "address" },
        { name: "nonce", type: "uint256" },
      ],
    },
    message: {
      actor: "0x000000000000000000000000000000000000dEaD",
      nonce: "1",
    },
  },
});

// Read-only live verification via Arc Mainnet 0x1800...0004 precompile (SLH-DSA-SHA2-128s)
const check = await verifyOnArcPrecompile({
  publicKey: signed.publicKey,
  message: signed.digest,
  signature: signed.signature,
});
console.log("Arc precompile verified:", check.verified);
```

## Documentation & Source

Full provider specification, Chrome extension, offline air-gapped CLI, and test vectors:
https://github.com/Achswap/arc-pq-signer

## License

MIT — Copyright (c) 2026 AchSwap
