# ShieldIntent AI

**Confidential AI Agent Checkout, Pedersen-Committed Intents, Policy Gate & Nym Mixnet-Routed Treasury for BNB Chain**

Built for the **[BNB Privacy Hackathon](https://www.hackquest.io/hackathons/bnb-privacy-hackathon)** (`$65,000 USD` prize pool) targeting:
- **NEAR Intents ($10,000)** — *Confidential Intents for AI Agents & Private Payments*
- **AnomaPay ($10,000)** — *Onchain Privacy Made Easy & Policy-Gated Spend UX*
- **Nym ($10,000)** — *Network Privacy for Wallets, Apps & Agents (3-Hop Sphinx Mixnet Routing & Metadata Leak Audit)*
- **BNB Smart Chain Testnet (`chainId: 97`)** — *EIP-191 Signed Intent Digests & Live RPC Verification*

**Live Interactive Console (GitHub Pages):** https://briantrivo.github.io/shieldintent-bnb-privacy/  
**Demo Video (YouTube):** https://youtu.be/YH_GCkqvY4M  
**GitHub Repository:** https://github.com/briantrivo/shieldintent-bnb-privacy

---

## Problem Statement

Autonomous AI procurement, payroll, and DeFi agents leak sensitive operational metadata whenever they broadcast standard transactions:
1. **Payer & Agent Treasury Linkage:** Links autonomous agent wallets back to human/corporate treasuries.
2. **Supplier & Counterparty Graph Exposure:** Exposes vendors, contractors, and pricing tiers in plaintext.
3. **Amount & Invoice Memo Leakage:** Leaks exact settlement amounts, SKUs, and customer PII onchain.
4. **Network & Timing Correlation:** Direct JSON-RPC calls expose IP origin and request timing to passive observers.

**ShieldIntent AI** shields all four layers before any settlement digest reaches BNB Smart Chain Testnet.

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent Checkout<br/>(Ephemeral secp256k1 Key)"] --> Commit["1. Pedersen Commitments<br/>C = v*G + r*H<br/>+ SHA-256 Commit-Reveal"]
  Commit --> Memo["2. Confidential Memo<br/>Ephemeral ECDH + AES-256-GCM"]
  Memo --> Policy["3. Policy Gate (AnomaPay / NEAR)<br/>Spend Cap · Expiry · Merkle Allowlist"]
  Policy --> Nym["4. Nym 3-Hop Sphinx Router<br/>SG -> DE -> CH -> JP -> Exit<br/>Zero PII / Unlinkable Frames"]
  Nym --> BSC["5. BSC Testnet (chainId 97)<br/>EIP-191 Digest + Live RPC Anchor"]
```

### Cryptographic & Privacy Stack (Zero External Dependencies)
- **Additively Homomorphic Pedersen Commitments (`docs/lib/crypto-core.js`):** Real `secp256k1` curve commitments `C = v*G + r*H` using a nothing-up-my-sleeve generator `H` derived from `keccak256("SHIELDINTENT_PEDERSEN_H_V1|ctr")`. Enforces zero-knowledge balance conservation (`C_budget == C_spend + C_change`).
- **SHA-256 Commit-Reveal Binding:** Binds `intentId`, Pedersen commitments, `merchantDigest`, `expirySec`, and `commitSalt` deterministically.
- **Confidential Memo Envelope:** Ephemeral `secp256k1` ECDH shared secret + SHA-256 KDF + `AES-256-GCM` authenticated encryption with AAD binding (`intentId | commitRevealHash`), decryptable only by the authorized solver/merchant key.
- **Privacy-Preserving Merkle Allowlist:** Proves the supplier address belongs to an approved policy Merkle root without revealing the full supplier list or merchant address in the public intent header.
- **Nym 3-Hop Sphinx Simulator & Metadata Leak Auditor (`docs/lib/privacy-engine.js`):** Wraps the sealed solver payload in constant-size padded per-hop layers, records per-hop latency jitter, and runs `auditMixnetMetadataLeakage()` to verify zero plaintext PII/wallet addresses and zero reused frame hashes across intermediate hops.
- **BSC Testnet Adapter & Smart Contract (`src/bsc.js`, `contracts/ShieldIntentAnchor.sol`, `scripts/deploy-bsc-testnet.mjs`):**
  - Real Ethereum `Keccak-256`, `EIP-191` `personal_sign` (`r || s || v`), `ecrecover` verification, and live JSON-RPC queries (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`) against `https://data-seed-prebsc-1-s1.binance.org:8545/`.
  - `contracts/ShieldIntentAnchor.sol` (`^0.8.24`, MIT): replay-protected onchain commitment anchor storing `(submitter, timestamp, commitmentRoot, encryptedMemoHash, exists)`, `IntentAlreadyAnchored` guard, `IntentAnchored` event, `verifyAnchor` & `getAnchor` view helpers, and verified `0x169bcd7b` selector parity for `anchorConfidentialIntent(bytes32,bytes32,bytes32)` (compiled with `solc@0.8.28` into `contracts/ShieldIntentAnchor.artifact.json`).
  - `scripts/deploy-bsc-testnet.mjs`: zero-dependency EIP-155 deployer reading `process.env.DEPLOYER_PRIVATE_KEY` only (zero hardcoded keys); verifies live BSC Testnet balance and exits gracefully with BNB Chain Testnet Faucet instructions if `0 tBNB`.

### Honest Simulation Boundary
- **Live / Real:** All `secp256k1` Pedersen math, `Keccak-256`, `EIP-191` signing & `ecrecover`, `ECDH + AES-256-GCM` encryption, Merkle proofs, Policy Gate checks, Solidity `ShieldIntentAnchor.sol` compilation (`solc@0.8.28`, `0x169bcd7b` selector parity), and **BNB Smart Chain Testnet (`chainId: 97`) JSON-RPC calls** execute live with zero hardcoded secrets and zero fake balances.
- **Simulated / Local:** When no local `nym-client` websocket daemon is attached, the 3-hop Nym Sphinx packet router runs as a deterministic local simulator (`transportMode: "nym-3hop-sphinx-simulator"`). Contract deployment via `scripts/deploy-bsc-testnet.mjs` requires funding `DEPLOYER_PRIVATE_KEY` with BSC Testnet `tBNB`; without funded gas, the console generates verifiable `anchorConfidentialIntent` calldata previews without broadcasting paid transactions.

---

## Live Console Screenshots

| Compose & Privacy Exposure Diff (`5/5` vs `0/5` Leaks) | Solver AES-256-GCM Decrypt & Nym 3-Hop Mixnet | Policy Gate Over-Cap Block & `ShieldIntentAnchor.sol` Guard |
| :---: | :---: | :---: |
| ![Compose & Exposure Diff](./docs/screenshots/01_compose_unshielded_vs_shielded.png) | ![Solver Decrypt & Nym Mixnet](./docs/screenshots/02_solver_decrypt_nym_router.png) | ![Policy Gate & Contract Anchor](./docs/screenshots/03_policy_gate_tamper_guard.png) |

---

## Quick Start (Node.js >= 20, Zero `npm install` Needed)

```bash
git clone https://github.com/briantrivo/shieldintent-bnb-privacy.git
cd shieldintent-bnb-privacy

# 1. Run full automated test suite (16 tests)
npm test

# 2. Run end-to-end confidential AI agent checkout demo + live BSC Testnet RPC check
npm run demo

# 3. Check live BNB Smart Chain Testnet status
npm run bsc:status

# 4. Launch local REST API + Web Console at http://127.0.0.1:8787
npm run serve

# 5. Deploy ShieldIntentAnchor.sol to BSC Testnet (requires funded DEPLOYER_PRIVATE_KEY)
DEPLOYER_PRIVATE_KEY=0x<your-funded-testnet-key> npm run deploy:bsc-testnet
```

### CLI Commands
```bash
node src/cli.js demo
node src/cli.js bsc-status
node src/cli.js balance <0xAddress>
node src/cli.js compose --amount 25000000 --cap 100000000 --out intent-proof.json
node src/cli.js verify intent-proof.json
node src/cli.js serve --port 8787
```

### REST API Endpoints (`src/server.js`)
- `GET /api/health` — Service & chainId health
- `GET /api/bsc/status` — Live BSC Testnet `eth_chainId`, `eth_blockNumber`, `eth_gasPrice`
- `GET /api/bsc/balance/:address` — Live BSC Testnet `tBNB` balance & nonce
- `POST /api/intent/compose` — Compose, shield, audit & sign a confidential intent bundle
- `POST /api/intent/verify` — Independently verify a proof bundle (`200` valid, `422` tampered/policy violation)

---

## Project Structure

```text
shieldintent-bnb-privacy/
├── contracts/
│   ├── ShieldIntentAnchor.sol           # Solidity ^0.8.24 replay-protected anchor (0x169bcd7b)
│   └── ShieldIntentAnchor.artifact.json # Compiled ABI, bytecode (785B) & methodIdentifiers (solc 0.8.28)
├── docs/                                # Static GitHub Pages Live Web Console (zero build step)
│   ├── index.html
│   ├── styles.css
│   ├── app.js
│   ├── screenshots/                     # 1280x800 live console captures
│   └── lib/
│       ├── crypto-core.js               # Isomorphic Keccak-256, EIP-191, secp256k1 Pedersen, ECDH AES-GCM, Merkle
│       └── privacy-engine.js            # Policy Gate, Nym 3-hop simulator, Leak Auditor, Intent Compose/Verify
├── scripts/
│   └── deploy-bsc-testnet.mjs           # Env-guarded BSC Testnet (chainId 97) contract deployer
├── src/
│   ├── bsc.js                           # BSC Testnet (chainId 97) JSON-RPC & ABI calldata serializer
│   ├── engine.js                        # Node pipeline orchestration
│   ├── server.js                        # Zero-dep REST API + static server
│   └── cli.js                           # CLI entrypoint
├── tests/
│   ├── crypto.test.js                   # Keccak vectors, EIP-191, Pedersen ZK conservation, AES-GCM, Merkle
│   ├── engine.test.js                   # End-to-end compose/verify, tamper detection, policy gate, mixnet audit
│   ├── bsc-and-server.test.js           # BSC Testnet RPC + calldata + REST API integration tests
│   └── contract-and-deploy.test.js      # ShieldIntentAnchor.sol selector parity & deploy env-key guard tests
├── package.json
├── README.md
└── SUBMISSION_PACK.md
```

---

## License

MIT — see [LICENSE](./LICENSE).
