# HackQuest Submission Pack — ShieldIntent AI (BNB Privacy Hackathon)

**Hackathon:** [BNB Privacy Hackathon](https://www.hackquest.io/hackathons/bnb-privacy-hackathon) (`$65,000 USD` base prize pool)  
**Deadline:** `2027-01-16 06:59 VN` (`2027-01-15 23:59 UTC`)  
**Submitter:** Trí Võ (`briantrivo`)  
**Primary Prize Tracks Targeted:**
1. **NEAR Intents ($10,000)** — *Confidential Intents for AI Agents & Private Payments*
2. **AnomaPay ($10,000)** — *Onchain Privacy Made Easy (Policy-Gated Spend UX & Visual Exposure Diff)*
3. **Nym ($10,000)** — *Network Privacy for Wallets, Apps & Agents (3-Hop Mixnet Routing & Metadata Leak Audit)*

---

## 1. Required HackQuest Submission Fields (Copy-Paste Ready)

- **Project Name:** `ShieldIntent AI`
- **Tagline (<= 100 chars):** `Confidential AI Agent Checkout, Pedersen Intents, Policy Gate & Nym Mixnet Treasury on BSC`
- **Public GitHub Repository:** `https://github.com/briantrivo/shieldintent-bnb-privacy`
- **Live Interactive Demo URL (GitHub Pages):** `https://briantrivo.github.io/shieldintent-bnb-privacy/`
- **Network:** `BNB Smart Chain Testnet (chainId: 97)`
- **Smart Contract & Deployer:** `contracts/ShieldIntentAnchor.sol` (`anchorConfidentialIntent(bytes32,bytes32,bytes32)`, selector `0x169bcd7b`, compiled `solc@0.8.28`) + `scripts/deploy-bsc-testnet.mjs`
- **Live Screenshots (GitHub):**
  - `https://raw.githubusercontent.com/briantrivo/shieldintent-bnb-privacy/main/docs/screenshots/01_compose_unshielded_vs_shielded.png`
  - `https://raw.githubusercontent.com/briantrivo/shieldintent-bnb-privacy/main/docs/screenshots/02_solver_decrypt_nym_router.png`
  - `https://raw.githubusercontent.com/briantrivo/shieldintent-bnb-privacy/main/docs/screenshots/03_policy_gate_tamper_guard.png`
- **Demo Video (<= 3 min):** Local narrated `1080p` (`1920x1080`, `103.2s`, `h264/aac`) MP4 rendered at `d:\AGENT OHANA\UPLOAD_YOUTUBE_BNB_PRIVACY\shieldintent_bnb_privacy_demo_1080p.mp4` — ready to upload to YouTube and paste URL into HackQuest.
- **X (Twitter) Introduction Post:** *(Publish short thread tagging `@BNBCHAIN`, `@HackQuest_`, `@NEARProtocol`, `@nymproject`, `@anoma` with live demo + repo links, then paste post URL into HackQuest form.)*

---

## 2. Project Description (Copy-Paste for HackQuest Write-up)

### Problem
Autonomous AI agents executing procurement, payroll, or DeFi treasury settlements leak critical operational metadata on public blockchains: payer-to-treasury links, supplier graphs, exact pricing, invoice memos, and RPC network timing/IP fingerprints.

### Solution — ShieldIntent AI
**ShieldIntent AI** is a zero-dependency confidential intent checkout & treasury privacy engine built for AI agents operating on **BNB Smart Chain Testnet (`chainId: 97`)**:
1. **Pedersen Blinded Commitments & Commit-Reveal (`NEAR Intents`):** Hides settlement and budget amounts inside real `secp256k1` Pedersen commitments (`C = v*G + r*H`) with zero-knowledge balance conservation (`C_budget == C_spend + C_change`) and deterministic SHA-256 commit-reveal bindings.
2. **Ephemeral ECDH + AES-256-GCM Encrypted Memo Envelopes:** Encrypts invoice IDs, SKU notes, and supplier details with authenticated AAD binding so only the authorized solver/merchant can decrypt.
3. **Human-Readable Policy Gate & Exposure Diff (`AnomaPay`):** Enforces spend caps, expiry windows, and privacy-preserving Merkle allowlist proofs *before* signing, paired with a live side-by-side **Unshielded vs. ShieldIntent Protected** inspector so anyone can immediately understand what stays private.
4. **Nym 3-Hop Sphinx Mixnet Router & Leak Auditor (`Nym`):** Wraps sealed solver payloads across a 3-hop Sphinx-inspired route (`SG -> DE -> CH -> JP -> BSC-97 Exit`) with constant-size packet padding, hop latency telemetry, and an automated leak auditor that rejects any frame exposing PII, wallet addresses, amounts, or cross-hop correlation hashes.
5. **BNB Smart Chain Testnet Anchor (`chainId: 97`):** Generates real Ethereum `Keccak-256` / `EIP-191` signed intent digests (`ecrecover`-verified), deterministic `anchorConfidentialIntent(bytes32,bytes32,bytes32)` calldata (`0x169bcd7b` selector parity with `contracts/ShieldIntentAnchor.sol`), env-guarded deployment via `scripts/deploy-bsc-testnet.mjs`, and live JSON-RPC verification against `https://data-seed-prebsc-1-s1.binance.org:8545/` with zero hardcoded keys or fake balances.

### What Stays Private vs. Public
| Data Element | Unshielded Agent Tx | ShieldIntent AI |
| :--- | :--- | :--- |
| Payer / Treasury Wallet | Public cleartext | Ephemeral session tag + EIP-191 digest |
| Merchant / Supplier | Public cleartext | Merkle allowlist leaf proof (hidden supplier set) |
| Transfer Amount | Public cleartext | `secp256k1` Pedersen commitment `C = v*G + r*H` |
| Invoice / Strategy Memo | Public calldata | Ephemeral ECDH + AES-256-GCM ciphertext |
| Network Hop Correlation | Direct RPC request | 3-hop Sphinx-padded frames (`0` PII leaks verified) |

### Honest Disclosure of Live vs. Simulated Components
- **Live & Cryptographically Real:** `secp256k1` Pedersen commitments & conservation math, `Keccak-256`, `EIP-191` signatures & `ecrecover`, `ECDH + AES-256-GCM`, Merkle allowlist proofs, Policy Gate enforcement, `contracts/ShieldIntentAnchor.sol` (`solc@0.8.28`, `0x169bcd7b` selector parity), and live BSC Testnet JSON-RPC queries (`eth_chainId`, `eth_blockNumber`, `eth_gasPrice`, `eth_getBalance`).
- **Simulated / Local:** Without a local `nym-client` websocket daemon running, the 3-hop Nym mixnet executes via a deterministic local Sphinx simulator (`nym-3hop-sphinx-simulator`). `scripts/deploy-bsc-testnet.mjs` requires a funded `DEPLOYER_PRIVATE_KEY` (`tBNB` from the BNB Chain Testnet Faucet) to broadcast onchain; unfunded runs exit gracefully and the web console produces verifiable anchor calldata previews without broadcasting paid transactions.

---

## 3. Verified Local Test Results

Command executed: `npm test` (`node --test tests/*.test.js`)
- **Total Tests:** `16`
- **Passed:** `16`
- **Failed:** `0`
- **Skipped:** `0`

Verified suites:
- `tests/crypto.test.js` (`5/5`): Official Keccak-256 vectors, EIP-191 `personal_sign` & `ecrecover`, Pedersen ZK balance conservation, ECDH + AES-256-GCM memo round-trip & tamper rejection, Merkle allowlist inclusion/exclusion.
- `tests/engine.test.js` (`4/4`): Full compose + verify bundle, tampered header/amount/memo rejection, Policy Gate enforcement (spend cap, expiry, allowlist), Nym 3-hop unlinkability & PII leak detection.
- `tests/bsc-and-server.test.js` (`4/4`): Deterministic BSC Testnet calldata serialization, mocked & **live** BSC Testnet RPC (`chainId: 97`), local REST API integration (`/api/health`, `/`, `/api/intent/compose`, `/api/intent/verify`).
- `tests/contract-and-deploy.test.js` (`3/3`): `contracts/ShieldIntentAnchor.sol` presence & replay-guard verification, `0x169bcd7b` ABI selector parity with `src/bsc.js` & `docs/lib/privacy-engine.js`, and `scripts/deploy-bsc-testnet.mjs` `DEPLOYER_PRIVATE_KEY` env-guard & EIP-155 tx signing.

---

## 4. Exact Steps to Submit on HackQuest

1. Open [hackquest.io/hackathons/bnb-privacy-hackathon](https://www.hackquest.io/hackathons/bnb-privacy-hackathon) and log in with your HackQuest account (`Trí Võ`).
2. Click **Register / Submit Project** and select your primary track (**NEAR Intents**, **AnomaPay**, or **Nym** — check if HackQuest allows tagging multiple partner tracks in the submission form).
3. Upload the rendered `1080p` narrated demo video (`d:\AGENT OHANA\UPLOAD_YOUTUBE_BNB_PRIVACY\shieldintent_bnb_privacy_demo_1080p.mp4`, `103.2s`) to YouTube (Unlisted/Public).
4. Post a short launch thread on X with the live Pages URL + GitHub repo link.
5. Paste the fields from **Section 1 & Section 2** above into the HackQuest submission form and click **Submit** before **`2027-01-16 06:59 VN`**.
