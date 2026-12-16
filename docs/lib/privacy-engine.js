/**
 * ShieldIntent AI — Confidential Intent, Policy Gate & Nym Mixnet Engine
 *
 * Designed for:
 * - NEAR Intents Track: Confidential AI agent checkout & solver-verifiable intents
 * - AnomaPay Track: Human-readable onchain privacy & policy-gated spend proofs
 * - Nym Track: 3-hop Sphinx-layered mixnet routing & metadata leak auditor
 * - BNB Smart Chain Testnet (chainId 97): EIP-191 signed intent anchor digests
 */

import {
  canonicalJson,
  createPedersenCommitment,
  decryptMemoEnvelope,
  deriveKeypair,
  ecrecoverAddress,
  encryptMemoEnvelope,
  generateAllowlistProof,
  buildAllowlistMerkleTree,
  hexToBytes,
  isValidAddress,
  keccak256Hex,
  randomBytes,
  bytesToHex,
  sha256Hex,
  signEip191,
  toChecksumAddress,
  verifyAllowlistProof,
  verifyEip191Signature,
  verifyPedersenBalanceConservation,
  verifyPedersenCommitment,
  SECP256K1_N,
  mod,
  bytesToBigInt,
  bigIntToBytes,
} from './crypto-core.js';

export const BSC_TESTNET_CHAIN_ID = 97;
export const BSC_TESTNET_RPC_URL = 'https://data-seed-prebsc-1-s1.binance.org:8545/';

export const DEFAULT_MIXNET_TOPOLOGY = Object.freeze([
  { role: 'entry-gateway', nodeId: 'nym-gw-sgp-01.nymtech.net', region: 'SG', baseLatencyMs: 28 },
  { role: 'mix-layer-1', nodeId: 'nym-mix1-fra-42.nymtech.net', region: 'DE', baseLatencyMs: 64 },
  { role: 'mix-layer-2', nodeId: 'nym-mix2-zur-19.nymtech.net', region: 'CH', baseLatencyMs: 51 },
  { role: 'mix-layer-3', nodeId: 'nym-mix3-tyo-07.nymtech.net', region: 'JP', baseLatencyMs: 73 },
  { role: 'exit-solver', nodeId: 'near-anoma-solver-bsc97.shieldintent.local', region: 'BSC-97', baseLatencyMs: 24 },
]);

function sampleHopLatencyMs(baseMs, entropyByte) {
  const jitter = (entropyByte % 45) + 12;
  return baseMs + jitter;
}

/**
 * Builds a Nym 3-hop Sphinx-inspired layered onion route.
 * Each intermediate mix node only sees:
 * - opaqueFrameHash (unique per hop -> unlinkable across hops)
 * - paddedPacketBytes (constant-size padded envelope)
 * - hopDelayMs (Poisson-style mix delay)
 */
export async function simulateNymMixnetRoute(sealedSolverPayload, options = {}) {
  const topology = options.topology || DEFAULT_MIXNET_TOPOLOGY;
  const entropy = options.deterministicEntropy
    ? hexToBytes(options.deterministicEntropy)
    : randomBytes(16);

  const rawJson = canonicalJson(sealedSolverPayload);
  const rawLen = rawJson.length;
  const targetPaddedBytes = Math.max(512, Math.ceil(rawLen / 256) * 256);
  const padSize = targetPaddedBytes - rawLen;

  let currentBlob = bytesToHex(
    new TextEncoder().encode(
      JSON.stringify({
        payload: sealedSolverPayload,
        padding: bytesToHex(randomBytes(Math.min(64, Math.max(8, Math.floor(padSize / 4)))), false),
      })
    ),
    true
  );

  const hopSecrets = [];
  for (let i = 0; i < topology.length; i++) {
    const hopKey = await sha256Hex(
      `NYM_SPHINX_HOP_V1|${i}|${topology[i].nodeId}|${bytesToHex(entropy, true)}`
    );
    hopSecrets.push(hopKey);
  }

  for (let i = topology.length - 1; i >= 0; i--) {
    const nextHop = i + 1 < topology.length ? topology[i + 1].nodeId : 'SOLVER_SETTLEMENT_POOL';
    const layerEnvelope = canonicalJson({
      hopIndex: i,
      nextHop,
      innerCipherHex: currentBlob,
    });
    const maskDigest = await sha256Hex(`STREAM|${hopSecrets[i]}|${layerEnvelope.length}`);
    const layerBytes = new TextEncoder().encode(layerEnvelope);
    const maskBytes = hexToBytes(maskDigest);
    const masked = new Uint8Array(layerBytes.length);
    for (let b = 0; b < layerBytes.length; b++) {
      masked[b] = layerBytes[b] ^ maskBytes[b % maskBytes.length];
    }
    const mac = await sha256Hex(`MAC|${hopSecrets[i]}|${bytesToHex(masked, true)}`);
    currentBlob = canonicalJson({
      v: 'sphinx-sim-v1',
      mac,
      bodyHex: bytesToHex(masked, true),
    });
  }

  const hops = [];
  let totalLatencyMs = 0;
  let runningHash = await sha256Hex(currentBlob);
  for (let i = 0; i < topology.length; i++) {
    const node = topology[i];
    const delayMs = sampleHopLatencyMs(node.baseLatencyMs, entropy[i % entropy.length]);
    totalLatencyMs += delayMs;
    const hopPacketHash = await sha256Hex(`HOP_TRANSIT|${i}|${node.nodeId}|${runningHash}`);
    runningHash = hopPacketHash;
    hops.push({
      hopIndex: i,
      role: node.role,
      nodeId: node.nodeId,
      region: node.region,
      delayMs,
      packetSizeBytes: targetPaddedBytes,
      opaqueFrameHash: hopPacketHash,
      crossHopCorrelationId: null,
      plaintextFieldsExposed: 0,
    });
  }

  return {
    transportMode: options.liveNymClientUrl ? 'nym-client-configured' : 'nym-3hop-sphinx-simulator',
    liveNymClientUrl: options.liveNymClientUrl || null,
    sphinxPacketRoot: await sha256Hex(currentBlob),
    paddedPacketBytes: targetPaddedBytes,
    totalMixLatencyMs: totalLatencyMs,
    hopCount: hops.length,
    hops,
  };
}

/**
 * Audits every intermediate mixnet frame to verify zero plaintext PII,
 * zero wallet addresses, zero plaintext amounts, and zero duplicate frame hashes.
 */
export function auditMixnetMetadataLeakage(mixnetRoute, sensitiveTokens) {
  const leaks = [];
  const seenHashes = new Set();

  if (!mixnetRoute || !Array.isArray(mixnetRoute.hops) || mixnetRoute.hops.length < 3) {
    return {
      passed: false,
      leaks: ['Mixnet route must include at least 3 independent hops'],
      checkedHops: 0,
      uniqueOpaqueFrames: 0,
    };
  }

  const normalizedSensitive = sensitiveTokens
    .filter((t) => t !== undefined && t !== null && String(t).trim().length >= 3)
    .map((t) => String(t).toLowerCase());

  for (const hop of mixnetRoute.hops) {
    if (seenHashes.has(hop.opaqueFrameHash)) {
      leaks.push(`Hop ${hop.hopIndex} reused an opaqueFrameHash (cross-hop linkability leak)`);
    }
    seenHashes.add(hop.opaqueFrameHash);

    if (hop.crossHopCorrelationId !== null && hop.crossHopCorrelationId !== undefined) {
      leaks.push(`Hop ${hop.hopIndex} contains non-null crossHopCorrelationId`);
    }

    const serialized = JSON.stringify(hop).toLowerCase();
    for (const token of normalizedSensitive) {
      if (serialized.includes(token)) {
        leaks.push(`Hop ${hop.hopIndex} leaked sensitive token "${token.slice(0, 12)}..."`);
      }
    }
  }

  return {
    passed: leaks.length === 0,
    leaks,
    checkedHops: mixnetRoute.hops.length,
    uniqueOpaqueFrames: seenHashes.size,
  };
}

/**
 * Evaluates deterministic Policy Gate rules (AnomaPay / NEAR Intents guardrails):
 * 1. Valid EVM addresses for payer & merchant
 * 2. Spend amount > 0 and <= maxSpendCapMinorUnits & <= treasuryBudgetMinorUnits
 * 3. Intent not expired (nowSec <= expirySec)
 * 4. Merchant included in privacy-preserving Merkle allowlist root
 * 5. Pedersen commitment & balance conservation valid
 */
export async function evaluatePolicyGate(params) {
  const {
    amountMinorUnits,
    maxSpendCapMinorUnits,
    treasuryBudgetMinorUnits,
    createdAtSec,
    expirySec,
    nowSec,
    payerAddress,
    merchantAddress,
    allowlistAddresses,
    allowlistProof,
    pedersenSpend,
    pedersenBudget,
    pedersenChange,
  } = params;

  const checks = [];

  const addressesValid = isValidAddress(payerAddress) && isValidAddress(merchantAddress);
  checks.push({
    rule: 'ADDRESS_FORMAT',
    passed: addressesValid,
    detail: addressesValid ? 'Valid EVM 20-byte addresses' : 'Invalid payer or merchant 0x address',
  });

  const spendBig = BigInt(amountMinorUnits);
  const capBig = BigInt(maxSpendCapMinorUnits);
  const budgetBig = BigInt(treasuryBudgetMinorUnits);
  const withinCap = spendBig > 0n && spendBig <= capBig && spendBig <= budgetBig;
  checks.push({
    rule: 'SPEND_CAP_GUARDRAIL',
    passed: withinCap,
    detail: withinCap
      ? `Spend ${spendBig} <= cap ${capBig} & budget ${budgetBig}`
      : `Spend ${spendBig} violates cap (${capBig}) or budget (${budgetBig})`,
  });

  const checkTime = Number(nowSec);
  const expiryValid =
    Number.isFinite(checkTime) &&
    Number.isFinite(Number(expirySec)) &&
    Number(expirySec) > Number(createdAtSec) &&
    checkTime <= Number(expirySec);
  checks.push({
    rule: 'EXPIRY_WINDOW',
    passed: expiryValid,
    detail: expiryValid
      ? `Active window (${checkTime} <= ${expirySec})`
      : `Expired or invalid window (now=${checkTime}, expiry=${expirySec})`,
  });

  let merkleValid = false;
  if (allowlistProof && allowlistProof.root && allowlistProof.leafHash) {
    merkleValid = await verifyAllowlistProof(
      allowlistProof.leafHash,
      allowlistProof.proof,
      allowlistProof.root
    );
    if (merkleValid && Array.isArray(allowlistAddresses) && allowlistAddresses.length > 0) {
      const expectedLeaf = await sha256Hex(
        `ALLOWLIST_LEAF_V1:${toChecksumAddress(merchantAddress).toLowerCase()}`
      );
      merkleValid = expectedLeaf.toLowerCase() === allowlistProof.leafHash.toLowerCase();
    }
  }
  checks.push({
    rule: 'MERKLE_ALLOWLIST_PROOF',
    passed: merkleValid,
    detail: merkleValid
      ? `Verified against allowlist root ${allowlistProof?.root?.slice(0, 14)}...`
      : 'Merchant failed Merkle allowlist inclusion proof',
  });

  const spendOpenOk = verifyPedersenCommitment(
    pedersenSpend.commitment,
    amountMinorUnits,
    pedersenSpend.blindingHex
  );
  const changeAmount = budgetBig >= spendBig ? (budgetBig - spendBig).toString() : '0';
  const changeOpenOk =
    budgetBig >= spendBig &&
    verifyPedersenCommitment(pedersenChange.commitment, changeAmount, pedersenChange.blindingHex);
  const conservationOk = verifyPedersenBalanceConservation(
    pedersenBudget.commitment,
    pedersenSpend.commitment,
    pedersenChange.commitment
  );
  const pedersenOk = spendOpenOk && changeOpenOk && conservationOk;
  checks.push({
    rule: 'PEDERSEN_CONSERVATION',
    passed: pedersenOk,
    detail: pedersenOk
      ? 'Verified C_budget == C_spend + C_change over secp256k1'
      : 'Pedersen commitment opening or balance conservation failed',
  });

  return {
    passed: checks.every((c) => c.passed),
    checks,
  };
}

/**
 * Generates an Unshielded vs ShieldIntent exposure comparison report.
 */
export function buildPrivacyExposureComparison(input, shieldBundle) {
  return {
    unshieldedAgentTx: {
      visibility: 'PUBLIC_CLEARTEXT_LEAK',
      exposedFields: [
        { field: 'payerWallet', value: input.payerAddress, risk: 'CRITICAL — links AI treasury & human operator' },
        { field: 'merchantWallet', value: input.merchantAddress, risk: 'HIGH — exposes supplier & business graph' },
        { field: 'exactAmount', value: `${input.amountDisplay} ${input.assetSymbol}`, risk: 'HIGH — leaks pricing & treasury size' },
        { field: 'invoiceMemo', value: input.memoText, risk: 'CRITICAL — leaks PII / SKU / strategy onchain' },
        { field: 'networkCorrelation', value: 'Direct RPC IP + timestamp linkable', risk: 'HIGH — traffic analysis trivial' },
      ],
      exposedCount: 5,
    },
    shieldIntentProtected: {
      visibility: 'CONFIDENTIAL_ZERO_CLEARTEXT',
      protectedFields: [
        { field: 'payerIdentity', value: `EIP-191 Ephemeral/Agent Digest (${shieldBundle.intentHeader.agentSessionTag})`, status: 'SHIELDED' },
        { field: 'merchantIdentity', value: `Merkle Proof Leaf (${shieldBundle.policyProof.allowlistProof.leafHash.slice(0, 18)}...)`, status: 'SHIELDED' },
        { field: 'amountCommitment', value: `Pedersen C_spend (${shieldBundle.commitments.pedersenSpend.commitment.slice(0, 18)}...)`, status: 'BLINDED' },
        { field: 'confidentialMemo', value: `AES-256-GCM ECDH (${shieldBundle.encryptedMemo.ciphertextHex.slice(0, 18)}...)`, status: 'ENCRYPTED' },
        { field: 'networkRouting', value: `${shieldBundle.mixnetRoute.hopCount}-Hop Nym Sphinx (${shieldBundle.mixnetRoute.totalMixLatencyMs}ms)`, status: 'UNLINKABLE' },
      ],
      exposedCount: 0,
    },
  };
}

/**
 * Composes a complete, cryptographically verifiable ShieldIntent Proof Bundle.
 */
export async function composeConfidentialIntent(rawInput = {}) {
  const nowSec = Number.isFinite(rawInput.nowSec)
    ? Number(rawInput.nowSec)
    : Math.floor(Date.now() / 1000);
  const createdAtSec = Number.isFinite(rawInput.createdAtSec)
    ? Number(rawInput.createdAtSec)
    : nowSec;
  const ttlSec = Number.isFinite(rawInput.ttlSec) ? Number(rawInput.ttlSec) : 900;
  const expirySec = Number.isFinite(rawInput.expirySec)
    ? Number(rawInput.expirySec)
    : createdAtSec + ttlSec;

  const agentSigner = rawInput.agentPrivateKeyHex
    ? deriveKeypair(rawInput.agentPrivateKeyHex)
    : deriveKeypair();
  const solverKeypair = rawInput.solverPrivateKeyHex
    ? deriveKeypair(rawInput.solverPrivateKeyHex)
    : deriveKeypair();

  const payerAddress = rawInput.payerAddress
    ? toChecksumAddress(rawInput.payerAddress)
    : agentSigner.address;

  const merchantAddress = rawInput.merchantAddress
    ? toChecksumAddress(rawInput.merchantAddress)
    : '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

  const allowlistAddresses =
    Array.isArray(rawInput.allowlistAddresses) && rawInput.allowlistAddresses.length > 0
      ? rawInput.allowlistAddresses.map((a) => toChecksumAddress(a))
      : [
          merchantAddress,
          '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
          '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
        ];

  const decimals = Number.isInteger(rawInput.decimals) ? rawInput.decimals : 6;
  const amountMinorUnits = String(rawInput.amountMinorUnits ?? '25000000');
  const maxSpendCapMinorUnits = String(rawInput.maxSpendCapMinorUnits ?? '100000000');
  const treasuryBudgetMinorUnits = String(rawInput.treasuryBudgetMinorUnits ?? '500000000');
  const assetSymbol = String(rawInput.assetSymbol || 'tBNB-USD-INTENT');
  const amountDisplay =
    rawInput.amountDisplay ||
    (Number(amountMinorUnits) / Math.pow(10, Math.min(decimals, 8))).toFixed(4);

  const agentId = String(rawInput.agentId || 'ohana-procurement-agent-v1');
  const invoiceId = String(rawInput.invoiceId || `INV-${createdAtSec}-01`);
  const memoText = String(
    rawInput.memoText || 'Autonomous AI GPU cluster compute settlement (confidential SLA)'
  );
  const intentId =
    rawInput.intentId ||
    (await sha256Hex(`SHIELDINTENT_ID|${createdAtSec}|${agentSigner.address}|${bytesToHex(randomBytes(8), true)}`)).slice(0, 26);

  const spendBig = BigInt(amountMinorUnits);
  const budgetBig = BigInt(treasuryBudgetMinorUnits);
  const changeBig = budgetBig >= spendBig ? budgetBig - spendBig : 0n;

  const pedersenSpend = createPedersenCommitment(spendBig.toString());
  const pedersenChange = createPedersenCommitment(changeBig.toString());
  const rSpend = bytesToBigInt(hexToBytes(pedersenSpend.blindingHex));
  const rChange = bytesToBigInt(hexToBytes(pedersenChange.blindingHex));
  const rBudget = mod(rSpend + rChange, SECP256K1_N);
  const pedersenBudget = createPedersenCommitment(
    budgetBig.toString(),
    bytesToHex(bigIntToBytes(rBudget, 32), true)
  );

  const commitSalt = bytesToHex(randomBytes(16), true);
  const merchantDigest = await sha256Hex(`MERCHANT_V1:${merchantAddress.toLowerCase()}`);
  const commitRevealHash = await sha256Hex(
    canonicalJson({
      intentId,
      pedersenSpendCommitment: pedersenSpend.commitment,
      pedersenBudgetCommitment: pedersenBudget.commitment,
      merchantDigest,
      expirySec,
      commitSalt,
    })
  );

  const merkleTree = await buildAllowlistMerkleTree(allowlistAddresses);
  const allowlistProof = await generateAllowlistProof(merkleTree, merchantAddress);

  const encryptedMemo = await encryptMemoEnvelope(
    {
      intentId,
      invoiceId,
      memoText,
      merchantAddress,
      amountMinorUnits,
      assetSymbol,
      commitSalt,
    },
    solverKeypair.publicKeyCompressed,
    `${intentId}|${commitRevealHash}`
  );

  const policyEvaluation = await evaluatePolicyGate({
    amountMinorUnits,
    maxSpendCapMinorUnits,
    treasuryBudgetMinorUnits,
    createdAtSec,
    expirySec,
    nowSec,
    payerAddress,
    merchantAddress,
    allowlistAddresses,
    allowlistProof,
    pedersenSpend,
    pedersenBudget,
    pedersenChange,
  });

  const sealedSolverPayload = {
    intentId,
    commitRevealHash,
    spendCommitment: pedersenSpend.commitment,
    allowlistRoot: merkleTree.root,
    encryptedMemo,
    expirySec,
  };
  const mixnetRoute = await simulateNymMixnetRoute(sealedSolverPayload, {
    liveNymClientUrl: rawInput.liveNymClientUrl || null,
    deterministicEntropy: rawInput.deterministicEntropy || null,
  });
  const mixnetAudit = auditMixnetMetadataLeakage(mixnetRoute, [
    payerAddress,
    merchantAddress,
    amountMinorUnits,
    invoiceId,
    memoText,
    agentId,
  ]);

  const agentSessionTag = (await sha256Hex(`SESSION|${agentId}|${agentSigner.address}`)).slice(0, 18);
  const intentHeader = {
    protocol: 'ShieldIntent-v1',
    tracks: ['NEAR-Intents', 'AnomaPay', 'Nym-Mixnet', 'BNB-Chain-Testnet'],
    chainId: BSC_TESTNET_CHAIN_ID,
    intentId,
    agentSessionTag,
    createdAtSec,
    expirySec,
    commitRevealHash,
    spendCommitment: pedersenSpend.commitment,
    budgetCommitment: pedersenBudget.commitment,
    changeCommitment: pedersenChange.commitment,
    allowlistRoot: merkleTree.root,
    sphinxPacketRoot: mixnetRoute.sphinxPacketRoot,
    encryptedMemoDigest: await sha256Hex(canonicalJson(encryptedMemo)),
  };

  const canonicalIntentMessage = canonicalJson(intentHeader);
  const eip191 = signEip191(canonicalIntentMessage, agentSigner.privateKeyHex);

  const bundle = {
    version: '1.0.0',
    generatedAtIso: new Date(nowSec * 1000).toISOString(),
    intentHeader,
    eip191Auth: {
      scheme: 'EIP-191 personal_sign (secp256k1)',
      signerAddress: agentSigner.address,
      digest: eip191.digest,
      signature: eip191.signature,
      r: eip191.r,
      s: eip191.s,
      v: eip191.v,
      canonicalMessage: canonicalIntentMessage,
    },
    commitments: {
      pedersenSpend,
      pedersenBudget,
      pedersenChange,
      commitRevealHash,
      revealWitness: {
        amountMinorUnits,
        treasuryBudgetMinorUnits,
        changeMinorUnits: changeBig.toString(),
        merchantAddress,
        merchantDigest,
        commitSalt,
      },
    },
    encryptedMemo,
    policyProof: {
      maxSpendCapMinorUnits,
      allowlistCount: allowlistAddresses.length,
      allowlistProof,
      evaluation: policyEvaluation,
    },
    mixnetRoute,
    mixnetAudit,
    bscTestnetAnchor: {
      chainId: BSC_TESTNET_CHAIN_ID,
      chainName: 'BNB Smart Chain Testnet',
      rpcUrl: BSC_TESTNET_RPC_URL,
      selector: keccak256Hex('anchorConfidentialIntent(bytes32,bytes32,bytes32)').slice(0, 10),
      intentIdBytes32: keccak256Hex(intentId),
      commitRevealBytes32: commitRevealHash,
      sphinxRootBytes32: mixnetRoute.sphinxPacketRoot,
    },
    solverKeyHint: {
      solverPublicKeyCompressed: solverKeypair.publicKeyCompressed,
      ephemeralDemoSolverPrivKeyHex: rawInput.includeSolverDemoKey ? solverKeypair.privateKeyHex : undefined,
    },
  };

  bundle.privacyComparison = buildPrivacyExposureComparison(
    {
      payerAddress,
      merchantAddress,
      amountDisplay,
      assetSymbol,
      memoText,
    },
    bundle
  );

  return bundle;
}

/**
 * Independently verifies an entire ShieldIntent Proof Bundle.
 */
export async function verifyConfidentialIntentBundle(bundle, options = {}) {
  const errors = [];
  const checks = {};

  if (!bundle || !bundle.intentHeader || !bundle.eip191Auth || !bundle.commitments) {
    return {
      valid: false,
      errors: ['Malformed ShieldIntent bundle'],
      checks: {},
    };
  }

  const nowSec = Number.isFinite(options.nowSec)
    ? Number(options.nowSec)
    : bundle.intentHeader.createdAtSec;

  const expectedMessage = canonicalJson(bundle.intentHeader);
  const messageMatches = expectedMessage === bundle.eip191Auth.canonicalMessage;
  checks.canonicalHeaderMatch = messageMatches;
  if (!messageMatches) {
    errors.push('intentHeader does not match signed canonicalMessage (tampered header)');
  }

  let sigResult = { valid: false, recoveredAddress: null };
  try {
    sigResult = verifyEip191Signature(
      bundle.eip191Auth.canonicalMessage,
      bundle.eip191Auth.signature,
      bundle.eip191Auth.signerAddress
    );
  } catch (err) {
    errors.push(`EIP-191 signature error: ${err.message}`);
  }
  checks.eip191SignatureValid = sigResult.valid;
  if (!sigResult.valid) {
    errors.push(
      `EIP-191 signature mismatch (expected ${bundle.eip191Auth.signerAddress}, got ${sigResult.recoveredAddress})`
    );
  }

  const w = bundle.commitments.revealWitness;
  const expectedMerchantDigest = await sha256Hex(`MERCHANT_V1:${w.merchantAddress.toLowerCase()}`);
  const expectedCommitReveal = await sha256Hex(
    canonicalJson({
      intentId: bundle.intentHeader.intentId,
      pedersenSpendCommitment: bundle.commitments.pedersenSpend.commitment,
      pedersenBudgetCommitment: bundle.commitments.pedersenBudget.commitment,
      merchantDigest: expectedMerchantDigest,
      expirySec: bundle.intentHeader.expirySec,
      commitSalt: w.commitSalt,
    })
  );
  const commitMatch =
    expectedCommitReveal === bundle.commitments.commitRevealHash &&
    expectedCommitReveal === bundle.intentHeader.commitRevealHash;
  checks.commitRevealValid = commitMatch;
  if (!commitMatch) {
    errors.push('Commit-reveal SHA-256 binding mismatch (tampered witness, commitment, or expiry)');
  }

  const policyRes = await evaluatePolicyGate({
    amountMinorUnits: w.amountMinorUnits,
    maxSpendCapMinorUnits: bundle.policyProof.maxSpendCapMinorUnits,
    treasuryBudgetMinorUnits: w.treasuryBudgetMinorUnits,
    createdAtSec: bundle.intentHeader.createdAtSec,
    expirySec: bundle.intentHeader.expirySec,
    nowSec,
    payerAddress: bundle.eip191Auth.signerAddress,
    merchantAddress: w.merchantAddress,
    allowlistAddresses: [w.merchantAddress],
    allowlistProof: bundle.policyProof.allowlistProof,
    pedersenSpend: bundle.commitments.pedersenSpend,
    pedersenBudget: bundle.commitments.pedersenBudget,
    pedersenChange: bundle.commitments.pedersenChange,
  });
  checks.policyGateValid = policyRes.passed;
  checks.policyChecks = policyRes.checks;
  if (!policyRes.passed) {
    for (const c of policyRes.checks.filter((x) => !x.passed)) {
      errors.push(`Policy gate failed [${c.rule}]: ${c.detail}`);
    }
  }

  const memoDigest = await sha256Hex(canonicalJson(bundle.encryptedMemo));
  const memoDigestMatch = memoDigest === bundle.intentHeader.encryptedMemoDigest;
  checks.encryptedMemoBindingValid = memoDigestMatch;
  if (!memoDigestMatch) {
    errors.push('Encrypted memo digest does not match signed intentHeader');
  }

  const mixnetRootMatch = bundle.mixnetRoute?.sphinxPacketRoot === bundle.intentHeader.sphinxPacketRoot;
  checks.sphinxRootMatch = mixnetRootMatch;
  if (!mixnetRootMatch) {
    errors.push('Nym Sphinx packet root does not match signed intentHeader');
  }

  const mixAudit = auditMixnetMetadataLeakage(bundle.mixnetRoute, [
    bundle.eip191Auth.signerAddress,
    w.merchantAddress,
    w.amountMinorUnits,
  ]);
  checks.mixnetLeakAuditValid = mixAudit.passed;
  if (!mixAudit.passed) {
    errors.push(...mixAudit.leaks);
  }

  return {
    valid: errors.length === 0,
    errors,
    checks,
    recoveredSigner: sigResult.recoveredAddress,
  };
}

export {
  buildAllowlistMerkleTree,
  createPedersenCommitment,
  decryptMemoEnvelope,
  deriveKeypair,
  ecrecoverAddress,
  encryptMemoEnvelope,
  generateAllowlistProof,
  keccak256Hex,
  sha256Hex,
  signEip191,
  toChecksumAddress,
  verifyAllowlistProof,
  verifyEip191Signature,
  verifyPedersenBalanceConservation,
  verifyPedersenCommitment,
};
