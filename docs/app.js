import {
  deriveKeypair,
  decryptMemoEnvelope,
} from './lib/crypto-core.js';
import {
  composeConfidentialIntent,
  verifyConfidentialIntentBundle,
} from './lib/privacy-engine.js';

const BSC_RPCS = [
  'https://data-seed-prebsc-1-s1.binance.org:8545/',
  'https://data-seed-prebsc-2-s1.binance.org:8545/',
  'https://bsc-testnet-rpc.publicnode.com',
];

let ephemeralAgent = deriveKeypair();
let currentBundle = null;

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function toMinorUnits(decimalStr) {
  const num = Number.parseFloat(decimalStr);
  if (!Number.isFinite(num) || num <= 0) return '0';
  return String(Math.round(num * 1_000_000));
}

async function rpcCall(url, method, params = []) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(data.error.message);
  return data.result;
}

async function refreshBscStatus() {
  const dot = el('rpcDot');
  const txt = el('rpcStatusText');
  dot.className = 'dot';
  txt.textContent = 'Querying BSC Testnet RPC...';

  for (const url of BSC_RPCS) {
    try {
      const [chainHex, blockHex, gasHex] = await Promise.all([
        rpcCall(url, 'eth_chainId'),
        rpcCall(url, 'eth_blockNumber'),
        rpcCall(url, 'eth_gasPrice'),
      ]);
      const chainId = Number.parseInt(chainHex, 16);
      const block = Number.parseInt(blockHex, 16);
      const gwei = (Number(BigInt(gasHex)) / 1e9).toFixed(3);
      dot.className = 'dot ok';
      txt.textContent = `Live RPC (${new URL(url).hostname})`;
      el('rpcChainId').textContent = `${chainId} (${chainHex})`;
      el('rpcBlock').textContent = block.toLocaleString();
      el('rpcGas').textContent = `${gwei} Gwei`;
      return;
    } catch {
      // try next fallback RPC
    }
  }
  dot.className = 'dot err';
  txt.textContent = 'BSC Testnet RPC unreachable from browser';
}

async function checkAddressBalance() {
  const addr = el('balanceCheckInput').value.trim();
  const box = el('balanceResult');
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) {
    box.style.display = 'flex';
    box.innerHTML = `<span style="color:#fca5a5;">Enter a valid 42-character 0x EVM address to query real BSC Testnet balance.</span>`;
    return;
  }
  box.style.display = 'flex';
  box.innerHTML = `<span>Fetching live balance for <code class="mono">${escapeHtml(addr)}</code>...</span>`;

  for (const url of BSC_RPCS) {
    try {
      const [balHex, nonceHex] = await Promise.all([
        rpcCall(url, 'eth_getBalance', [addr, 'latest']),
        rpcCall(url, 'eth_getTransactionCount', [addr, 'latest']),
      ]);
      const wei = BigInt(balHex);
      const whole = wei / 1000000000000000000n;
      const frac = (wei % 1000000000000000000n).toString().padStart(18, '0').slice(0, 6);
      const nonce = Number.parseInt(nonceHex, 16);
      box.innerHTML = `<span><strong>Real BSC Testnet Balance:</strong> <code class="mono">${escapeHtml(addr)}</code> = <strong>${whole}.${frac} tBNB</strong> (nonce ${nonce}, RPC ${escapeHtml(new URL(url).hostname)})</span>`;
      return;
    } catch {
      // try next RPC
    }
  }
  box.innerHTML = `<span style="color:#fca5a5;">Failed to query BSC Testnet RPC.</span>`;
}

function renderVerificationBanner(verification) {
  const banner = el('verifyBanner');
  const head = el('verifyHeadline');
  const sub = el('verifySub');
  const stage4Guard = el('stage4GuardStatus');
  if (verification.valid) {
    banner.className = 'status-banner pass';
    head.textContent = 'VERIFIED: All Cryptographic, Policy & Nym Mixnet Checks Passed';
    sub.textContent = `Recovered EIP-191 Signer: ${verification.recoveredSigner} · Pedersen Conservation OK · 0 Mixnet Leaks`;
    if (stage4Guard) {
      stage4Guard.className = 'status-banner pass';
      stage4Guard.innerHTML = `<div><strong>ANCHOR GUARD READY:</strong> All Policy Gate, Pedersen &amp; Mixnet checks passed — safe to anchor on <code>ShieldIntentAnchor.sol</code>.</div>`;
    }
  } else {
    banner.className = 'status-banner fail';
    head.textContent = `REJECTED (${verification.errors.length} violation${verification.errors.length === 1 ? '' : 's'})`;
    sub.textContent = verification.errors.join(' | ');
    if (stage4Guard) {
      stage4Guard.className = 'status-banner fail';
      stage4Guard.innerHTML = `<div><strong>ANCHOR BLOCKED (${verification.errors.length} violation${verification.errors.length === 1 ? '' : 's'}):</strong> ${escapeHtml(verification.errors.join(' | '))}</div>`;
    }
  }
}

function renderBundle(bundle, verification) {
  renderVerificationBanner(verification);

  // Side-by-side exposure
  const unshielded = bundle.privacyComparison.unshieldedAgentTx;
  const shielded = bundle.privacyComparison.shieldIntentProtected;
  el('unshieldedCount').textContent = `${unshielded.exposedCount} EXPOSED`;
  el('shieldedCount').textContent = `${shielded.exposedCount} EXPOSED`;

  el('unshieldedList').innerHTML = unshielded.exposedFields
    .map(
      (f) => `<div class="kv-item">
        <div class="k"><span>${escapeHtml(f.field)}</span><span style="color:#fca5a5;">${escapeHtml(f.risk)}</span></div>
        <div class="v">${escapeHtml(f.value)}</div>
      </div>`
    )
    .join('');

  el('shieldedList').innerHTML = shielded.protectedFields
    .map(
      (f) => `<div class="kv-item">
        <div class="k"><span>${escapeHtml(f.field)}</span><span style="color:#6ee7b7;">${escapeHtml(f.status)}</span></div>
        <div class="v">${escapeHtml(f.value)}</div>
      </div>`
    )
    .join('');

  // Stage 1 Commitments
  el('commitmentGrid').innerHTML = [
    ['Intent ID', bundle.intentHeader.intentId],
    ['Pedersen Spend Commitment (C_spend = v*G + r*H)', bundle.commitments.pedersenSpend.commitment],
    ['Pedersen Budget Commitment (C_budget)', bundle.commitments.pedersenBudget.commitment],
    ['Commit-Reveal SHA-256 Digest', bundle.commitments.commitRevealHash],
    ['AES-256-GCM Encrypted Memo Ciphertext', bundle.encryptedMemo.ciphertextHex],
  ]
    .map(
      ([k, v]) => `<div class="kv-item"><div class="k"><span>${escapeHtml(k)}</span></div><div class="v">${escapeHtml(v)}</div></div>`
    )
    .join('');
  el('decryptedMemoPreview').textContent = '';

  // Stage 2 Policy Gate
  const policyChecks = verification.checks?.policyChecks || bundle.policyProof.evaluation.checks;
  el('policyGrid').innerHTML = policyChecks
    .map(
      (c) => `<div class="policy-item ${c.passed ? 'ok' : 'bad'}">
        <div style="display:flex; justify-content:space-between; font-weight:700;">
          <span>${escapeHtml(c.rule)}</span>
          <span class="tag ${c.passed ? 'green' : 'red'}">${c.passed ? 'PASS' : 'FAIL'}</span>
        </div>
        <div style="color:var(--text-muted); margin-top:4px;">${escapeHtml(c.detail)}</div>
      </div>`
    )
    .join('');

  // Stage 3 Nym Mixnet
  const auditOk = verification.checks?.mixnetLeakAuditValid ?? bundle.mixnetAudit.passed;
  const tag = el('mixnetAuditTag');
  tag.className = `tag ${auditOk ? 'green' : 'red'}`;
  tag.textContent = auditOk ? '0 PII Leaks Verified' : 'LEAK DETECTED';

  el('mixnetSummary').textContent = `Transport: ${bundle.mixnetRoute.transportMode} · ${bundle.mixnetRoute.hopCount} hops · Total Mix Latency: ${bundle.mixnetRoute.totalMixLatencyMs} ms · Constant Padded Packet: ${bundle.mixnetRoute.paddedPacketBytes} bytes`;

  el('hopTrack').innerHTML = bundle.mixnetRoute.hops
    .map(
      (h) => `<div class="hop-card">
        <div class="hop-role">${escapeHtml(h.role)} (${escapeHtml(h.region)})</div>
        <div class="hop-node">${escapeHtml(h.nodeId)}</div>
        <div class="hop-meta">Delay: <strong>${h.delayMs} ms</strong> · Size: ${h.packetSizeBytes}B</div>
        <div class="hop-meta mono" title="${escapeHtml(h.opaqueFrameHash)}">Frame: ${escapeHtml(h.opaqueFrameHash.slice(0, 16))}...</div>
      </div>`
    )
    .join('');

  // Stage 4 BSC Testnet Anchor
  const a = bundle.bscTestnetAnchor;
  const strip0x = (h) => h.replace(/^0x/, '').padStart(64, '0').slice(0, 64);
  const calldata = a.selector + strip0x(a.intentIdBytes32) + strip0x(a.commitRevealBytes32) + strip0x(a.sphinxRootBytes32);
  el('bscAnchorGrid').innerHTML = [
    ['Solidity Smart Contract', 'contracts/ShieldIntentAnchor.sol · anchorConfidentialIntent(bytes32,bytes32,bytes32)'],
    ['ABI Function Selector', `${a.selector} (verified parity with ShieldIntentAnchor.sol)`],
    ['EIP-191 Signer Address', bundle.eip191Auth.signerAddress],
    ['EIP-191 Digest (keccak256)', bundle.eip191Auth.digest],
    ['EIP-191 Signature (r||s||v)', bundle.eip191Auth.signature],
    ['BSC Testnet Anchor Calldata (chainId 97)', calldata],
  ]
    .map(
      ([k, v]) => `<div class="kv-item"><div class="k"><span>${escapeHtml(k)}</span></div><div class="v">${escapeHtml(v)}</div></div>`
    )
    .join('');

  el('jsonInspector').value = JSON.stringify(bundle, null, 2);
}

async function runComposeFromForm() {
  const allowlist = el('allowlistInput')
    .value.split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

  const amountMinorUnits = toMinorUnits(el('amountDisplay').value);
  const maxSpendCapMinorUnits = toMinorUnits(el('maxCapDisplay').value);
  const treasuryBudgetMinorUnits = toMinorUnits(el('budgetDisplay').value);
  const ttlSec = Number.parseInt(el('ttlSec').value, 10) || 900;

  currentBundle = await composeConfidentialIntent({
    agentId: el('agentId').value.trim(),
    agentPrivateKeyHex: ephemeralAgent.privateKeyHex,
    payerAddress: ephemeralAgent.address,
    merchantAddress: el('merchantAddress').value.trim(),
    allowlistAddresses: allowlist,
    amountMinorUnits,
    maxSpendCapMinorUnits,
    treasuryBudgetMinorUnits,
    amountDisplay: Number(el('amountDisplay').value).toFixed(2),
    assetSymbol: 'tBNB-USD-INTENT',
    ttlSec,
    memoText: el('memoText').value.trim(),
    includeSolverDemoKey: true,
  });

  const verification = await verifyConfidentialIntentBundle(currentBundle);
  renderBundle(currentBundle, verification);
}

function applyPreset(name) {
  if (name === 'gpu') {
    el('agentId').value = 'ohana-procurement-agent-v1';
    el('amountDisplay').value = '25.00';
    el('maxCapDisplay').value = '100.00';
    el('budgetDisplay').value = '500.00';
    el('memoText').value = 'Autonomous AI GPU cluster compute settlement — Invoice #2026-12-A';
  } else if (name === 'payroll') {
    el('agentId').value = 'anomapay-treasury-payroll-agent';
    el('amountDisplay').value = '180.00';
    el('maxCapDisplay').value = '250.00';
    el('budgetDisplay').value = '1000.00';
    el('memoText').value = 'Private contributor monthly payout — Batch #12 (Zero Salary Leak)';
  } else if (name === 'overcap') {
    el('agentId').value = 'rogue-agent-test-09';
    el('amountDisplay').value = '150.00';
    el('maxCapDisplay').value = '100.00';
    el('budgetDisplay').value = '500.00';
    el('memoText').value = 'Attempted overspend beyond Policy Gate cap (expected REJECT)';
  }
  runComposeFromForm().catch((err) => alert(err.message));
}

function init() {
  el('payerAddress').value = ephemeralAgent.address;

  el('rotateKeyBtn').addEventListener('click', () => {
    ephemeralAgent = deriveKeypair();
    el('payerAddress').value = ephemeralAgent.address;
    runComposeFromForm().catch((err) => alert(err.message));
  });

  el('intentForm').addEventListener('submit', (e) => {
    e.preventDefault();
    runComposeFromForm().catch((err) => alert(err.message));
  });

  document.querySelectorAll('.preset-btn').forEach((btn) => {
    btn.addEventListener('click', () => applyPreset(btn.dataset.preset));
  });

  el('refreshRpcBtn').addEventListener('click', refreshBscStatus);
  el('checkBalanceBtn').addEventListener('click', checkAddressBalance);

  el('decryptMemoBtn').addEventListener('click', async () => {
    if (!currentBundle?.solverKeyHint?.ephemeralDemoSolverPrivKeyHex) {
      el('decryptedMemoPreview').textContent = 'Solver demo key unavailable for this bundle.';
      return;
    }
    try {
      const plain = await decryptMemoEnvelope(
        currentBundle.encryptedMemo,
        currentBundle.solverKeyHint.ephemeralDemoSolverPrivKeyHex,
        `${currentBundle.intentHeader.intentId}|${currentBundle.intentHeader.commitRevealHash}`
      );
      el('decryptedMemoPreview').textContent = `Decrypted -> ${JSON.stringify(plain)}`;
    } catch (err) {
      el('decryptedMemoPreview').textContent = `Decryption failed: ${err.message}`;
    }
  });

  el('tamperAmountBtn').addEventListener('click', async () => {
    if (!currentBundle) return;
    const tampered = structuredClone(currentBundle);
    tampered.commitments.revealWitness.amountMinorUnits = '999999999';
    const res = await verifyConfidentialIntentBundle(tampered);
    renderBundle(tampered, res);
  });

  el('tamperExpiryBtn').addEventListener('click', async () => {
    if (!currentBundle) return;
    const tampered = structuredClone(currentBundle);
    const futureCheckTime = tampered.intentHeader.expirySec + 3600;
    const res = await verifyConfidentialIntentBundle(tampered, { nowSec: futureCheckTime });
    renderBundle(tampered, res);
  });

  el('tamperMixnetBtn').addEventListener('click', async () => {
    if (!currentBundle) return;
    const tampered = structuredClone(currentBundle);
    tampered.mixnetRoute.hops[1].leakedRecipient = tampered.commitments.revealWitness.merchantAddress;
    const res = await verifyConfidentialIntentBundle(tampered);
    renderBundle(tampered, res);
  });

  el('resetVerifyBtn').addEventListener('click', async () => {
    if (!currentBundle) return;
    const res = await verifyConfidentialIntentBundle(currentBundle);
    renderBundle(currentBundle, res);
  });

  el('verifyRawJsonBtn').addEventListener('click', async () => {
    try {
      const parsed = JSON.parse(el('jsonInspector').value);
      const res = await verifyConfidentialIntentBundle(parsed);
      renderBundle(parsed, res);
    } catch (err) {
      renderVerificationBanner({ valid: false, errors: [`Invalid JSON: ${err.message}`] });
    }
  });

  el('exportJsonBtn').addEventListener('click', () => {
    if (!currentBundle) return;
    const blob = new Blob([JSON.stringify(currentBundle, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `shieldintent-${currentBundle.intentHeader.intentId.slice(0, 12)}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });

  el('copyJsonBtn').addEventListener('click', async () => {
    await navigator.clipboard.writeText(el('jsonInspector').value);
    el('copyJsonBtn').textContent = 'Copied!';
    setTimeout(() => {
      el('copyJsonBtn').textContent = 'Copy JSON';
    }, 1500);
  });

  refreshBscStatus();
  runComposeFromForm().catch((err) => {
    renderVerificationBanner({ valid: false, errors: [err.message] });
  });
}

init();
