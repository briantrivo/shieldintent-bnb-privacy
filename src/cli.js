#!/usr/bin/env node
/**
 * ShieldIntent AI — CLI
 * Commands:
 *   demo                   Run end-to-end confidential intent compose + verify + live BSC RPC check
 *   bsc-status             Query live BNB Smart Chain Testnet (chainId 97) RPC status
 *   balance <0xAddress>    Query real BSC Testnet tBNB balance & nonce
 *   compose [--out file]   Compose a confidential intent JSON bundle
 *   verify <file.json>     Independently verify a ShieldIntent proof bundle
 *   serve [--port 8787]    Start local REST API + Live Console server
 */

import fs from 'node:fs/promises';
import {
  composeConfidentialIntent,
  verifyConfidentialIntentBundle,
  decryptMemoEnvelope,
} from '../docs/lib/privacy-engine.js';
import {
  getBscTestnetBalance,
  getBscTestnetStatus,
  serializeBscAnchorTxPayload,
} from './bsc.js';
import { createShieldIntentServer } from './server.js';

function parseArgs(argv) {
  const args = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      args.push(a);
    }
  }
  return { args, flags };
}

async function main() {
  const { args, flags } = parseArgs(process.argv.slice(2));
  const cmd = args[0] || 'demo';

  if (cmd === 'bsc-status') {
    const status = await getBscTestnetStatus();
    console.log(JSON.stringify(status, null, 2));
    return;
  }

  if (cmd === 'balance') {
    const addr = args[1];
    if (!addr) {
      console.error('Usage: node src/cli.js balance <0xAddress>');
      process.exit(1);
    }
    const bal = await getBscTestnetBalance(addr);
    console.log(JSON.stringify(bal, null, 2));
    return;
  }

  if (cmd === 'compose') {
    const bundle = await composeConfidentialIntent({
      agentId: flags.agent || 'ohana-procurement-agent-v1',
      amountMinorUnits: flags.amount || '25000000',
      maxSpendCapMinorUnits: flags.cap || '100000000',
      treasuryBudgetMinorUnits: flags.budget || '500000000',
      merchantAddress: flags.merchant,
      memoText: flags.memo,
      includeSolverDemoKey: Boolean(flags['include-solver-key']),
    });
    if (flags.out) {
      await fs.writeFile(flags.out, JSON.stringify(bundle, null, 2), 'utf8');
      console.log(`Saved ShieldIntent bundle to ${flags.out}`);
    } else {
      console.log(JSON.stringify(bundle, null, 2));
    }
    return;
  }

  if (cmd === 'verify') {
    const file = args[1];
    if (!file) {
      console.error('Usage: node src/cli.js verify <bundle.json>');
      process.exit(1);
    }
    const raw = JSON.parse(await fs.readFile(file, 'utf8'));
    const bundle = raw.bundle || raw;
    const result = await verifyConfidentialIntentBundle(bundle);
    console.log(JSON.stringify(result, null, 2));
    if (!result.valid) process.exit(2);
    return;
  }

  if (cmd === 'serve') {
    const port = Number(flags.port || process.env.PORT || 8787);
    const server = createShieldIntentServer();
    server.listen(port, '127.0.0.1', () => {
      console.log(`ShieldIntent AI Console & API running at http://127.0.0.1:${port}`);
    });
    return;
  }

  // Default: demo
  console.log('=== ShieldIntent AI — Confidential AI Agent Checkout Demo ===');
  const bundle = await composeConfidentialIntent({
    agentId: 'ohana-treasury-agent-01',
    amountMinorUnits: '25000000',
    maxSpendCapMinorUnits: '100000000',
    treasuryBudgetMinorUnits: '500000000',
    memoText: 'Autonomous GPU compute invoice #2026-12 — Confidential Supplier Settlement',
    includeSolverDemoKey: true,
  });

  const verify = await verifyConfidentialIntentBundle(bundle);
  const bscAnchorTx = serializeBscAnchorTxPayload(bundle);

  let decryptedMemo = null;
  if (bundle.solverKeyHint?.ephemeralDemoSolverPrivKeyHex) {
    decryptedMemo = await decryptMemoEnvelope(
      bundle.encryptedMemo,
      bundle.solverKeyHint.ephemeralDemoSolverPrivKeyHex,
      `${bundle.intentHeader.intentId}|${bundle.intentHeader.commitRevealHash}`
    );
  }

  let bscLive = null;
  try {
    bscLive = await getBscTestnetStatus();
  } catch (err) {
    bscLive = { connected: false, error: err.message };
  }

  console.log(
    JSON.stringify(
      {
        intentId: bundle.intentHeader.intentId,
        eip191Signer: bundle.eip191Auth.signerAddress,
        recoveredSigner: verify.recoveredSigner,
        pedersenSpendCommitment: bundle.commitments.pedersenSpend.commitment,
        commitRevealHash: bundle.commitments.commitRevealHash,
        policyGatePassed: bundle.policyProof.evaluation.passed,
        mixnetMode: bundle.mixnetRoute.transportMode,
        mixnetTotalLatencyMs: bundle.mixnetRoute.totalMixLatencyMs,
        mixnetZeroLeakAudit: bundle.mixnetAudit.passed,
        decryptedMemoVerified: decryptedMemo?.invoiceId ? true : false,
        verificationValid: verify.valid,
        bscAnchorCalldataPreview: bscAnchorTx.data.slice(0, 42) + '...',
        bscTestnetLive: bscLive,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error('CLI Error:', err.message);
  process.exit(1);
});
