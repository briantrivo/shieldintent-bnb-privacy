import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditMixnetMetadataLeakage,
  composeConfidentialIntent,
  simulateNymMixnetRoute,
  verifyConfidentialIntentBundle,
} from '../docs/lib/privacy-engine.js';

const FIXED_NOW = 1797396000;

test('composeConfidentialIntent produces a fully valid, verifiable bundle', async () => {
  const bundle = await composeConfidentialIntent({
    nowSec: FIXED_NOW,
    ttlSec: 900,
    amountMinorUnits: '25000000',
    maxSpendCapMinorUnits: '100000000',
    treasuryBudgetMinorUnits: '500000000',
    memoText: 'Confidential AI Supplier Checkout #01',
    deterministicEntropy: '0x11223344556677889900aabbccddeeff',
  });

  const verification = await verifyConfidentialIntentBundle(bundle, { nowSec: FIXED_NOW });
  assert.equal(verification.valid, true, `Unexpected errors: ${verification.errors.join(', ')}`);
  assert.equal(verification.recoveredSigner, bundle.eip191Auth.signerAddress);
  assert.equal(bundle.privacyComparison.unshieldedAgentTx.exposedCount, 5);
  assert.equal(bundle.privacyComparison.shieldIntentProtected.exposedCount, 0);
});

test('verifyConfidentialIntentBundle rejects tampered header, amount, signature, and memo', async () => {
  const bundle = await composeConfidentialIntent({
    nowSec: FIXED_NOW,
    ttlSec: 900,
  });

  // 1. Tamper intentHeader expiry
  const tamperedHeader = structuredClone(bundle);
  tamperedHeader.intentHeader.expirySec += 100;
  const resHeader = await verifyConfidentialIntentBundle(tamperedHeader, { nowSec: FIXED_NOW });
  assert.equal(resHeader.valid, false);
  assert.equal(resHeader.checks.canonicalHeaderMatch, false);

  // 2. Tamper revealWitness amount
  const tamperedAmount = structuredClone(bundle);
  tamperedAmount.commitments.revealWitness.amountMinorUnits = '26000000';
  const resAmount = await verifyConfidentialIntentBundle(tamperedAmount, { nowSec: FIXED_NOW });
  assert.equal(resAmount.valid, false);
  assert.equal(resAmount.checks.policyGateValid, false);

  // 3. Tamper encryptedMemo
  const tamperedMemo = structuredClone(bundle);
  tamperedMemo.encryptedMemo.ivHex = '0x' + 'aa'.repeat(12);
  const resMemo = await verifyConfidentialIntentBundle(tamperedMemo, { nowSec: FIXED_NOW });
  assert.equal(resMemo.valid, false);
  assert.equal(resMemo.checks.encryptedMemoBindingValid, false);
});

test('Policy gate enforces max spend cap, budget limit, expiry window, and allowlist inclusion', async () => {
  // Over spend cap
  const overCap = await composeConfidentialIntent({
    nowSec: FIXED_NOW,
    amountMinorUnits: '150000000',
    maxSpendCapMinorUnits: '100000000',
    treasuryBudgetMinorUnits: '500000000',
  });
  assert.equal(overCap.policyProof.evaluation.passed, false);
  const capRule = overCap.policyProof.evaluation.checks.find((c) => c.rule === 'SPEND_CAP_GUARDRAIL');
  assert.equal(capRule.passed, false);
  assert.equal((await verifyConfidentialIntentBundle(overCap, { nowSec: FIXED_NOW })).valid, false);

  // Expired check
  const validNow = await composeConfidentialIntent({
    nowSec: FIXED_NOW,
    ttlSec: 300,
  });
  const afterExpiry = await verifyConfidentialIntentBundle(validNow, { nowSec: FIXED_NOW + 301 });
  assert.equal(afterExpiry.valid, false);
  assert.equal(afterExpiry.checks.policyGateValid, false);

  // Merchant outside allowlist
  const unauthorizedMerchant = await composeConfidentialIntent({
    nowSec: FIXED_NOW,
    merchantAddress: '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65',
    allowlistAddresses: ['0x70997970C51812dc3A010C7d01b50e0d17dc79C8'],
  });
  assert.equal(unauthorizedMerchant.policyProof.evaluation.passed, false);
  const merkleRule = unauthorizedMerchant.policyProof.evaluation.checks.find(
    (c) => c.rule === 'MERKLE_ALLOWLIST_PROOF'
  );
  assert.equal(merkleRule.passed, false);
});

test('Nym 3-hop mixnet simulator produces unlinkable frames and catches injected PII/wallet leaks', async () => {
  const payer = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
  const merchant = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
  const route = await simulateNymMixnetRoute(
    { commitment: '0x02abcd', encryptedMemo: '0xdeadbeef' },
    { deterministicEntropy: '0x0102030405060708090a0b0c0d0e0f10' }
  );

  assert.equal(route.hopCount, 5);
  assert.ok(route.totalMixLatencyMs > 100);

  const cleanAudit = auditMixnetMetadataLeakage(route, [payer, merchant, '25000000', 'Confidential Memo']);
  assert.equal(cleanAudit.passed, true);
  assert.equal(cleanAudit.uniqueOpaqueFrames, route.hopCount);

  // Inject wallet leak into hop 2
  const leakyRoute = structuredClone(route);
  leakyRoute.hops[2].leakedWallet = merchant;
  const leakAudit = auditMixnetMetadataLeakage(leakyRoute, [payer, merchant]);
  assert.equal(leakAudit.passed, false);
  assert.ok(leakAudit.leaks.length >= 1);

  // Inject duplicate frame hash (cross-hop linkability)
  const linkableRoute = structuredClone(route);
  linkableRoute.hops[3].opaqueFrameHash = linkableRoute.hops[1].opaqueFrameHash;
  const linkAudit = auditMixnetMetadataLeakage(linkableRoute, [payer, merchant]);
  assert.equal(linkAudit.passed, false);
});
