import test from 'node:test';
import assert from 'node:assert/strict';
import {
  composeConfidentialIntent,
} from '../docs/lib/privacy-engine.js';
import {
  BSC_TESTNET_CHAIN_ID,
  formatWeiToTbnb,
  getBscTestnetBalance,
  getBscTestnetStatus,
  serializeBscAnchorTxPayload,
} from '../src/bsc.js';
import { createShieldIntentServer } from '../src/server.js';

test('serializeBscAnchorTxPayload produces deterministic chainId 97 ABI calldata', async () => {
  const bundle = await composeConfidentialIntent({
    amountMinorUnits: '25000000',
    deterministicEntropy: '0x0102030405060708090a0b0c0d0e0f10',
  });
  const tx = serializeBscAnchorTxPayload(bundle);

  assert.equal(tx.chainId, BSC_TESTNET_CHAIN_ID);
  assert.equal(tx.from, bundle.eip191Auth.signerAddress);
  assert.equal(tx.value, '0x0');
  // 4-byte selector (10 chars with 0x) + 3 * 32-byte words (192 hex chars) = 202 chars
  assert.equal(tx.data.length, 202);
  assert.equal(tx.eip191Signature, bundle.eip191Auth.signature);
});

test('getBscTestnetStatus and getBscTestnetBalance parse JSON-RPC cleanly via mocked fetch', async () => {
  const mockFetch = async (_url, init) => {
    const req = JSON.parse(init.body);
    const results = {
      eth_chainId: '0x61',
      eth_blockNumber: '0x8ddb001',
      eth_gasPrice: '0x5f5e100',
      eth_getBalance: '0xde0b6b3a7640000', // 1 tBNB
      eth_getTransactionCount: '0x4',
    };
    return {
      ok: true,
      json: async () => ({ jsonrpc: '2.0', id: req.id, result: results[req.method] }),
    };
  };

  const status = await getBscTestnetStatus(mockFetch, ['https://mock-rpc.local']);
  assert.equal(status.connected, true);
  assert.equal(status.chainId, 97);
  assert.equal(status.gasPriceGwei, '0.100');

  const bal = await getBscTestnetBalance(
    '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
    mockFetch,
    ['https://mock-rpc.local']
  );
  assert.equal(bal.balanceTbnb, '1.000000');
  assert.equal(bal.nonce, 4);
  assert.equal(formatWeiToTbnb(1500000000000000000n), '1.500000');
});

test('Live BSC Testnet RPC responds with chainId 97 and active blockNumber', async () => {
  const status = await getBscTestnetStatus();
  assert.equal(status.connected, true);
  assert.equal(status.chainId, 97);
  assert.ok(status.blockNumber > 1000000);
});

test('Local REST API server handles health, static docs, compose, and tamper-rejected verify', async () => {
  const server = createShieldIntentServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.chainId, 97);

    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(html.includes('ShieldIntent AI'));

    const composeRes = await fetch(`${baseUrl}/api/intent/compose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agentId: 'test-http-agent',
        amountMinorUnits: '10000000',
        maxSpendCapMinorUnits: '50000000',
        treasuryBudgetMinorUnits: '200000000',
      }),
    });
    assert.equal(composeRes.status, 200);
    const composed = await composeRes.json();
    assert.equal(composed.verification.valid, true);
    assert.equal(composed.bscAnchorTx.chainId, 97);

    // Tamper and verify -> must return 422
    const tampered = structuredClone(composed.bundle);
    tampered.commitments.revealWitness.amountMinorUnits = '99999999';
    const verifyBadRes = await fetch(`${baseUrl}/api/intent/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(tampered),
    });
    assert.equal(verifyBadRes.status, 422);
    const verifyBad = await verifyBadRes.json();
    assert.equal(verifyBad.valid, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
