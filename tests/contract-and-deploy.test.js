import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { deriveKeypair, keccak256Hex } from '../docs/lib/crypto-core.js';
import { composeConfidentialIntent } from '../docs/lib/privacy-engine.js';
import { serializeBscAnchorTxPayload } from '../src/bsc.js';
import {
  buildSignedDeployTx,
  encodeRlp,
  loadOrCompileAnchorArtifact,
  validatePrivateKeyEnv,
} from '../scripts/deploy-bsc-testnet.mjs';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

test('ShieldIntentAnchor.sol exists and defines exact anchorConfidentialIntent signature, replay guard, and views', async () => {
  const solPath = path.join(ROOT_DIR, 'contracts', 'ShieldIntentAnchor.sol');
  const source = await fs.readFile(solPath, 'utf8');

  assert.ok(source.includes('SPDX-License-Identifier: MIT'));
  assert.ok(source.includes('pragma solidity ^0.8.24;'));
  assert.match(
    source,
    /function\s+anchorConfidentialIntent\s*\(\s*bytes32\s+intentId\s*,\s*bytes32\s+commitmentRoot\s*,\s*bytes32\s+encryptedMemoHash\s*\)/
  );
  assert.ok(source.includes('error IntentAlreadyAnchored(bytes32 intentId);'));
  assert.ok(source.includes('event IntentAnchored('));
  assert.match(source, /function\s+verifyAnchor\s*\(\s*bytes32\s+intentId\s*\)/);
  assert.match(source, /function\s+getAnchor\s*\(\s*bytes32\s+intentId\s*\)/);
});

test('Compiled ShieldIntentAnchor ABI selector matches src/bsc.js and docs/lib/privacy-engine.js 100%', async () => {
  const artifact = await loadOrCompileAnchorArtifact();
  const sig = 'anchorConfidentialIntent(bytes32,bytes32,bytes32)';
  const expectedSelector = keccak256Hex(sig).slice(0, 10);
  const compiledSelector = '0x' + artifact.methodIdentifiers[sig];

  assert.equal(compiledSelector, expectedSelector);
  assert.equal(compiledSelector, '0x169bcd7b');

  const abiFn = artifact.abi.find(
    (entry) => entry.type === 'function' && entry.name === 'anchorConfidentialIntent'
  );
  assert.ok(abiFn);
  assert.deepEqual(
    abiFn.inputs.map((i) => i.type),
    ['bytes32', 'bytes32', 'bytes32']
  );

  const bundle = await composeConfidentialIntent({
    amountMinorUnits: '25000000',
    deterministicEntropy: '0x0102030405060708090a0b0c0d0e0f10',
  });
  const tx = serializeBscAnchorTxPayload(bundle);
  assert.equal(bundle.bscTestnetAnchor.selector, compiledSelector);
  assert.equal(tx.data.slice(0, 10), compiledSelector);
  assert.ok(artifact.bytecode.startsWith('0x60'));
});

test('deploy-bsc-testnet.mjs enforces DEPLOYER_PRIVATE_KEY env guard and signs valid EIP-155 tx without hardcoded keys', async () => {
  // Missing / invalid key checks
  assert.equal(validatePrivateKeyEnv({}).ok, false);
  assert.equal(validatePrivateKeyEnv({ DEPLOYER_PRIVATE_KEY: '0x' + '00'.repeat(32) }).ok, false);
  assert.equal(validatePrivateKeyEnv({ DEPLOYER_PRIVATE_KEY: 'not-a-key' }).ok, false);

  // Ephemeral test key in-memory only
  const eph = deriveKeypair();
  assert.equal(validatePrivateKeyEnv({ DEPLOYER_PRIVATE_KEY: eph.privateKeyHex }).ok, true);

  // RLP & EIP-155 signed deployment tx check
  assert.deepEqual(Array.from(encodeRlp(new Uint8Array(0))), [0x80]);
  const artifact = await loadOrCompileAnchorArtifact();
  const signed = buildSignedDeployTx({
    privateKeyHex: eph.privateKeyHex,
    bytecodeHex: artifact.bytecode,
    nonce: 0,
    gasPriceWei: 100000000n,
    gasLimit: 500000n,
    chainId: 97,
  });
  assert.ok(signed.rawTxHex.startsWith('0xf9'));
  assert.equal(signed.txHash.length, 66);

  // Subprocess guard check when DEPLOYER_PRIVATE_KEY is unset
  const cleanEnv = { ...process.env };
  delete cleanEnv.DEPLOYER_PRIVATE_KEY;
  await assert.rejects(
    async () =>
      execFileAsync('node', ['scripts/deploy-bsc-testnet.mjs'], {
        cwd: ROOT_DIR,
        env: cleanEnv,
      }),
    (err) => {
      assert.equal(err.code, 1);
      assert.match(err.stderr, /Missing DEPLOYER_PRIVATE_KEY/);
      return true;
    }
  );
});
