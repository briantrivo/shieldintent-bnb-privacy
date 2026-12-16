import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAllowlistMerkleTree,
  createPedersenCommitment,
  decryptMemoEnvelope,
  deriveKeypair,
  ecrecoverAddress,
  encryptMemoEnvelope,
  generateAllowlistProof,
  keccak256Hex,
  signEip191,
  verifyAllowlistProof,
  verifyEip191Signature,
  verifyPedersenBalanceConservation,
  verifyPedersenCommitment,
  SECP256K1_N,
  mod,
  bytesToBigInt,
  bigIntToBytes,
  bytesToHex,
  hexToBytes,
} from '../docs/lib/crypto-core.js';

test('keccak256Hex matches official Ethereum test vectors', () => {
  assert.equal(
    keccak256Hex(''),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
  );
  assert.equal(
    keccak256Hex('abc'),
    '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
  );
});

test('EIP-191 personal_sign & ecrecover recover exact signer address and reject tampering', () => {
  const kp = deriveKeypair();
  const message = 'ShieldIntent-v1|chainId=97|nonce=1001';
  const signed = signEip191(message, kp.privateKeyHex);

  const recovered = ecrecoverAddress(signed.digest, signed.signature);
  assert.equal(recovered, kp.address);

  const validRes = verifyEip191Signature(message, signed.signature, kp.address);
  assert.equal(validRes.valid, true);

  const tamperedRes = verifyEip191Signature(message + '|tampered', signed.signature, kp.address);
  assert.equal(tamperedRes.valid, false);
});

test('Pedersen commitments verify opening, reject wrong amount, and preserve ZK balance conservation', () => {
  const spend = createPedersenCommitment('25000000');
  const change = createPedersenCommitment('475000000');
  const rBudget = mod(
    bytesToBigInt(hexToBytes(spend.blindingHex)) + bytesToBigInt(hexToBytes(change.blindingHex)),
    SECP256K1_N
  );
  const budget = createPedersenCommitment(
    '500000000',
    bytesToHex(bigIntToBytes(rBudget, 32), true)
  );

  assert.equal(verifyPedersenCommitment(spend.commitment, '25000000', spend.blindingHex), true);
  assert.equal(verifyPedersenCommitment(spend.commitment, '25000001', spend.blindingHex), false);
  assert.equal(
    verifyPedersenBalanceConservation(budget.commitment, spend.commitment, change.commitment),
    true
  );

  // Tamper spend amount -> conservation must fail
  const fakeSpend = createPedersenCommitment('26000000');
  assert.equal(
    verifyPedersenBalanceConservation(budget.commitment, fakeSpend.commitment, change.commitment),
    false
  );
});

test('ECDH + AES-256-GCM confidential memo round-trips cleanly and rejects tampered ciphertext or AAD', async () => {
  const solver = deriveKeypair();
  const payload = {
    invoiceId: 'INV-9001',
    memoText: 'Confidential GPU compute payout',
    amountMinorUnits: '25000000',
  };
  const aad = 'intent-0x123|commit-0xabc';
  const envelope = await encryptMemoEnvelope(payload, solver.publicKeyCompressed, aad);

  const decrypted = await decryptMemoEnvelope(envelope, solver.privateKeyHex, aad);
  assert.deepEqual(decrypted, payload);

  await assert.rejects(() => decryptMemoEnvelope(envelope, solver.privateKeyHex, 'wrong-aad'));

  const corrupted = {
    ...envelope,
    ciphertextHex: envelope.ciphertextHex.slice(0, -2) + (envelope.ciphertextHex.endsWith('ff') ? '00' : 'ff'),
  };
  await assert.rejects(() => decryptMemoEnvelope(corrupted, solver.privateKeyHex, aad));
});

test('Merkle allowlist proof verifies authorized merchants and rejects unauthorized ones', async () => {
  const allowed = [
    '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
    '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
    '0x90F79bf6EB2c4f870365E785982E1f101E93b906',
  ];
  const outsider = '0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65';
  const tree = await buildAllowlistMerkleTree(allowed);

  const okProof = await generateAllowlistProof(tree, allowed[1]);
  assert.equal(okProof.included, true);
  assert.equal(await verifyAllowlistProof(okProof.leafHash, okProof.proof, tree.root), true);

  const badProof = await generateAllowlistProof(tree, outsider);
  assert.equal(badProof.included, false);
  assert.equal(await verifyAllowlistProof(badProof.leafHash, badProof.proof, tree.root), false);
});
