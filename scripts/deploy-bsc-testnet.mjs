#!/usr/bin/env node
/**
 * ShieldIntent AI — BSC Testnet (chainId 97) Contract Deployment Script
 *
 * Security invariants:
 * - Zero hardcoded private keys. Reads ONLY `process.env.DEPLOYER_PRIVATE_KEY`.
 * - Never prints, logs, or persists the private key.
 * - Exits gracefully with faucet instructions if balance is 0 tBNB.
 *
 * Usage:
 *   DEPLOYER_PRIVATE_KEY=0x... node scripts/deploy-bsc-testnet.mjs [--compile]
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  bigIntToBytes,
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  deriveKeypair,
  hexToBytes,
  keccak256Bytes,
  keccak256Hex,
  signDigest,
} from '../docs/lib/crypto-core.js';
import {
  BSC_TESTNET_CHAIN_ID,
  BSC_TESTNET_RPCS,
  formatWeiToTbnb,
  getBscTestnetBalance,
  getBscTestnetStatus,
  jsonRpcCall,
  queryBscTestnetWithFallback,
} from '../src/bsc.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CONTRACT_PATH = path.join(ROOT_DIR, 'contracts', 'ShieldIntentAnchor.sol');
const ARTIFACT_PATH = path.join(ROOT_DIR, 'contracts', 'ShieldIntentAnchor.artifact.json');
const EXPECTED_ANCHOR_SELECTOR = keccak256Hex(
  'anchorConfidentialIntent(bytes32,bytes32,bytes32)'
).slice(0, 10);

export function validatePrivateKeyEnv(env = process.env) {
  const raw = env?.DEPLOYER_PRIVATE_KEY?.trim();
  if (!raw) {
    return {
      ok: false,
      reason: 'Missing DEPLOYER_PRIVATE_KEY environment variable.',
    };
  }
  const clean = raw.startsWith('0x') || raw.startsWith('0X') ? raw.slice(2) : raw;
  if (!/^[0-9a-fA-F]{64}$/.test(clean) || /^0+$/.test(clean)) {
    return {
      ok: false,
      reason: 'DEPLOYER_PRIVATE_KEY must be a non-zero 32-byte (64-hex-char) private key.',
    };
  }
  return {
    ok: true,
    privateKeyHex: '0x' + clean.toLowerCase(),
  };
}

// --- Minimal Pure-JS RLP Encoder for EIP-155 Raw Transactions ---

export function bigIntToMinBytes(value) {
  let v = BigInt(value);
  if (v < 0n) throw new Error('RLP integer cannot be negative');
  if (v === 0n) return new Uint8Array(0);
  const bytes = [];
  while (v > 0n) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
  }
  return new Uint8Array(bytes);
}

function stripLeadingZeros(bytes) {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  return bytes.slice(i);
}

function encodeLength(len, offset) {
  if (len < 56) {
    return new Uint8Array([len + offset]);
  }
  const lenBytes = bigIntToMinBytes(BigInt(len));
  return concatBytes(new Uint8Array([offset + 55 + lenBytes.length]), lenBytes);
}

export function encodeRlp(input) {
  if (input instanceof Uint8Array) {
    if (input.length === 1 && input[0] < 0x80) {
      return input;
    }
    return concatBytes(encodeLength(input.length, 0x80), input);
  }
  if (Array.isArray(input)) {
    const encodedItems = input.map((item) => encodeRlp(item));
    const payload = concatBytes(...encodedItems);
    return concatBytes(encodeLength(payload.length, 0xc0), payload);
  }
  throw new Error('RLP input must be Uint8Array or nested array of Uint8Array');
}

export function buildSignedDeployTx({
  privateKeyHex,
  bytecodeHex,
  nonce,
  gasPriceWei,
  gasLimit,
  chainId = BSC_TESTNET_CHAIN_ID,
}) {
  const bytecode = hexToBytes(bytecodeHex);
  const nonceBytes = bigIntToMinBytes(nonce);
  const gasPriceBytes = bigIntToMinBytes(gasPriceWei);
  const gasLimitBytes = bigIntToMinBytes(gasLimit);
  const toBytes = new Uint8Array(0); // contract creation
  const valueBytes = new Uint8Array(0); // 0 tBNB
  const chainIdBytes = bigIntToMinBytes(chainId);

  const unsignedRlp = encodeRlp([
    nonceBytes,
    gasPriceBytes,
    gasLimitBytes,
    toBytes,
    valueBytes,
    bytecode,
    chainIdBytes,
    new Uint8Array(0),
    new Uint8Array(0),
  ]);

  const txDigest = bytesToHex(keccak256Bytes(unsignedRlp), true);
  const sig = signDigest(txDigest, privateKeyHex);
  const recId = sig.v - 27;
  const eip155V = BigInt(chainId) * 2n + 35n + BigInt(recId);

  const signedRlp = encodeRlp([
    nonceBytes,
    gasPriceBytes,
    gasLimitBytes,
    toBytes,
    valueBytes,
    bytecode,
    bigIntToMinBytes(eip155V),
    stripLeadingZeros(hexToBytes(sig.r)),
    stripLeadingZeros(hexToBytes(sig.s)),
  ]);

  return {
    rawTxHex: bytesToHex(signedRlp, true),
    txHash: bytesToHex(keccak256Bytes(signedRlp), true),
  };
}

export async function loadOrCompileAnchorArtifact({ forceCompile = false } = {}) {
  if (!forceCompile) {
    try {
      const raw = await fs.readFile(ARTIFACT_PATH, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed?.bytecode && parsed?.methodIdentifiers) {
        return parsed;
      }
    } catch {
      // Fall through to live compilation
    }
  }

  const source = await fs.readFile(CONTRACT_PATH, 'utf8');
  const stdInput = JSON.stringify({
    language: 'Solidity',
    sources: {
      'contracts/ShieldIntentAnchor.sol': { content: source },
    },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'paris',
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object', 'evm.methodIdentifiers'],
        },
      },
    },
  });

  const stdout = execSync('npx --yes solc@0.8.28 --standard-json', {
    input: stdInput,
    encoding: 'utf8',
    cwd: ROOT_DIR,
  });
  const jsonStart = stdout.indexOf('{');
  if (jsonStart === -1) {
    throw new Error('solc compiler produced no JSON output');
  }
  const output = JSON.parse(stdout.slice(jsonStart));
  const errors = (output.errors || []).filter((e) => e.severity === 'error');
  if (errors.length > 0) {
    throw new Error(`Solidity compilation failed: ${errors.map((e) => e.formattedMessage).join('\n')}`);
  }
  const compiled = output.contracts['contracts/ShieldIntentAnchor.sol'].ShieldIntentAnchor;
  return {
    contractName: 'ShieldIntentAnchor',
    compiler: 'solc@0.8.28 (paris, optimizer=200)',
    abi: compiled.abi,
    methodIdentifiers: compiled.evm.methodIdentifiers,
    bytecode: '0x' + compiled.evm.bytecode.object,
  };
}

async function waitForReceipt(txHash, rpcUrl) {
  for (let i = 0; i < 30; i++) {
    const receipt = await jsonRpcCall(rpcUrl, 'eth_getTransactionReceipt', [txHash]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 1500));
  }
  return null;
}

export async function runDeploy(argv = process.argv.slice(2), env = process.env) {
  const keyCheck = validatePrivateKeyEnv(env);
  if (!keyCheck.ok) {
    console.error(`[ShieldIntent Deploy] ${keyCheck.reason}`);
    console.error('Set DEPLOYER_PRIVATE_KEY in your shell environment (never commit keys):');
    console.error('  PowerShell: $env:DEPLOYER_PRIVATE_KEY="0x<your-testnet-key>"; node scripts/deploy-bsc-testnet.mjs');
    console.error('  Bash:       DEPLOYER_PRIVATE_KEY=0x<your-testnet-key> node scripts/deploy-bsc-testnet.mjs');
    process.exitCode = 1;
    return { deployed: false, reason: 'missing_private_key' };
  }

  const forceCompile = argv.includes('--compile');
  const deployer = deriveKeypair(keyCheck.privateKeyHex);
  console.log(`=== ShieldIntentAnchor — BSC Testnet (chainId ${BSC_TESTNET_CHAIN_ID}) Deploy ===`);
  console.log(`Deployer Address : ${deployer.address}`);

  const artifact = await loadOrCompileAnchorArtifact({ forceCompile });
  const compiledSelector =
    '0x' + artifact.methodIdentifiers['anchorConfidentialIntent(bytes32,bytes32,bytes32)'];
  if (compiledSelector.toLowerCase() !== EXPECTED_ANCHOR_SELECTOR.toLowerCase()) {
    throw new Error(
      `ABI selector mismatch: compiled ${compiledSelector} vs expected ${EXPECTED_ANCHOR_SELECTOR}`
    );
  }
  console.log(`Contract         : ${artifact.contractName} (${artifact.bytecode.length / 2 - 1} bytes)`);
  console.log(`Selector Parity  : ${compiledSelector} (matches src/bsc.js & docs/lib/privacy-engine.js)`);

  const status = await getBscTestnetStatus(globalThis.fetch, BSC_TESTNET_RPCS);
  const balance = await getBscTestnetBalance(deployer.address, globalThis.fetch, [status.rpcUrl]);
  console.log(`RPC Endpoint     : ${status.rpcUrl} (block #${status.blockNumber}, gas ${status.gasPriceGwei} Gwei)`);
  console.log(`Live Balance     : ${balance.balanceTbnb} tBNB (nonce ${balance.nonce})`);

  const balanceWei = BigInt(balance.balanceWei);
  if (balanceWei === 0n) {
    console.log('');
    console.log('[Graceful Exit] Deployer balance is 0.000000 tBNB on BNB Smart Chain Testnet (chainId 97).');
    console.log('To broadcast ShieldIntentAnchor, fund this testnet address via the official BNB Chain Testnet Faucet:');
    console.log('  https://www.bnbchain.org/en/testnet-faucet');
    console.log(`  Address to fund: ${deployer.address}`);
    return { deployed: false, reason: 'zero_tbnb_balance', address: deployer.address, balanceTbnb: balance.balanceTbnb };
  }

  const { rpcUrl, value: txParams } = await queryBscTestnetWithFallback(async (url) => {
    const estHex = await jsonRpcCall(url, 'eth_estimateGas', [
      { from: deployer.address, data: artifact.bytecode },
    ]);
    const estimatedGas = BigInt(estHex);
    const gasLimit = (estimatedGas * 120n) / 100n;
    const gasPriceWei = BigInt(status.gasPriceWei);
    return { estimatedGas, gasLimit, gasPriceWei };
  }, [status.rpcUrl, ...BSC_TESTNET_RPCS]);

  const maxFeeWei = txParams.gasLimit * txParams.gasPriceWei;
  if (balanceWei < maxFeeWei) {
    console.log('');
    console.log(
      `[Graceful Exit] Insufficient tBNB for deployment gas. Have ${balance.balanceTbnb} tBNB, need ~${formatWeiToTbnb(maxFeeWei)} tBNB.`
    );
    console.log('Fund via BNB Chain Testnet Faucet: https://www.bnbchain.org/en/testnet-faucet');
    return { deployed: false, reason: 'insufficient_tbnb_for_gas', address: deployer.address };
  }

  const signed = buildSignedDeployTx({
    privateKeyHex: keyCheck.privateKeyHex,
    bytecodeHex: artifact.bytecode,
    nonce: balance.nonce,
    gasPriceWei: txParams.gasPriceWei,
    gasLimit: txParams.gasLimit,
    chainId: BSC_TESTNET_CHAIN_ID,
  });

  console.log(`Broadcasting signed tx ${signed.txHash} ...`);
  const sentHash = await jsonRpcCall(rpcUrl, 'eth_sendRawTransaction', [signed.rawTxHex]);
  console.log(`Tx Hash          : ${sentHash}`);
  console.log(`BscScan Testnet  : https://testnet.bscscan.com/tx/${sentHash}`);

  const receipt = await waitForReceipt(sentHash, rpcUrl);
  if (receipt?.contractAddress) {
    console.log(`Contract Address : ${receipt.contractAddress}`);
    console.log(`Verify on BscScan: https://testnet.bscscan.com/address/${receipt.contractAddress}`);
  } else {
    console.log('Transaction submitted; receipt pending confirmation on BscScan Testnet.');
  }

  return {
    deployed: true,
    txHash: sentHash,
    contractAddress: receipt?.contractAddress || null,
    bscScanTxUrl: `https://testnet.bscscan.com/tx/${sentHash}`,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runDeploy().catch((err) => {
    console.error('[ShieldIntent Deploy] Error:', err.message);
    process.exit(1);
  });
}
