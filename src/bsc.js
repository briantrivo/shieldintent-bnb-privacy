/**
 * ShieldIntent AI — BNB Smart Chain Testnet (chainId 97) RPC Adapter
 * Zero hardcoded secrets, zero fake balances.
 */

import { isValidAddress, toChecksumAddress } from '../docs/lib/crypto-core.js';

export const BSC_TESTNET_CHAIN_ID = 97;
export const BSC_TESTNET_RPCS = [
  'https://data-seed-prebsc-1-s1.binance.org:8545/',
  'https://data-seed-prebsc-2-s1.binance.org:8545/',
  'https://bsc-testnet-rpc.publicnode.com',
];

export function formatWeiToTbnb(weiBigInt) {
  const wei = BigInt(weiBigInt);
  const whole = wei / 1000000000000000000n;
  const frac = (wei % 1000000000000000000n).toString().padStart(18, '0').slice(0, 6);
  return `${whole}.${frac}`;
}

export async function jsonRpcCall(rpcUrl, method, params = [], fetchImpl = globalThis.fetch) {
  const res = await fetchImpl(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`RPC HTTP ${res.status} from ${rpcUrl}`);
  }
  const data = await res.json();
  if (data.error) {
    throw new Error(`RPC error ${data.error.code}: ${data.error.message}`);
  }
  return data.result;
}

export async function queryBscTestnetWithFallback(fn, rpcUrls = BSC_TESTNET_RPCS) {
  let lastErr = null;
  for (const url of rpcUrls) {
    try {
      const value = await fn(url);
      return { rpcUrl: url, value };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('All BSC Testnet RPC endpoints failed');
}

export async function getBscTestnetStatus(fetchImpl = globalThis.fetch, rpcUrls = BSC_TESTNET_RPCS) {
  const { rpcUrl, value } = await queryBscTestnetWithFallback(async (url) => {
    const [chainIdHex, blockHex, gasPriceHex] = await Promise.all([
      jsonRpcCall(url, 'eth_chainId', [], fetchImpl),
      jsonRpcCall(url, 'eth_blockNumber', [], fetchImpl),
      jsonRpcCall(url, 'eth_gasPrice', [], fetchImpl),
    ]);
    const chainId = Number.parseInt(chainIdHex, 16);
    if (chainId !== BSC_TESTNET_CHAIN_ID) {
      throw new Error(`Unexpected chainId ${chainId}, expected ${BSC_TESTNET_CHAIN_ID}`);
    }
    return {
      chainId,
      chainIdHex,
      blockNumber: Number.parseInt(blockHex, 16),
      blockHex,
      gasPriceWei: BigInt(gasPriceHex).toString(),
      gasPriceGwei: (Number(BigInt(gasPriceHex)) / 1e9).toFixed(3),
    };
  }, rpcUrls);

  return {
    connected: true,
    network: 'BNB Smart Chain Testnet',
    rpcUrl,
    ...value,
    checkedAtIso: new Date().toISOString(),
  };
}

export async function getBscTestnetBalance(address, fetchImpl = globalThis.fetch, rpcUrls = BSC_TESTNET_RPCS) {
  if (!isValidAddress(address)) {
    throw new Error(`Invalid EVM address: ${address}`);
  }
  const checksum = toChecksumAddress(address);
  const { rpcUrl, value } = await queryBscTestnetWithFallback(async (url) => {
    const [balanceHex, nonceHex, blockHex] = await Promise.all([
      jsonRpcCall(url, 'eth_getBalance', [checksum, 'latest'], fetchImpl),
      jsonRpcCall(url, 'eth_getTransactionCount', [checksum, 'latest'], fetchImpl),
      jsonRpcCall(url, 'eth_blockNumber', [], fetchImpl),
    ]);
    const balanceWei = BigInt(balanceHex);
    return {
      address: checksum,
      balanceWei: balanceWei.toString(),
      balanceTbnb: formatWeiToTbnb(balanceWei),
      nonce: Number.parseInt(nonceHex, 16),
      atBlock: Number.parseInt(blockHex, 16),
    };
  }, rpcUrls);

  return {
    chainId: BSC_TESTNET_CHAIN_ID,
    network: 'BNB Smart Chain Testnet',
    rpcUrl,
    ...value,
    checkedAtIso: new Date().toISOString(),
  };
}

/**
 * Serializes deterministic ABI calldata for anchoring a confidential intent digest
 * on BNB Smart Chain Testnet:
 *   anchorConfidentialIntent(bytes32 intentId, bytes32 commitRevealHash, bytes32 sphinxRoot)
 */
export function serializeBscAnchorTxPayload(bundle) {
  if (!bundle?.bscTestnetAnchor || !bundle?.eip191Auth) {
    throw new Error('Bundle missing bscTestnetAnchor or eip191Auth');
  }
  const a = bundle.bscTestnetAnchor;
  const strip0x = (h) => h.replace(/^0x/, '').padStart(64, '0').slice(0, 64);
  const calldata =
    a.selector +
    strip0x(a.intentIdBytes32) +
    strip0x(a.commitRevealBytes32) +
    strip0x(a.sphinxRootBytes32);

  return {
    chainId: BSC_TESTNET_CHAIN_ID,
    from: bundle.eip191Auth.signerAddress,
    // Standard burn/registry-preview target for deterministic serialization when no deployed registry address is supplied
    to: bundle.bscTestnetAnchor.registryAddress || '0x000000000000000000000000000000000000dEaD',
    value: '0x0',
    data: calldata,
    eip191Digest: bundle.eip191Auth.digest,
    eip191Signature: bundle.eip191Auth.signature,
  };
}
