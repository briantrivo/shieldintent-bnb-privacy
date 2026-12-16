/**
 * ShieldIntent AI — Node Engine Entry Point
 */

export * from '../docs/lib/crypto-core.js';
export * from '../docs/lib/privacy-engine.js';
export * from './bsc.js';

import { composeConfidentialIntent, verifyConfidentialIntentBundle } from '../docs/lib/privacy-engine.js';
import { getBscTestnetBalance, getBscTestnetStatus, serializeBscAnchorTxPayload } from './bsc.js';

/**
 * Full end-to-end execution: compose + verify + optional live BSC Testnet RPC check.
 */
export async function runShieldIntentPipeline(input = {}, options = {}) {
  const bundle = await composeConfidentialIntent(input);
  const verification = await verifyConfidentialIntentBundle(bundle, {
    nowSec: input.nowSec,
  });
  const bscAnchorTx = serializeBscAnchorTxPayload(bundle);

  let bscLiveStatus = null;
  let payerLiveBalance = null;
  if (options.queryBscRpc !== false) {
    try {
      bscLiveStatus = await getBscTestnetStatus(options.fetchImpl);
      if (input.checkBalanceAddress) {
        payerLiveBalance = await getBscTestnetBalance(input.checkBalanceAddress, options.fetchImpl);
      }
    } catch (err) {
      bscLiveStatus = { connected: false, error: err.message };
    }
  }

  return {
    bundle,
    verification,
    bscAnchorTx,
    bscLiveStatus,
    payerLiveBalance,
  };
}
