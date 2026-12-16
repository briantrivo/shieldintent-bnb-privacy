/**
 * ShieldIntent AI — Zero-Dependency Isomorphic Cryptographic Core
 * Works identically in Node.js >=20 and modern browsers (GitHub Pages).
 *
 * Implements:
 * - Ethereum Keccak-256 (original 0x01 padding)
 * - EIP-191 personal_sign digest, secp256k1 ECDSA signing & ecrecover
 * - Additively homomorphic Pedersen Commitments over secp256k1 (C = v*G + r*H)
 * - Ephemeral secp256k1 ECDH + AES-256-GCM confidential memo envelopes
 * - Deterministic SHA-256 Commit-Reveal intent binding
 * - Privacy-preserving Merkle allowlist proofs
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

// --- Byte / Hex Utilities ---

export function utf8ToBytes(str) {
  return textEncoder.encode(String(str));
}

export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

export function bytesToHex(bytes, prefix = false) {
  let out = prefix ? '0x' : '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) {
      throw new Error('Invalid hex character');
    }
    out[i] = byte;
  }
  return out;
}

export function randomBytes(length) {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function bytesToBigInt(bytes) {
  let res = 0n;
  for (let i = 0; i < bytes.length; i++) {
    res = (res << 8n) + BigInt(bytes[i]);
  }
  return res;
}

export function bigIntToBytes(num, length = 32) {
  let v = num;
  if (v < 0n) throw new Error('Negative BigInt not allowed');
  const out = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error('BigInt overflows target byte length');
  return out;
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

// --- SHA-256 (WebCrypto) ---

export async function sha256Bytes(input) {
  const bytes = typeof input === 'string' ? utf8ToBytes(input) : input;
  const buf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256Bytes(input), true);
}

// --- Pure-JS Ethereum Keccak-256 (rate = 1088 bits = 136 bytes, padding = 0x01) ---

const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  if (n === 0) return x;
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF1600(state) {
  const bc = new Array(5);
  for (let round = 0; round < KECCAK_ROUNDS; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      bc[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const t = bc[(x + 4) % 5] ^ rotl64(bc[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) {
        state[y + x] ^= t;
      }
    }
    // Rho and Pi
    let t = state[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      const temp = state[j];
      state[j] = rotl64(t, KECCAK_ROT[i]);
      t = temp;
    }
    // Chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        bc[x] = state[y + x];
      }
      for (let x = 0; x < 5; x++) {
        state[y + x] ^= (~bc[(x + 1) % 5] & MASK64) & bc[(x + 2) % 5];
      }
    }
    // Iota
    state[0] ^= KECCAK_RC[round];
  }
}

export function keccak256Bytes(input) {
  const msg = typeof input === 'string' ? utf8ToBytes(input) : input;
  const rate = 136; // 1088 bits
  const paddedLen = Math.ceil((msg.length + 1) / rate) * rate;
  const padded = new Uint8Array(paddedLen);
  padded.set(msg);
  padded[msg.length] ^= 0x01;
  padded[paddedLen - 1] ^= 0x80;

  const state = new Array(25).fill(0n);
  for (let off = 0; off < paddedLen; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[off + i * 8 + b]) << BigInt(b * 8);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256Bytes(input), true);
}

// --- secp256k1 Elliptic Curve Math ---

export const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;

export const G_POINT = Object.freeze({
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
});

export function mod(a, m = SECP256K1_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

export function modPow(base, exp, m = SECP256K1_P) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

export function modInv(a, m = SECP256K1_P) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  if (newR === 0n) throw new Error('Division by zero in modInv');
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Value is not invertible');
  return t < 0n ? t + m : t;
}

export function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (p1.y !== p2.y || p1.y === 0n) return null; // Point at infinity
    const lam = mod((3n * p1.x * p1.x) * modInv(2n * p1.y));
    const x3 = mod(lam * lam - 2n * p1.x);
    const y3 = mod(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x));
  const x3 = mod(lam * lam - p1.x - p2.x);
  const y3 = mod(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

export function pointNegate(p) {
  if (!p) return null;
  return { x: p.x, y: mod(-p.y) };
}

export function pointMul(k, point = G_POINT) {
  let scalar = mod(k, SECP256K1_N);
  if (scalar === 0n || !point) return null;
  let result = null;
  let addend = point;
  while (scalar > 0n) {
    if (scalar & 1n) {
      result = pointAdd(result, addend);
    }
    addend = pointAdd(addend, addend);
    scalar >>= 1n;
  }
  return result;
}

export function isOnCurve(point) {
  if (!point) return false;
  const { x, y } = point;
  if (x <= 0n || x >= SECP256K1_P || y <= 0n || y >= SECP256K1_P) return false;
  return mod(y * y) === mod(x * x * x + 7n);
}

export function encodePointCompressed(point) {
  if (!point) return '0x' + '00'.repeat(33);
  const prefix = (point.y & 1n) === 0n ? 0x02 : 0x03;
  return bytesToHex(concatBytes(new Uint8Array([prefix]), bigIntToBytes(point.x, 32)), true);
}

export function decodePointCompressed(hex) {
  const bytes = hexToBytes(hex);
  if (bytes.length !== 33) throw new Error('Expected 33-byte compressed secp256k1 point');
  const prefix = bytes[0];
  if (prefix === 0x00 && bytes.every((b) => b === 0)) return null;
  if (prefix !== 0x02 && prefix !== 0x03) throw new Error('Invalid compressed point prefix');
  const x = bytesToBigInt(bytes.slice(1));
  if (x >= SECP256K1_P) throw new Error('x out of field range');
  const rhs = mod(x * x * x + 7n);
  // p % 4 === 3 => sqrt(rhs) = rhs^((p+1)/4) mod p
  let y = modPow(rhs, (SECP256K1_P + 1n) / 4n);
  if (mod(y * y) !== rhs) throw new Error('Point is not on secp256k1');
  const wantOdd = prefix === 0x03;
  if (((y & 1n) === 1n) !== wantOdd) {
    y = SECP256K1_P - y;
  }
  return { x, y };
}

/**
 * Nothing-up-my-sleeve hash-to-curve generator H for Pedersen commitments.
 * Because H is derived from keccak256("SHIELDINTENT_PEDERSEN_H_V1|ctr"),
 * nobody knows dlog_G(H), guaranteeing computational binding.
 */
export function derivePedersenGeneratorH(label = 'SHIELDINTENT_PEDERSEN_H_V1') {
  for (let ctr = 0; ctr < 256; ctr++) {
    const xBytes = keccak256Bytes(`${label}|${ctr}`);
    const candidateHex = bytesToHex(concatBytes(new Uint8Array([0x02]), xBytes), true);
    try {
      const pt = decodePointCompressed(candidateHex);
      if (pt && isOnCurve(pt)) return pt;
    } catch {
      // Retry next counter
    }
  }
  throw new Error('Failed to derive generator H');
}

export const H_POINT = Object.freeze(derivePedersenGeneratorH());

// --- Keypair, Ethereum Address, EIP-191 Personal Sign & ecrecover ---

export function randomScalar() {
  while (true) {
    const s = bytesToBigInt(randomBytes(32));
    if (s > 0n && s < SECP256K1_N) return s;
  }
}

export function deriveKeypair(privateKeyHex) {
  const priv = privateKeyHex
    ? mod(bytesToBigInt(hexToBytes(privateKeyHex)), SECP256K1_N)
    : randomScalar();
  if (priv === 0n) throw new Error('Private key cannot be zero');
  const pub = pointMul(priv, G_POINT);
  const uncompressed64 = concatBytes(bigIntToBytes(pub.x, 32), bigIntToBytes(pub.y, 32));
  const addrBytes = keccak256Bytes(uncompressed64).slice(12);
  const address = toChecksumAddress(bytesToHex(addrBytes, true));
  return {
    privateKeyHex: bytesToHex(bigIntToBytes(priv, 32), true),
    publicKeyCompressed: encodePointCompressed(pub),
    publicKeyPoint: pub,
    address,
  };
}

export function toChecksumAddress(addressHex) {
  const lower = addressHex.toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(lower)) {
    throw new Error(`Invalid Ethereum address: ${addressHex}`);
  }
  const hash = bytesToHex(keccak256Bytes(lower), false);
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += Number.parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

export function isValidAddress(addressHex) {
  return typeof addressHex === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addressHex);
}

export function eip191DigestBytes(message) {
  const msgBytes = typeof message === 'string' ? utf8ToBytes(message) : message;
  const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${msgBytes.length}`);
  return keccak256Bytes(concatBytes(prefix, msgBytes));
}

export function eip191DigestHex(message) {
  return bytesToHex(eip191DigestBytes(message), true);
}

/**
 * Deterministic RFC-6979-inspired nonce + secp256k1 ECDSA sign over 32-byte digest.
 * Returns standard 65-byte Ethereum signature (r || s || v) with v in {27, 28}.
 */
export function signDigest(digestHex, privateKeyHex) {
  const z = mod(bytesToBigInt(hexToBytes(digestHex)), SECP256K1_N);
  const d = mod(bytesToBigInt(hexToBytes(privateKeyHex)), SECP256K1_N);
  if (d === 0n) throw new Error('Invalid signing key');

  for (let ctr = 0; ctr < 64; ctr++) {
    const kSeed = keccak256Bytes(
      concatBytes(bigIntToBytes(d, 32), bigIntToBytes(z, 32), utf8ToBytes(`|${ctr}`))
    );
    const k = mod(bytesToBigInt(kSeed), SECP256K1_N);
    if (k === 0n) continue;
    const R = pointMul(k, G_POINT);
    if (!R) continue;
    const r = mod(R.x, SECP256K1_N);
    if (r === 0n) continue;

    let s = mod(modInv(k, SECP256K1_N) * (z + r * d), SECP256K1_N);
    if (s === 0n) continue;

    let recId = Number(R.y & 1n);
    if (s > SECP256K1_HALF_N) {
      s = SECP256K1_N - s;
      recId ^= 1;
    }
    const v = 27 + recId;
    const sigBytes = concatBytes(
      bigIntToBytes(r, 32),
      bigIntToBytes(s, 32),
      new Uint8Array([v])
    );
    return {
      signature: bytesToHex(sigBytes, true),
      r: bytesToHex(bigIntToBytes(r, 32), true),
      s: bytesToHex(bigIntToBytes(s, 32), true),
      v,
    };
  }
  throw new Error('ECDSA nonce generation failed');
}

export function signEip191(message, privateKeyHex) {
  const digest = eip191DigestHex(message);
  return {
    digest,
    ...signDigest(digest, privateKeyHex),
  };
}

export function ecrecoverAddress(digestHex, signatureHex) {
  const sig = hexToBytes(signatureHex);
  if (sig.length !== 65) throw new Error('Signature must be 65 bytes');
  const r = bytesToBigInt(sig.slice(0, 32));
  const s = bytesToBigInt(sig.slice(32, 64));
  let v = sig[64];
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error('Invalid recovery id');
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) {
    throw new Error('Signature scalars out of range');
  }

  const prefix = v === 0 ? 0x02 : 0x03;
  const R = decodePointCompressed(
    bytesToHex(concatBytes(new Uint8Array([prefix]), bigIntToBytes(r, 32)), true)
  );
  const z = mod(bytesToBigInt(hexToBytes(digestHex)), SECP256K1_N);
  const rInv = modInv(r, SECP256K1_N);
  const u1 = mod(SECP256K1_N - mod(z * rInv, SECP256K1_N), SECP256K1_N);
  const u2 = mod(s * rInv, SECP256K1_N);

  const Q = pointAdd(pointMul(u1, G_POINT), pointMul(u2, R));
  if (!Q) throw new Error('Recovered point at infinity');
  const uncompressed64 = concatBytes(bigIntToBytes(Q.x, 32), bigIntToBytes(Q.y, 32));
  const addr = bytesToHex(keccak256Bytes(uncompressed64).slice(12), true);
  return toChecksumAddress(addr);
}

export function verifyEip191Signature(message, signatureHex, expectedAddress) {
  const digest = eip191DigestHex(message);
  const recovered = ecrecoverAddress(digest, signatureHex);
  return {
    valid: recovered.toLowerCase() === expectedAddress.toLowerCase(),
    digest,
    recoveredAddress: recovered,
  };
}

// --- Pedersen Commitments (secp256k1: C = v*G + r*H) ---

export function createPedersenCommitment(amountMinorUnits, blindingHex) {
  const v = BigInt(amountMinorUnits);
  if (v < 0n) throw new Error('Amount cannot be negative');
  const r = blindingHex
    ? mod(bytesToBigInt(hexToBytes(blindingHex)), SECP256K1_N)
    : randomScalar();
  if (r === 0n) throw new Error('Blinding factor cannot be zero');

  const vG = v === 0n ? null : pointMul(v, G_POINT);
  const rH = pointMul(r, H_POINT);
  const C = pointAdd(vG, rH);
  return {
    commitment: encodePointCompressed(C),
    blindingHex: bytesToHex(bigIntToBytes(r, 32), true),
    amountMinorUnits: v.toString(),
  };
}

export function verifyPedersenCommitment(commitmentHex, amountMinorUnits, blindingHex) {
  try {
    const v = BigInt(amountMinorUnits);
    if (v < 0n) return false;
    const r = mod(bytesToBigInt(hexToBytes(blindingHex)), SECP256K1_N);
    if (r === 0n) return false;
    const expected = pointAdd(v === 0n ? null : pointMul(v, G_POINT), pointMul(r, H_POINT));
    return encodePointCompressed(expected).toLowerCase() === commitmentHex.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Verifies zero-knowledge conservation of value:
 * C_budget == C_spend + C_change (i.e. C_budget - C_spend - C_change == O)
 * without revealing any underlying amounts when blinding factors sum properly (r_budget = r_spend + r_change).
 */
export function verifyPedersenBalanceConservation(budgetCommitHex, spendCommitHex, changeCommitHex) {
  try {
    const cBudget = decodePointCompressed(budgetCommitHex);
    const cSpend = decodePointCompressed(spendCommitHex);
    const cChange = decodePointCompressed(changeCommitHex);
    const sum = pointAdd(cSpend, cChange);
    const diff = pointAdd(cBudget, pointNegate(sum));
    return diff === null;
  } catch {
    return false;
  }
}

// --- Confidential Memo Envelope (Ephemeral secp256k1 ECDH + AES-256-GCM) ---

export async function encryptMemoEnvelope(memoPayload, recipientPubKeyCompressed, aadString = '') {
  const recipientPub = decodePointCompressed(recipientPubKeyCompressed);
  if (!recipientPub) throw new Error('Invalid recipient public key');

  const eph = deriveKeypair();
  const ephPriv = bytesToBigInt(hexToBytes(eph.privateKeyHex));
  const sharedPt = pointMul(ephPriv, recipientPub);
  if (!sharedPt) throw new Error('ECDH shared point invalid');

  const sharedBytes = concatBytes(
    bigIntToBytes(sharedPt.x, 32),
    utf8ToBytes('|SHIELDINTENT_MEMO_KDF_V1|'),
    utf8ToBytes(eph.publicKeyCompressed)
  );
  const keyMaterial = await sha256Bytes(sharedBytes);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const iv = randomBytes(12);
  const plaintext = utf8ToBytes(canonicalJson(memoPayload));
  const aad = utf8ToBytes(aadString);
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      aesKey,
      plaintext
    )
  );

  return {
    scheme: 'secp256k1-ecdh-aes-256-gcm',
    ephemeralPublicKey: eph.publicKeyCompressed,
    ivHex: bytesToHex(iv, true),
    ciphertextHex: bytesToHex(ciphertext, true),
    aadDigest: await sha256Hex(aad),
  };
}

export async function decryptMemoEnvelope(envelope, recipientPrivateKeyHex, aadString = '') {
  const ephPub = decodePointCompressed(envelope.ephemeralPublicKey);
  const recipPriv = mod(bytesToBigInt(hexToBytes(recipientPrivateKeyHex)), SECP256K1_N);
  const sharedPt = pointMul(recipPriv, ephPub);
  if (!sharedPt) throw new Error('ECDH shared point invalid');

  const sharedBytes = concatBytes(
    bigIntToBytes(sharedPt.x, 32),
    utf8ToBytes('|SHIELDINTENT_MEMO_KDF_V1|'),
    utf8ToBytes(envelope.ephemeralPublicKey)
  );
  const keyMaterial = await sha256Bytes(sharedBytes);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );

  const plaintext = new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: hexToBytes(envelope.ivHex),
        additionalData: utf8ToBytes(aadString),
      },
      aesKey,
      hexToBytes(envelope.ciphertextHex)
    )
  );
  return JSON.parse(bytesToUtf8(plaintext));
}

// --- Merkle Allowlist Proofs (Hide exact merchant identity in public intent header) ---

export async function buildAllowlistMerkleTree(allowedAddresses) {
  if (!Array.isArray(allowedAddresses) || allowedAddresses.length === 0) {
    throw new Error('Allowlist must contain at least one address');
  }
  const normalized = allowedAddresses.map((a) => toChecksumAddress(a));
  const leaves = await Promise.all(
    normalized.map((addr) => sha256Hex(`ALLOWLIST_LEAF_V1:${addr.toLowerCase()}`))
  );

  const layers = [leaves];
  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      const pair = [left, right].sort();
      next.push(await sha256Hex(`ALLOWLIST_NODE_V1:${pair[0]}:${pair[1]}`));
    }
    layers.push(next);
    current = next;
  }

  return {
    root: current[0],
    normalizedAddresses: normalized,
    leaves,
    layers,
  };
}

export async function generateAllowlistProof(tree, targetAddress) {
  const checksum = toChecksumAddress(targetAddress);
  const leafHash = await sha256Hex(`ALLOWLIST_LEAF_V1:${checksum.toLowerCase()}`);
  let idx = tree.leaves.indexOf(leafHash);
  if (idx === -1) {
    return {
      included: false,
      leafHash,
      root: tree.root,
      proof: [],
    };
  }
  const proof = [];
  for (let layerIdx = 0; layerIdx < tree.layers.length - 1; layerIdx++) {
    const layer = tree.layers[layerIdx];
    const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
    const sibling = siblingIdx < layer.length ? layer[siblingIdx] : layer[idx];
    proof.push(sibling);
    idx = Math.floor(idx / 2);
  }
  return {
    included: true,
    leafHash,
    root: tree.root,
    proof,
  };
}

export async function verifyAllowlistProof(leafHash, proof, expectedRoot) {
  if (!leafHash || !Array.isArray(proof) || !expectedRoot) return false;
  let current = leafHash;
  for (const sibling of proof) {
    const pair = [current, sibling].sort();
    current = await sha256Hex(`ALLOWLIST_NODE_V1:${pair[0]}:${pair[1]}`);
  }
  return current.toLowerCase() === expectedRoot.toLowerCase();
}
