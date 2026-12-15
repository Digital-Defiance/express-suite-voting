/**
 * Single shared deterministic Paillier key generation.
 *
 * Every derivation path (ECIES sync/async, post-quantum, both VotingService
 * variants) funnels into {@link generatePaillierKeyPairFromSeed}. The routine
 * is synchronous and runtime neutral: it only needs @noble/hashes and
 * paillier-bigint, so it runs unchanged in Node and in browsers.
 *
 * Construction:
 * - HMAC-DRBG (NIST SP 800-90A, SHA-512) seeded with the caller's seed is the
 *   uniform bit source. Output is used as is: candidates are never reduced
 *   modulo anything and never truncated (rejection sampling only).
 * - p then q are drawn as `bits/2`-bit candidates with the top bit forced
 *   (exact length) and the low bit forced (odd).
 * - Candidates pass a small-prime sieve, then 12 fixed Miller-Rabin witnesses,
 *   then HMAC-SHA256 derived witnesses up to the configured round count.
 * - n = p*q, lambda = lcm(p-1, q-1), g = n+1, mu = L(g^lambda mod n^2)^-1 mod n.
 * - p != q, |p-q| >= 2^(bits/4), gcd(n, lambda) = 1 and an encrypt/decrypt(42)
 *   round trip must all hold.
 */
import { hmac } from '@noble/hashes/hmac';
import { sha256, sha512 } from '@noble/hashes/sha2';
import { PrivateKey, PublicKey, type KeyPair } from 'paillier-bigint';

const HASH_LENGTH = 64;

/** Default and maximum parameters for key generation. */
export const PAILLIER_KEYGEN_DEFAULTS = {
  bits: 3072,
  primeTestIterations: 256,
  maxPrimeAttempts: 10000,
  maxPairAttempts: 64,
} as const;

/** Options for {@link generatePaillierKeyPairFromSeed}. */
export interface PaillierKeygenOptions {
  /** Modulus bit length (default 3072, even, at least 2048). */
  bits?: number;
  /** Miller-Rabin rounds (default 256, at least 64). */
  primeTestIterations?: number;
  /** Candidate draws per prime before giving up (default 10000). */
  maxPrimeAttempts?: number;
  /**
   * Redraw the (p, q) pair until n has exactly `bits` bits. Off by default
   * because the preserved ECIES derivation accepts any pair and its frozen
   * vectors depend on that. The post-quantum derivation turns it on.
   */
  requireFullModulus?: boolean;
}

/**
 * Miller-Rabin primality test with deterministic witnesses.
 *
 * Uses 12 small-prime deterministic witnesses, then witnesses derived from the
 * candidate itself via HMAC-SHA256 for rounds 13 through k, so the test is
 * deterministic yet performs the configured number of rounds.
 */
export function millerRabinTest(n: bigint, k: number): boolean {
  if (n <= 1n || n === 4n) return false;
  if (n <= 3n) return true;

  // Write n-1 as 2^r * d
  let d = n - 1n;
  let r = 0;
  while (d % 2n === 0n) {
    d /= 2n;
    r++;
  }

  const deterministicWitnesses = [
    2n,
    3n,
    5n,
    7n,
    11n,
    13n,
    17n,
    19n,
    23n,
    29n,
    31n,
    37n,
  ];

  const witnessLoop = (a: bigint): boolean => {
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) return true;
    for (let i = 1; i < r; i++) {
      x = (x * x) % n;
      if (x === 1n) return false;
      if (x === n - 1n) return true;
    }
    return false;
  };

  // Phase 1: fixed small-prime witnesses
  const deterministicRounds = Math.min(k, deterministicWitnesses.length);
  for (let i = 0; i < deterministicRounds; i++) {
    const a = (deterministicWitnesses[i] % (n - 2n)) + 2n;
    if (!witnessLoop(a)) return false;
  }

  // Phase 2: HMAC-SHA256(key=UTF-8(hex(n)), data=UTF-8(hex(round)))
  if (k > deterministicWitnesses.length) {
    const encoder = new TextEncoder();
    const nBytes = encoder.encode(n.toString(16));
    for (let i = deterministicWitnesses.length; i < k; i++) {
      const digest = hmac(sha256, nBytes, encoder.encode(i.toString(16)));
      let value = 0n;
      for (let j = 0; j < digest.length; j++) {
        value = (value << 8n) | BigInt(digest[j]);
      }
      const a = (value % (n - 3n)) + 2n;
      if (!witnessLoop(a)) return false;
    }
  }

  return true;
}

/** Modular exponentiation (square and multiply). */
export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp % 2n === 1n) {
      result = (result * base) % mod;
    }
    exp = exp >> 1n;
    base = (base * base) % mod;
  }
  return result;
}

/** Modular multiplicative inverse (extended Euclid). */
export function modInverse(a: bigint, m: bigint): bigint {
  if (m === 1n) return 0n;

  const m0 = m;
  let x0 = 0n;
  let x1 = 1n;
  let a0 = a;

  while (a0 > 1n) {
    const q = a0 / m;
    let t = m;
    m = a0 % m;
    a0 = t;
    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }

  if (x1 < 0n) x1 += m0;
  return x1;
}

/** Greatest common divisor. */
export function gcd(a: bigint, b: bigint): bigint {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b !== 0n) {
    const t = b;
    b = a % b;
    a = t;
  }
  return a;
}

/** Least common multiple. */
export function lcm(a: bigint, b: bigint): bigint {
  return (a * b) / gcd(a, b);
}

/**
 * HMAC-DRBG (SP 800-90A) over HMAC-SHA512, without reseeding or a reseed
 * counter. The seed is the entire instantiation input.
 *
 * `create` is async only so callers on the browser path can `await` it; the
 * generator itself is synchronous.
 */
export class SecureDeterministicDRBG {
  private v: Uint8Array;
  private k: Uint8Array;

  constructor(seed: Uint8Array) {
    this.v = new Uint8Array(HASH_LENGTH).fill(0x01);
    this.k = new Uint8Array(HASH_LENGTH).fill(0x00);
    this.update(seed);
  }

  public static async create(seed: Uint8Array): Promise<SecureDeterministicDRBG> {
    return new SecureDeterministicDRBG(seed);
  }

  private update(providedData?: Uint8Array): void {
    const withByte = (marker: number): Uint8Array => {
      const extra = providedData?.length ?? 0;
      const data = new Uint8Array(HASH_LENGTH + 1 + extra);
      data.set(this.v, 0);
      data[HASH_LENGTH] = marker;
      if (providedData) data.set(providedData, HASH_LENGTH + 1);
      return data;
    };
    this.k = hmac(sha512, this.k, withByte(0x00));
    this.v = hmac(sha512, this.k, this.v);
    if (providedData) {
      this.k = hmac(sha512, this.k, withByte(0x01));
      this.v = hmac(sha512, this.k, this.v);
    }
  }

  /** Returns `numBytes` of output and advances the state. */
  public generate(numBytes: number): Uint8Array {
    const result = new Uint8Array(numBytes);
    let offset = 0;
    while (offset < numBytes) {
      this.v = hmac(sha512, this.k, this.v);
      const copyLength = Math.min(this.v.length, numBytes - offset);
      result.set(this.v.subarray(0, copyLength), offset);
      offset += copyLength;
    }
    this.update();
    return result;
  }

  /** Overwrites the internal state. The instance must not be used afterwards. */
  public zeroize(): void {
    this.k.fill(0);
    this.v.fill(0);
  }
}

const SMALL_PRIMES = [
  2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
  73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
  157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
  239, 241, 251,
].map((p) => BigInt(p));

function bytesToBigInt(bytes: Uint8Array): bigint {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return BigInt('0x' + (hex || '0'));
}

/**
 * Draws a prime of exactly `numBits` bits from the DRBG by rejection
 * sampling. Bits above `numBits` in the leading byte are cleared (not folded
 * back), the top bit is set for exact length and the low bit for oddness.
 */
export function generateDeterministicPrime(
  drbg: SecureDeterministicDRBG,
  numBits: number,
  primeTestIterations: number = PAILLIER_KEYGEN_DEFAULTS.primeTestIterations,
  maxAttempts: number = PAILLIER_KEYGEN_DEFAULTS.maxPrimeAttempts,
): bigint {
  const numBytes = Math.ceil(numBits / 8);
  const topBits = ((numBits - 1) % 8) + 1;
  const topBitMask = 1 << (topBits - 1);
  const keepMask = 0xff >> (8 - topBits);

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const bytes = drbg.generate(numBytes);
    bytes[0] = (bytes[0] & keepMask) | topBitMask;
    bytes[bytes.length - 1] |= 1;

    const candidate = bytesToBigInt(bytes);
    bytes.fill(0);

    let isComposite = false;
    for (const smallPrime of SMALL_PRIMES) {
      if (candidate % smallPrime === 0n && candidate !== smallPrime) {
        isComposite = true;
        break;
      }
    }
    if (isComposite) continue;

    if (millerRabinTest(candidate, primeTestIterations)) {
      return candidate;
    }
  }

  throw new Error(`Failed to generate prime after ${maxAttempts} attempts`);
}

/**
 * Deterministically derives a Paillier key pair from `seed`.
 *
 * Same seed and options always give the same key pair. The seed must hold at
 * least 32 bytes of key material from a KDF; it is not stretched here.
 */
export function generatePaillierKeyPairFromSeed(
  seed: Uint8Array,
  options: PaillierKeygenOptions = {},
): KeyPair {
  const {
    bits = PAILLIER_KEYGEN_DEFAULTS.bits,
    primeTestIterations = PAILLIER_KEYGEN_DEFAULTS.primeTestIterations,
    maxPrimeAttempts = PAILLIER_KEYGEN_DEFAULTS.maxPrimeAttempts,
    requireFullModulus = false,
  } = options;

  if (!seed || seed.length < 32) {
    throw new Error(`Seed must be at least 32 bytes, got ${seed?.length || 0}`);
  }
  if (bits < 2048) {
    throw new Error(`Key size must be at least 2048 bits, got ${bits}`);
  }
  if (bits % 2 !== 0) {
    throw new Error(`Key size must be even, got ${bits}`);
  }
  if (primeTestIterations < 64) {
    throw new Error(
      `Must perform at least 64 Miller-Rabin iterations, got ${primeTestIterations}`,
    );
  }

  const drbg = new SecureDeterministicDRBG(seed);
  const primeBits = Math.floor(bits / 2);
  const minDistance = 1n << BigInt(Math.floor(primeBits / 2));

  try {
    let p = 0n;
    let q = 0n;
    for (
      let pairAttempt = 0;
      ;
      pairAttempt++
    ) {
      p = generateDeterministicPrime(
        drbg,
        primeBits,
        primeTestIterations,
        maxPrimeAttempts,
      );
      q = generateDeterministicPrime(
        drbg,
        primeBits,
        primeTestIterations,
        maxPrimeAttempts,
      );
      if (!requireFullModulus || (p * q) >> BigInt(bits - 1) === 1n) break;
      if (pairAttempt + 1 >= PAILLIER_KEYGEN_DEFAULTS.maxPairAttempts) {
        throw new Error(
          `Failed to generate a ${bits}-bit modulus after ${PAILLIER_KEYGEN_DEFAULTS.maxPairAttempts} prime pairs`,
        );
      }
    }

    if (p === q) {
      throw new Error(
        'Generated identical primes p and q — this should be astronomically unlikely. ' +
          'The DRBG may be broken or the seed has insufficient entropy.',
      );
    }

    const pqDiff = p > q ? p - q : q - p;
    if (pqDiff < minDistance) {
      throw new Error(
        `Primes p and q are too close: |p - q| has ${pqDiff.toString(2).length} bits, ` +
          `minimum required is ${Math.floor(primeBits / 2)} bits. ` +
          'This makes the modulus vulnerable to Fermat factoring.',
      );
    }

    const n = p * q;
    const lambda = lcm(p - 1n, q - 1n);

    if (gcd(n, lambda) !== 1n) {
      throw new Error(
        'gcd(n, λ) ≠ 1 — Paillier key construction requires gcd(n, lcm(p-1, q-1)) = 1. ' +
          'This indicates a degenerate prime pair.',
      );
    }

    const g = n + 1n;
    const nSquared = n * n;
    const l = (modPow(g, lambda, nSquared) - 1n) / n;
    const mu = modInverse(l, n);

    const publicKey = new PublicKey(n, g);
    const privateKey = new PrivateKey(lambda, mu, publicKey);

    const testPlaintext = 42n;
    const decrypted = privateKey.decrypt(publicKey.encrypt(testPlaintext));
    if (decrypted !== testPlaintext) {
      throw new Error(
        'Key pair validation failed: test encryption/decryption mismatch',
      );
    }

    return { publicKey, privateKey };
  } finally {
    drbg.zeroize();
  }
}
