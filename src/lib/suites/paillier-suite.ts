/**
 * Paillier ballot suite (suite 1).
 *
 * Paillier is classical, not post-quantum. It supports every voting method;
 * the multi-round and insecure methods still need individual decryption in
 * the tallier.
 *
 * Record encoding: one ciphertext per choice, each a fixed-width big-endian
 * unsigned integer of byteLength(n^2) bytes.
 */
import { sha3_256 } from '@noble/hashes/sha3';
import { generateRandomKeys } from 'paillier-bigint';
import type { KeyPair, PublicKey } from 'paillier-bigint';
import type { VotingMethod } from '../enumerations/voting-method.js';
import { VotingMethod as Methods } from '../enumerations/voting-method.js';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import type {
  BallotEncodingPlan,
  IBallotSuite,
  IPollKey,
  PollSuiteCheck,
} from './ballot-suite.js';
import { BallotSuiteId } from './ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './errors.js';
import { concatBytes, u32be } from './record-encoding.js';

/** Encrypted Paillier tally: one homomorphic sum per choice. */
export interface PaillierTally {
  sums: bigint[];
  ballots: number;
}

const widthCache = new WeakMap<PublicKey, number>();

/** Byte width of one Paillier ciphertext record entry: byteLength(n^2). */
export function paillierCiphertextWidth(publicKey: PublicKey): number {
  let w = widthCache.get(publicKey);
  if (w === undefined) {
    w = Math.ceil((publicKey.n * publicKey.n).toString(2).length / 8);
    widthCache.set(publicKey, w);
  }
  return w;
}

function toFixedBytes(value: bigint, width: number): Uint8Array {
  const out = new Uint8Array(width);
  let v = value;
  for (let i = width - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n || value < 0n) {
    throw new RangeError('value does not fit the ciphertext width');
  }
  return out;
}

function fromBytes(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

/** Minimal big-endian bytes of a non-negative bigint (0 -> one zero byte). */
function minimalBytes(value: bigint): Uint8Array {
  const hex = value.toString(16);
  return toFixedBytes(value, Math.max(1, Math.ceil(hex.length / 2)));
}

const FINGERPRINT_LABEL = new TextEncoder().encode(
  'express-suite-voting/paillier-key-fingerprint/v1',
);

/**
 * SHA3-256(label || u32be(len n) || n || u32be(len g) || g), with n and g as
 * minimal big-endian bytes.
 */
export function paillierKeyFingerprint(publicKey: PublicKey): Uint8Array {
  const n = minimalBytes(publicKey.n);
  const g = minimalBytes(publicKey.g);
  return sha3_256(
    concatBytes([FINGERPRINT_LABEL, u32be(n.length), n, u32be(g.length), g]),
  );
}

function malformed(message: string): BallotSuiteError {
  return new BallotSuiteError(BallotSuiteErrorType.MalformedBallot, message);
}

/**
 * Rejects values that cannot be honest Paillier ciphertexts: anything
 * outside (0, n^2), and anything sharing a factor with n (which would also
 * leak the factorization).
 */
export function checkPaillierCiphertext(publicKey: PublicKey, c: unknown): bigint {
  const n = publicKey.n;
  if (typeof c !== 'bigint' || c <= 0n || c >= n * n) {
    throw malformed('Invalid ciphertext in encrypted vote');
  }
  let a = c % n;
  let b = n;
  while (b !== 0n) [a, b] = [b, a % b];
  if (a !== 1n) throw malformed('Invalid ciphertext in encrypted vote');
  return c;
}

function supportsMethod(method: VotingMethod): boolean {
  return (Object.values(Methods) as string[]).includes(method);
}

function plan(check: PollSuiteCheck): BallotEncodingPlan {
  return {
    ballotSuite: BallotSuiteId.Paillier,
    method: check.method,
    choiceCount: check.choiceCount,
    ciphertextsPerBallot: check.choiceCount,
    mode: 'paillier',
    // No suite-level cap: the plaintext space is Z_n.
    perCounterCap: 0n,
  };
}

function parse(
  publicKey: PublicKey,
  p: BallotEncodingPlan,
  record: EncryptedVote,
): bigint[] {
  if (record === null || typeof record !== 'object') {
    throw malformed('ballot record must be an object');
  }
  if (record.ballotSuite !== BallotSuiteId.Paillier) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.WrongSuite,
      `expected ballot suite ${BallotSuiteId.Paillier}, got ${String(record.ballotSuite)}`,
    );
  }
  const cts = record.ciphertexts;
  if (!Array.isArray(cts)) throw malformed('ciphertexts must be an array');
  if (cts.length < p.choiceCount) {
    throw malformed('Encrypted vote has fewer entries than choices');
  }
  const width = paillierCiphertextWidth(publicKey);
  const out: bigint[] = [];
  // Extra trailing ciphertexts are ignored, never added to other choices.
  for (let i = 0; i < p.choiceCount; i++) {
    const entry: unknown = cts[i];
    if (!(entry instanceof Uint8Array) || entry.length !== width) {
      throw malformed('Invalid ciphertext in encrypted vote');
    }
    out.push(checkPaillierCiphertext(publicKey, fromBytes(entry)));
  }
  return out;
}

/** Encodes a Paillier ciphertext as a record entry (for tests and adapters). */
export function paillierCiphertextToBytes(
  publicKey: PublicKey,
  c: bigint,
): Uint8Array {
  return toFixedBytes(c, paillierCiphertextWidth(publicKey));
}

export const paillierSuite: IBallotSuite<PublicKey, bigint, PaillierTally> = {
  id: BallotSuiteId.Paillier,
  name: 'Paillier',
  experimental: false,

  supportsMethod,

  publicKeyFingerprint: paillierKeyFingerprint,

  assertPollAllowed(check: PollSuiteCheck): void {
    // No rule beyond VotingSecurityValidator.validate, which the poll runs.
    if (!supportsMethod(check.method)) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.MethodNotSupported,
        `unknown voting method ${String(check.method)}`,
      );
    }
  },

  planEncoding: plan,

  encrypt(
    publicKey: PublicKey,
    p: BallotEncodingPlan,
    counters: readonly bigint[],
  ): EncryptedVote {
    if (counters.length !== p.choiceCount) {
      throw malformed('one counter per choice is required');
    }
    const n = publicKey.n;
    const width = paillierCiphertextWidth(publicKey);
    return {
      ballotSuite: BallotSuiteId.Paillier,
      // Negative counters (ConsentBased objections) are encoded mod n.
      ciphertexts: counters.map((x) =>
        toFixedBytes(publicKey.encrypt(((x % n) + n) % n), width),
      ),
    };
  },

  parseBallot: parse,

  verifyBallot(
    publicKey: PublicKey,
    p: BallotEncodingPlan,
    record: EncryptedVote,
  ): boolean {
    try {
      parse(publicKey, p, record);
      return true;
    } catch {
      return false;
    }
  },

  aggregate(
    publicKey: PublicKey,
    p: BallotEncodingPlan,
    ballots: readonly EncryptedVote[],
  ): PaillierTally {
    // 1 is the deterministic encryption of 0 (r = 1), the additive identity.
    const sums: bigint[] = new Array<bigint>(p.choiceCount).fill(1n);
    for (const record of ballots) {
      const cts = parse(publicKey, p, record);
      for (let i = 0; i < p.choiceCount; i++) {
        sums[i] = publicKey.addition(sums[i], cts[i]);
      }
    }
    return { sums, ballots: ballots.length };
  },

  combineTallies(
    publicKey: PublicKey,
    tallies: readonly PaillierTally[],
  ): PaillierTally {
    if (tallies.length === 0) throw malformed('no tallies to combine');
    const choiceCount = tallies[0].sums.length;
    const sums: bigint[] = new Array<bigint>(choiceCount).fill(1n);
    let ballots = 0;
    for (const t of tallies) {
      if (!Array.isArray(t.sums) || t.sums.length !== choiceCount) {
        throw malformed('tallies have different choice counts');
      }
      for (let i = 0; i < choiceCount; i++) {
        sums[i] = publicKey.addition(
          sums[i],
          checkPaillierCiphertext(publicKey, t.sums[i]),
        );
      }
      ballots += t.ballots;
    }
    return { sums, ballots };
  },
};

/** Wraps a Paillier public key as a poll key. */
export function paillierPollKey(publicKey: PublicKey): IPollKey<PublicKey> {
  return { suite: paillierSuite, publicKey };
}

/**
 * Generates a random Paillier key pair for one poll.
 *
 * The key is random and never derived from a recovery phrase or member key,
 * so compromising a member's phrase does not reveal any poll's ballots.
 * JavaScript BigInts cannot be erased from memory; drop every reference to
 * the private key after the final tally.
 */
export function generatePaillierPollKeys({
  bitLength = 3072,
}: { bitLength?: number } = {}): Promise<KeyPair> {
  return generateRandomKeys(bitLength);
}

/**
 * Returns a copy of the per-choice Paillier sums of an aggregated tally.
 * Throws BallotSuiteError(WrongSuite) for any other suite.
 */
export function paillierTallySums(tally: {
  ballotSuite: BallotSuiteId;
  tally: unknown;
}): bigint[] {
  if (tally.ballotSuite !== BallotSuiteId.Paillier) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.WrongSuite,
      'threshold Paillier aggregation needs a Paillier tally',
    );
  }
  const t = tally.tally as PaillierTally | undefined;
  if (!t || !Array.isArray(t.sums)) {
    throw malformed('Paillier tally has no sums');
  }
  return [...t.sums];
}
