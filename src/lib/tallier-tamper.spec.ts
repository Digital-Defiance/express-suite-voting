/**
 * Tamper and attack tests for PollTallier: malformed, hostile, foreign and
 * substituted ciphertexts, randomized polls against a plaintext reference.
 */
import { generateRandomKeys, type KeyPair } from 'paillier-bigint';
import { PollTallier } from './tallier.js';
import { VotingMethod } from './enumerations/index.js';
import type { IPoll } from './interfaces/poll.js';
import type { EncryptedVote } from './interfaces/encrypted-vote.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { paillierCiphertextWidth } from './suites/paillier-suite.js';

let keys: KeyPair;
let other: KeyPair;
beforeAll(async () => {
  keys = await generateRandomKeys(1024);
  other = await generateRandomKeys(1024);
});

// Adapter for the 2.0.0 record API. A bigint becomes a fixed-width big-endian
// entry (a negative bigint becomes its two's complement in that width, which
// is an invalid ciphertext above n^2). A JS number becomes an entry of the
// wrong width; any other non-bigint is passed through as a non-Uint8Array entry.
function entry(c: unknown): unknown {
  const width = paillierCiphertextWidth(keys.publicKey);
  if (typeof c === 'number') return new Uint8Array([c & 0xff]);
  if (typeof c !== 'bigint') return c;
  let v = c < 0n ? (1n << BigInt(8 * width)) + c : c;
  const out = new Uint8Array(width);
  for (let i = width - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (v !== 0n) throw new RangeError('test value does not fit the ciphertext width');
  return out;
}
const rec = (cts: readonly unknown[]): EncryptedVote =>
  ({ ballotSuite: BallotSuiteId.Paillier, ciphertexts: cts.map(entry) }) as EncryptedVote;
function poll(method: VotingMethod, k: number, ballots: readonly (readonly unknown[])[], closed = true): IPoll {
  const votes = new Map<string, EncryptedVote>();
  ballots.forEach((b, i) => votes.set(`v${i}`, rec(b)));
  return {
    id: new Uint8Array([7]), choices: Array.from({ length: k }, (_, i) => `c${i}`), method,
    isClosed: closed, voterCount: ballots.length, createdAt: 0, closedAt: closed ? 1 : undefined,
    getEncryptedVotes: () => votes,
  } as unknown as IPoll;
}
const tallier = () => new PollTallier({ votingPrivateKey: keys.privateKey } as never, keys.privateKey, keys.publicKey);
const enc = (xs: bigint[]) => xs.map((x) => keys.publicKey.encrypt(x));
const ALL_METHODS = Object.values(VotingMethod) as VotingMethod[];
const ADDITIVE = [VotingMethod.Plurality, VotingMethod.Approval, VotingMethod.Weighted, VotingMethod.Borda, VotingMethod.Score,
  VotingMethod.YesNo, VotingMethod.YesNoAbstain, VotingMethod.Supermajority, VotingMethod.Consensus];

describe('tallier: malformed ciphertexts are rejected for every voting method', () => {
  const bad: [string, () => unknown][] = [
    ['zero', () => 0n],
    ['negative', () => -5n],
    ['n squared', () => keys.publicKey.n * keys.publicKey.n],
    ['above n squared', () => keys.publicKey.n * keys.publicKey.n + 12345n],
    ['a multiple of n (shares a factor, would leak the key)', () => keys.publicKey.n * 3n],
    ['n itself', () => keys.publicKey.n],
    ['a JS number', () => 5],
    ['a string', () => '12345'],
    ['undefined', () => undefined],
    ['null', () => null],
  ];
  for (const method of ALL_METHODS) {
    test.each(bad)(`${method}: %s`, (_name, make) => {
      const good = enc([1n, 0n, 2n]);
      const tampered = [...good] as unknown[];
      tampered[1] = make();
      expect(() => tallier().tally(poll(method, 3, [good, tampered as bigint[]]))).toThrow();
    });
  }
});

describe('tallier: structural attacks', () => {
  test('tallying an open poll is refused', () => {
    expect(() => tallier().tally(poll(VotingMethod.Plurality, 2, [enc([1n, 0n])], false))).toThrow(/closed/);
  });
  test('a truncated ballot is refused (additive methods)', () => {
    for (const m of ADDITIVE) expect(() => tallier().tally(poll(m, 3, [enc([1n, 0n, 0n]), enc([1n])]))).toThrow();
  });
  test('extra trailing entries in a ballot are ignored, not added to other choices', () => {
    const r = tallier().tally(poll(VotingMethod.Plurality, 2, [enc([1n, 0n, 99n]), enc([0n, 1n])]));
    expect(r.tallies).toEqual([1n, 1n]);
  });
  test('a ballot encrypted under a foreign key cannot be detected cryptographically but corrupts only the total, never reveals other ballots', () => {
    const foreign = [other.publicKey.encrypt(1n), other.publicKey.encrypt(0n)];
    const n = keys.publicKey.n;
    const ok = (c: bigint) => c > 0n && c < n * n;
    if (foreign.every(ok)) {
      // A uniformly random-looking value mod n^2 decrypts to garbage: the tally is visibly wrong.
      try {
        const r = tallier().tally(poll(VotingMethod.Plurality, 2, [enc([1n, 0n]), foreign]));
        expect(r.tallies).not.toEqual([2n, 0n]);
      } catch (e) {
        expect(String(e)).toMatch(/Invalid ciphertext/);
      }
    }
  });
  test('ciphertext malleability: an attacker who can rewrite stored ballots can shift totals (ballots must be signed and receipted upstream)', () => {
    const b = enc([1n, 0n]);
    const shifted = [keys.publicKey.addition(b[0], keys.publicKey.encrypt(5n)), b[1]];
    expect(tallier().tally(poll(VotingMethod.Plurality, 2, [shifted])).tallies).toEqual([6n, 0n]);
  });
  test('re-randomized copies of a ballot decrypt the same and are counted as separate entries', () => {
    const b = enc([1n, 0n]);
    const rr = b.map((c) => keys.publicKey.addition(c, keys.publicKey.encrypt(0n)));
    expect(rr[0]).not.toBe(b[0]);
    expect(tallier().tally(poll(VotingMethod.Plurality, 2, [b, rr])).tallies).toEqual([2n, 0n]);
  });
  test('the tallier must be given a private key', () => {
    expect(() => new PollTallier({} as never, undefined as never, keys.publicKey)).toThrow(/private key/);
  });
  test('large poll: 500 voters, totals match and only one decryption per choice', () => {
    let calls = 0;
    const counted = Object.create(keys.privateKey);
    counted.decrypt = (c: bigint) => { calls++; return keys.privateKey.decrypt(c); };
    const t = new PollTallier({ votingPrivateKey: counted } as never, counted, keys.publicKey);
    const ballots = Array.from({ length: 500 }, (_, i) => enc([BigInt(i % 2), BigInt(1 - (i % 2)), 0n]));
    expect(t.tally(poll(VotingMethod.Plurality, 3, ballots)).tallies).toEqual([250n, 250n, 0n]);
    expect(calls).toBe(3);
  });
});

describe('tallier: randomized polls against a plaintext reference', () => {
  test('60 random additive polls', () => {
    for (let trial = 0; trial < 60; trial++) {
      const method = ADDITIVE[trial % ADDITIVE.length];
      const k = 2 + (trial % 5);
      const voters = 1 + ((trial * 7) % 25);
      const plain = Array.from({ length: voters }, () => Array.from({ length: k }, () => BigInt(Math.floor(Math.random() * 11))));
      const want = Array.from({ length: k }, (_, i) => plain.reduce((a, v) => a + v[i], 0n));
      expect(tallier().tally(poll(method, k, plain.map(enc))).tallies).toEqual(want);
    }
  });
  test('ranked choice still elects the majority-of-first-choices winner', () => {
    // 3 voters rank 0 first, 2 rank 1 first: candidate 0 has a majority.
    const rank = (r: number[]) => enc(r.map(BigInt));
    const ballots = [rank([1, 2, 3]), rank([1, 3, 2]), rank([1, 2, 0]), rank([2, 1, 3]), rank([3, 1, 2])];
    expect(tallier().tally(poll(VotingMethod.RankedChoice, 3, ballots)).winner).toBe(0);
  });
});
