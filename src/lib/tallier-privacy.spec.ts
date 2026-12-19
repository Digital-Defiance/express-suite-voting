/**
 * The tallier must never decrypt an individual ballot for additive methods:
 * it adds the ballots homomorphically and decrypts only the per-choice totals.
 */
import { generateRandomKeys, type KeyPair } from 'paillier-bigint';
import { PollTallier } from './tallier.js';
import { VotingMethod } from './enumerations/index.js';
import type { IPoll } from './interfaces/poll.js';
import type { EncryptedVote } from './interfaces/encrypted-vote.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { paillierCiphertextToBytes } from './suites/paillier-suite.js';

let keys: KeyPair;
beforeAll(async () => {
  keys = await generateRandomKeys(1024);
});
// Adapter for the 2.0.0 record API: a Paillier ballot record per plaintext vector.
const rec = (xs: bigint[]): EncryptedVote => ({
  ballotSuite: BallotSuiteId.Paillier,
  ciphertexts: xs.map((x) => paillierCiphertextToBytes(keys.publicKey, keys.publicKey.encrypt(x))),
});

function makePoll(method: VotingMethod, choices: number, plain: bigint[][]): IPoll {
  const votes = new Map<string, EncryptedVote>();
  plain.forEach((v, i) => votes.set(`voter-${i}`, rec(v)));
  return {
    id: new Uint8Array([1]),
    choices: Array.from({ length: choices }, (_, i) => `c${i}`),
    method,
    isClosed: true,
    voterCount: plain.length,
    createdAt: 0,
    closedAt: 1,
    getEncryptedVotes: () => votes,
  } as unknown as IPoll;
}

function countingTallier() {
  let calls = 0;
  const priv = keys.privateKey;
  const counted = Object.create(priv) as typeof priv;
  counted.decrypt = (c: bigint) => {
    calls++;
    return priv.decrypt(c);
  };
  const authority = { votingPrivateKey: counted, votingPublicKey: keys.publicKey } as never;
  return { tallier: new PollTallier(authority, counted, keys.publicKey), calls: () => calls };
}

const sums = (plain: bigint[][], k: number) => Array.from({ length: k }, (_, i) => plain.reduce((a, v) => a + v[i], 0n));
const oneHot = (n: number, k: number, pick: (i: number) => number) =>
  Array.from({ length: n }, (_, i) => Array.from({ length: k }, (_, j) => (j === pick(i) ? 1n : 0n)));

describe('PollTallier decrypts totals, never individual ballots', () => {
  const additive: [VotingMethod, bigint[][]][] = [
    [VotingMethod.Plurality, oneHot(40, 4, (i) => i % 3)],
    [VotingMethod.Approval, Array.from({ length: 40 }, (_, i) => [1n, BigInt(i % 2), 0n, BigInt(i % 5 === 0 ? 1 : 0)])],
    [VotingMethod.Weighted, Array.from({ length: 40 }, (_, i) => [0n, BigInt(i * 1000), 0n, 0n])],
    [VotingMethod.Borda, Array.from({ length: 40 }, (_, i) => [3n, 2n, 1n, BigInt(i % 4)])],
    [VotingMethod.Score, Array.from({ length: 40 }, (_, i) => [BigInt(i % 11), 5n, 10n, 0n])],
    [VotingMethod.YesNo, oneHot(40, 4, (i) => i % 2)],
    [VotingMethod.YesNoAbstain, oneHot(40, 4, (i) => i % 3)],
    [VotingMethod.Supermajority, oneHot(40, 4, (i) => (i % 4 === 0 ? 1 : 0))],
    [VotingMethod.Consensus, oneHot(40, 4, () => 2)],
  ];
  test.each(additive)('%s: totals are correct with exactly one decryption per choice', (method, plain) => {
    const { tallier, calls } = countingTallier();
    const r = tallier.tally(makePoll(method, 4, plain));
    expect(r.tallies).toEqual(sums(plain, 4));
    expect(calls()).toBe(4);
  });
  test('decryption count does not grow with the number of voters', () => {
    const { tallier, calls } = countingTallier();
    tallier.tally(makePoll(VotingMethod.Plurality, 3, oneHot(300, 3, (i) => i % 3)));
    expect(calls()).toBe(3);
  });
  test('two-round: round 1 is a homomorphic total', () => {
    const plain = oneHot(30, 3, (i) => (i < 20 ? 0 : 1));
    const { tallier, calls } = countingTallier();
    const r = tallier.tally(makePoll(VotingMethod.TwoRound, 3, plain));
    expect(r.rounds?.[0].tallies).toEqual([20n, 10n, 0n]);
    expect(r.winner).toBe(0);
    expect(calls()).toBe(3);
  });
  test('STAR: the score round is a homomorphic total', () => {
    const plain = Array.from({ length: 12 }, (_, i) => [5n, BigInt(i % 6), 1n]);
    const { tallier } = countingTallier();
    const r = tallier.tally(makePoll(VotingMethod.STAR, 3, plain));
    expect(r.rounds?.[0].tallies).toEqual(sums(plain, 3));
  });
  test('an empty poll decrypts nothing and tallies zero', () => {
    const { tallier, calls } = countingTallier();
    expect(tallier.tally(makePoll(VotingMethod.Plurality, 3, [])).tallies).toEqual([0n, 0n, 0n]);
    expect(calls()).toBe(0);
  });
  test('a ballot with too few entries is rejected', () => {
    const { tallier } = countingTallier();
    const poll = makePoll(VotingMethod.Plurality, 3, [[1n, 0n, 0n]]);
    (poll.getEncryptedVotes() as Map<string, EncryptedVote>).set('short', rec([1n]));
    expect(() => tallier.tally(poll)).toThrow(/fewer entries/);
  });
});
