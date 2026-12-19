/**
 * Paillier ballot suite (suite 1): record parsing at the trust boundary,
 * homomorphic aggregation, record encoding and the ConsentBased fix.
 */
import { generateRandomKeysSync, type KeyPair } from 'paillier-bigint';
import { VotingMethod } from '../enumerations/voting-method.js';
import { VoteEncoder } from '../encoder.js';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import type { IPoll } from '../interfaces/poll.js';
import { PollTallier } from '../tallier.js';
import { BallotSuiteId } from './ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './errors.js';
import {
  generatePaillierPollKeys,
  paillierCiphertextWidth,
  paillierPollKey,
  paillierSuite,
  paillierTallySums,
} from './paillier-suite.js';
import {
  ballotHash,
  decodeBallotRecord,
  encodeBallotRecord,
} from './record-encoding.js';

let keys: KeyPair;
let encoder: VoteEncoder;
beforeAll(() => {
  keys = generateRandomKeysSync(512);
  encoder = new VoteEncoder(paillierPollKey(keys.publicKey), {});
});

const plan = (choiceCount: number, method = VotingMethod.Plurality) =>
  paillierSuite.planEncoding({ method, choiceCount });

function errorType(fn: () => unknown): BallotSuiteErrorType | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof BallotSuiteError ? e.type : undefined;
  }
  return undefined;
}

function closedPoll(
  method: VotingMethod,
  choiceCount: number,
  ballots: EncryptedVote[],
  ballotSuite = BallotSuiteId.Paillier,
): IPoll {
  const votes = new Map<string, EncryptedVote>();
  ballots.forEach((b, i) => votes.set(`v${i}`, b));
  return {
    id: new Uint8Array([1]),
    choices: Array.from({ length: choiceCount }, (_, i) => `c${i}`),
    method,
    ballotSuite,
    isClosed: true,
    voterCount: ballots.length,
    createdAt: 0,
    closedAt: 1,
    getEncryptedVotes: () => votes,
  } as unknown as IPoll;
}

describe('paillierSuite', () => {
  test('is suite 1, not experimental, and supports every method', () => {
    expect(paillierSuite.id).toBe(BallotSuiteId.Paillier);
    expect(paillierSuite.experimental).toBe(false);
    for (const m of Object.values(VotingMethod)) {
      expect(paillierSuite.supportsMethod(m)).toBe(true);
    }
    expect(() =>
      paillierSuite.assertPollAllowed({
        method: VotingMethod.Plurality,
        choiceCount: 2,
        realElection: true,
      }),
    ).not.toThrow();
  });

  test('records use fixed-width ciphertexts of byteLength(n^2)', () => {
    const vote = encoder.encodePlurality(1, 3);
    const width = paillierCiphertextWidth(keys.publicKey);
    expect(width).toBe(
      Math.ceil((keys.publicKey.n * keys.publicKey.n).toString(2).length / 8),
    );
    expect(vote.ciphertexts.every((c) => c.length === width)).toBe(true);
    const parsed = paillierSuite.parseBallot(keys.publicKey, plan(3), vote);
    expect(parsed.map((c) => keys.privateKey.decrypt(c))).toEqual([0n, 1n, 0n]);
  });

  test('parseBallot rejects malformed records with typed errors', () => {
    const vote = encoder.encodePlurality(0, 2);
    expect(
      errorType(() =>
        paillierSuite.parseBallot(keys.publicKey, plan(2), {
          ...vote,
          ballotSuite: BallotSuiteId.LanternU4608,
        }),
      ),
    ).toBe(BallotSuiteErrorType.WrongSuite);
    expect(
      errorType(() =>
        paillierSuite.parseBallot(keys.publicKey, plan(3), vote),
      ),
    ).toBe(BallotSuiteErrorType.MalformedBallot);
    expect(
      errorType(() =>
        paillierSuite.parseBallot(keys.publicKey, plan(2), {
          ballotSuite: BallotSuiteId.Paillier,
          ciphertexts: [vote.ciphertexts[0], vote.ciphertexts[1].subarray(1)],
        }),
      ),
    ).toBe(BallotSuiteErrorType.MalformedBallot);
    expect(paillierSuite.verifyBallot(keys.publicKey, plan(2), vote)).toBe(true);
    expect(
      paillierSuite.verifyBallot(keys.publicKey, plan(2), {
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: [],
      }),
    ).toBe(false);
  });

  test('aggregate and combineTallies add ballots homomorphically', () => {
    const a = [0, 1, 1].map((c) => encoder.encodePlurality(c, 2));
    const b = [0, 0].map((c) => encoder.encodePlurality(c, 2));
    const ta = paillierSuite.aggregate!(keys.publicKey, plan(2), a);
    const tb = paillierSuite.aggregate!(keys.publicKey, plan(2), b);
    const total = paillierSuite.combineTallies!(keys.publicKey, [ta, tb]);
    expect(total.ballots).toBe(5);
    expect(total.sums.map((c) => keys.privateKey.decrypt(c))).toEqual([3n, 2n]);
    const empty = paillierSuite.aggregate!(keys.publicKey, plan(2), []);
    expect(empty.sums.map((c) => keys.privateKey.decrypt(c))).toEqual([0n, 0n]);
    expect(
      paillierTallySums({ ballotSuite: BallotSuiteId.Paillier, tally: total }),
    ).toEqual(total.sums);
    expect(
      errorType(() =>
        paillierTallySums({ ballotSuite: BallotSuiteId.LanternU4608, tally: total }),
      ),
    ).toBe(BallotSuiteErrorType.WrongSuite);
  });

  test('generatePaillierPollKeys returns a fresh random key each time', async () => {
    const [k1, k2] = await Promise.all([
      generatePaillierPollKeys({ bitLength: 512 }),
      generatePaillierPollKeys({ bitLength: 512 }),
    ]);
    expect(k1.publicKey.n).not.toBe(k2.publicKey.n);
    expect(k1.publicKey.bitLength).toBeGreaterThanOrEqual(511);
  });
});

describe('record encoding', () => {
  test('encodeBallotRecord / decodeBallotRecord round-trip, with and without proof', () => {
    const vote = encoder.encodePlurality(1, 3);
    const withProof: EncryptedVote = { ...vote, proof: new Uint8Array([9, 8]) };
    for (const r of [vote, withProof]) {
      const bytes = encodeBallotRecord(r);
      const { record, next } = decodeBallotRecord(bytes);
      expect(next).toBe(bytes.length);
      expect(record).toEqual(r);
    }
    expect(() => decodeBallotRecord(encodeBallotRecord(vote).subarray(0, 10))).toThrow(
      BallotSuiteError,
    );
  });

  test('ballotHash binds the suite id and every ciphertext', () => {
    const vote = encoder.encodePlurality(1, 3);
    const h = ballotHash(vote);
    expect(h).toHaveLength(32);
    expect(ballotHash({ ...vote, ballotSuite: BallotSuiteId.LanternU4608 })).not.toEqual(h);
    const changed = vote.ciphertexts.map((c) => c.slice());
    changed[2][0] ^= 1;
    expect(ballotHash({ ...vote, ciphertexts: changed })).not.toEqual(h);
  });
});

describe('PollTallier with Paillier records', () => {
  const tallier = () =>
    new PollTallier({} as never, keys.privateKey, keys.publicKey);

  test('ConsentBased counts objections (values above n/2 are negative)', () => {
    const consent = new VoteEncoder(paillierPollKey(keys.publicKey));
    const ballots = [
      consent.encode(VotingMethod.ConsentBased, { choiceIndex: 0 }, 2),
      consent.encode(VotingMethod.ConsentBased, { choiceIndex: 1, weight: -1n }, 2),
      consent.encode(VotingMethod.ConsentBased, { choiceIndex: 1 }, 2),
    ];
    const r = tallier().tally(closedPoll(VotingMethod.ConsentBased, 2, ballots));
    // Choice 0: one support, no objection. Choice 1: one support, one objection.
    expect(r.tallies).toEqual([1n, 1n]);
    expect(r.winner).toBe(0);
    expect(r.winners).toEqual([0]);
  });

  test('refuses polls of another ballot suite', () => {
    const poll = closedPoll(VotingMethod.Plurality, 2, [], BallotSuiteId.LanternU4608);
    expect(errorType(() => tallier().tally(poll))).toBe(BallotSuiteErrorType.WrongSuite);
  });

  test('refuses a foreign-suite record inside a Paillier poll', () => {
    const vote = encoder.encodePlurality(0, 2);
    const poll = closedPoll(VotingMethod.Plurality, 2, [
      { ...vote, ballotSuite: BallotSuiteId.LanternU4608 },
    ]);
    expect(errorType(() => tallier().tally(poll))).toBe(BallotSuiteErrorType.WrongSuite);
  });
});
