/**
 * Every Lantern method end to end against a plaintext reference, and the
 * refusals: real elections, unsupported methods and polls without a
 * manifest.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import { VoteEncoder } from '../../src/lib/encoder.js';
import { expectedBallotContext } from '../../src/lib/contest/manifest.js';
import { contestRuleFor } from '../../src/lib/contest/count-limit.js';
import { Poll } from '../../src/lib/poll-core.js';
import { BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  generateLanternPollKeys,
  LANTERN_METHODS,
  LanternPollTallier,
  type LanternBallotSuite,
  type LanternPollKeys,
} from '../../src/lantern.js';
import {
  expectSuiteError,
  finalizeAndApprove,
  lanternContest,
  newLedger,
  toySuite,
  type ContestOptions,
} from './helpers.js';

interface MethodCase {
  readonly method: VotingMethod;
  readonly choices: readonly string[];
  readonly opts?: ContestOptions;
  readonly ballots: readonly (readonly bigint[])[];
}

const CASES: readonly MethodCase[] = [
  {
    method: VotingMethod.Plurality,
    choices: ['A', 'B', 'C'],
    ballots: [[1n, 0n, 0n], [0n, 1n, 0n], [1n, 0n, 0n], [0n, 0n, 1n], [1n, 0n, 0n]],
  },
  { method: VotingMethod.YesNo, choices: ['Yes', 'No'], ballots: [[1n, 0n], [0n, 1n], [0n, 1n]] },
  {
    method: VotingMethod.YesNoAbstain,
    choices: ['Yes', 'No', 'Abstain'],
    ballots: [[1n, 0n, 0n], [0n, 0n, 1n], [1n, 0n, 0n]],
  },
  { method: VotingMethod.Supermajority, choices: ['Yes', 'No'], ballots: [[1n, 0n], [1n, 0n], [0n, 1n]] },
  {
    method: VotingMethod.Approval,
    choices: ['A', 'B', 'C', 'D'],
    ballots: [[1n, 1n, 0n, 0n], [0n, 1n, 1n, 1n], [0n, 1n, 0n, 0n]],
  },
  {
    method: VotingMethod.Score,
    choices: ['A', 'B', 'C'],
    opts: { maxScore: 5n },
    ballots: [[5n, 0n, 3n], [2n, 4n, 1n], [0n, 5n, 5n]],
  },
  {
    method: VotingMethod.Weighted,
    choices: ['A', 'B'],
    opts: { maxWeight: 1000n },
    ballots: [[700n, 0n], [0n, 400n], [0n, 350n]],
  },
  {
    method: VotingMethod.Borda,
    choices: ['A', 'B', 'C'],
    ballots: [[3n, 2n, 1n], [1n, 3n, 2n], [2n, 3n, 1n]],
  },
];

function reference(ballots: readonly (readonly bigint[])[]): bigint[] {
  return ballots.reduce<bigint[]>(
    (acc, b) => acc.map((x, i) => x + b[i]),
    new Array<bigint>(ballots[0].length).fill(0n),
  );
}

describe('Lantern methods end to end (toy parameters)', () => {
  let suite: LanternBallotSuite;
  let keys: LanternPollKeys;
  beforeAll(() => {
    suite = toySuite();
    keys = generateLanternPollKeys(suite);
  });

  it('covers exactly the methods of review Q6', () => {
    expect([...LANTERN_METHODS].sort()).toEqual(CASES.map((c) => c.method).sort());
  });

  for (const tc of CASES) {
    it(`${tc.method}: decrypted totals match the plaintext sum`, async () => {
      const c = lanternContest(suite, keys.pollKey, { method: tc.method, choices: tc.choices, ...tc.opts });
      for (const counters of tc.ballots) {
        const voter = new TestMember('voter');
        c.poll.vote(voter, c.ballot(voter, counters));
      }
      const { list, approvals, verifiers } = finalizeAndApprove(c);
      const ledger = newLedger();
      const tallier = new LanternPollTallier(suite, keys, ledger);
      const results = await tallier.tallyFinalized(list, approvals, verifiers);
      const want = reference(tc.ballots);
      expect(results.tallies).toEqual(want);
      expect(results.method).toBe(tc.method);
      expect(results.voterCount).toBe(tc.ballots.length);
      const max = want.reduce((m, v) => (v > m ? v : m), 0n);
      if (want.filter((v) => v === max).length === 1) expect(results.winner).toBe(want.indexOf(max));
    });
  }

  it('the vote encoder works with the poll plan and the ballot context (Borda)', async () => {
    const c = lanternContest(suite, keys.pollKey, { method: VotingMethod.Borda, choices: ['A', 'B', 'C'] });
    const rankings = [[0, 1, 2], [1, 0], [1, 2, 0]];
    for (const r of rankings) {
      const voter = new TestMember('voter');
      const encoder = new VoteEncoder(c.pollKey, {
        plan: c.poll.encodingPlan,
        ballotContext: expectedBallotContext(c.poll.manifestDigest!, voter.idBytes),
      });
      c.poll.vote(voter, encoder.encodeBorda(r, 3));
    }
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    const results = await new LanternPollTallier(suite, keys, newLedger()).tallyFinalized(list, approvals, verifiers);
    // [A,B,C]: A3 B2 C1; [B,A]: B2 A1; [B,C,A]: B3 C2 A1.
    expect(results.tallies).toEqual([5n, 7n, 3n]);
    expect(results.winner).toBe(1);
  });

  it('a ballot outside the contest rule cannot be encrypted', () => {
    const c = lanternContest(suite, keys.pollKey);
    const voter = new TestMember('voter');
    expectSuiteError(() => c.ballot(voter, [1n, 1n, 0n]), BallotSuiteErrorType.MalformedBallot);
  });
});

describe('Lantern refusals', () => {
  let suite: LanternBallotSuite;
  let keys: LanternPollKeys;
  beforeAll(() => {
    suite = toySuite();
    keys = generateLanternPollKeys(suite);
  });

  it('refuses a poll marked as a real election', () => {
    expectSuiteError(
      () => lanternContest(suite, keys.pollKey, { realElection: true }),
      BallotSuiteErrorType.SuiteRefusesRealElection,
    );
  });

  it('checks realElection before any other rule', () => {
    expectSuiteError(
      () => suite.assertPollAllowed({ method: VotingMethod.RankedChoice, choiceCount: 3, realElection: true }),
      BallotSuiteErrorType.SuiteRefusesRealElection,
    );
  });

  it('allows the same poll when it is not marked as a real election', () => {
    expect(() => lanternContest(suite, keys.pollKey, { realElection: false })).not.toThrow();
  });

  for (const method of [
    VotingMethod.RankedChoice,
    VotingMethod.STV,
    VotingMethod.STAR,
    VotingMethod.TwoRound,
    VotingMethod.Quadratic,
    VotingMethod.Consensus,
    VotingMethod.ConsentBased,
  ]) {
    it(`refuses ${method}`, () => {
      expect(suite.supportsMethod(method)).toBe(false);
      const rule = contestRuleFor(method, 3, { maxWeight: 10n });
      expectSuiteError(
        () => suite.assertPollAllowed({ method, choiceCount: 3, rule, maxCountedBallots: 10 }),
        BallotSuiteErrorType.MethodNotSupported,
      );
      const authority = new TestMember('Authority');
      expectSuiteError(
        () =>
          new Poll(authority.idProvider.generate(), ['A', 'B', 'C'], method, authority, keys.pollKey, {
            allowInsecure: true,
          }),
        BallotSuiteErrorType.MethodNotSupported,
      );
    });
  }

  it('refuses a poll without a signed manifest', () => {
    const authority = new TestMember('Authority');
    expectSuiteError(
      () => new Poll(authority.idProvider.generate(), ['A', 'B'], VotingMethod.Plurality, authority, keys.pollKey),
      BallotSuiteErrorType.ManifestMismatch,
    );
  });
});
