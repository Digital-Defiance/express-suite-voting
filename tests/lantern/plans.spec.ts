/**
 * Encoding plan (counters, one proven ciphertext, count-limit boundaries)
 * and decryption plan (tallies per budget, interval cap, budget and ledger
 * refusals).
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import { contestRuleFor } from '../../src/lib/contest/count-limit.js';
import { BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { BallotSuiteId } from '../../src/lib/suites/ballot-suite-id.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  createLanternBallotSuite,
  generateLanternPollKeys,
  LanternPollTallier,
  planLanternDecryption,
  planLanternEncoding,
  type LanternBallotSuite,
  type LanternLedger,
  type LanternPollKeys,
} from '../../src/lantern.js';
import {
  expectSuiteError,
  expectSuiteErrorAsync,
  finalizeAndApprove,
  lanternContest,
  lanternModule,
  TOY,
  toySuite,
} from './helpers.js';

const W = TOY.maxWeight; // 2^20
const UNITS = 2 ** 32;

describe('planLanternEncoding', () => {
  const plurality = contestRuleFor(VotingMethod.Plurality, 3);

  it('uses one proven ciphertext of two-slot counters', () => {
    const plan = planLanternEncoding(TOY, {
      method: VotingMethod.Plurality,
      choiceCount: 3,
      rule: plurality,
      maxCountedBallots: 100,
    });
    expect(plan).toMatchObject({
      ballotSuite: BallotSuiteId.LanternU4608,
      mode: 'counters',
      ciphertextsPerBallot: 1,
      countersPerCiphertext: TOY.slots / 2,
      perCounterCap: 1n,
      rule: { counters: 3, maxPerCounter: 1, minSum: 1, maxSum: 1 },
      maxCountedBallots: 100,
    });
  });

  it('refuses more choices than one ciphertext holds', () => {
    const n = TOY.slots / 2 + 1;
    expectSuiteError(
      () =>
        planLanternEncoding(TOY, {
          method: VotingMethod.Plurality,
          choiceCount: n,
          rule: contestRuleFor(VotingMethod.Plurality, n),
          maxCountedBallots: 10,
        }),
      BallotSuiteErrorType.MethodNotSupported,
    );
  });

  it('count limit: ballots × cap must stay below 2^32 - 1 (cap 65534)', () => {
    const rule = contestRuleFor(VotingMethod.Weighted, 2, { maxWeight: 65534n });
    const plan = (maxCountedBallots: number) =>
      planLanternEncoding(TOY, { method: VotingMethod.Weighted, choiceCount: 2, rule, maxCountedBallots });
    // 65538 × 65534 = 4294902492 < 4294967295; 65539 × 65534 = 4294968026.
    expect(() => plan(65538)).not.toThrow();
    expectSuiteError(() => plan(65539), BallotSuiteErrorType.CountLimitExceeded);
  });

  it('count limit: at most params.maxWeight ballots', () => {
    const plan = (maxCountedBallots: number) =>
      planLanternEncoding(TOY, { method: VotingMethod.Plurality, choiceCount: 3, rule: plurality, maxCountedBallots });
    expect(() => plan(W)).not.toThrow();
    expectSuiteError(() => plan(W + 1), BallotSuiteErrorType.CountLimitExceeded);
  });

  it('refuses a per-counter cap a ballot proof cannot carry', () => {
    const rule = contestRuleFor(VotingMethod.Weighted, 2, { maxWeight: 65535n });
    expectSuiteError(
      () => planLanternEncoding(TOY, { method: VotingMethod.Weighted, choiceCount: 2, rule, maxCountedBallots: 2 }),
      BallotSuiteErrorType.CountLimitExceeded,
    );
  });

  it("the suite also applies pq-crypto's validateBallotRule at the same boundary", () => {
    const suite = toySuite();
    const rule = contestRuleFor(VotingMethod.Weighted, 2, { maxWeight: 65534n });
    const check = (maxCountedBallots: number) =>
      suite.assertPollAllowed({ method: VotingMethod.Weighted, choiceCount: 2, rule, maxCountedBallots });
    expect(() => check(65538)).not.toThrow();
    expectSuiteError(() => check(65539), BallotSuiteErrorType.CountLimitExceeded);
    // pq-crypto agrees on the accepted side.
    expect(() =>
      lanternModule.validateBallotRule(TOY, { counters: 2, maxPerCounter: 65534, minSum: 1, maxSum: 65534 }, 65538),
    ).not.toThrow();
  });
});

describe('planLanternDecryption', () => {
  const rule = contestRuleFor(VotingMethod.Plurality, 3);
  const plan = (maxCountedBallots: number) =>
    planLanternEncoding(TOY, { method: VotingMethod.Plurality, choiceCount: 3, rule, maxCountedBallots });

  it('single key at full weight: Q tallies, one reserved for the final tally', () => {
    const p = planLanternDecryption(lanternModule, TOY, plan(W), { kind: 'single' });
    expect(p).toEqual({
      unitsPerTally: UNITS,
      limitUnits: TOY.maxDecryptions * UNITS,
      maxTallies: TOY.maxDecryptions,
      maxIntervalTallies: TOY.maxDecryptions - 1,
    });
  });

  it('prices a smaller contest by its count limit (ceil(2^32 w^2 / W^2))', () => {
    const p = planLanternDecryption(lanternModule, TOY, plan(50), { kind: 'single' });
    expect(p.unitsPerTally).toBe(Math.ceil((UNITS * 2500) / (W * W)));
    expect(p.maxIntervalTallies).toBe(p.maxTallies - 1);
  });

  it('3-of-5 threshold: floor(Q / (N - t + 1)) full-weight tallies per share', () => {
    const p = planLanternDecryption(lanternModule, TOY, plan(W), { kind: 'threshold', parties: 5, threshold: 3 });
    expect(p.limitUnits).toBe(Math.floor((TOY.maxDecryptions * UNITS) / 3));
    expect(p.maxTallies).toBe(5);
    expect(p.maxIntervalTallies).toBe(4);
  });

  it('refuses more trustees than params.maxParties', () => {
    expectSuiteError(
      () => planLanternDecryption(lanternModule, TOY, plan(W), { kind: 'threshold', parties: 9, threshold: 5 }),
      BallotSuiteErrorType.TooManyTrustees,
    );
  });

  it('refuses a contest whose final tally does not fit the budget', () => {
    const tiny = { ...lanternModule, aheKeyLedgerLimit: () => UNITS - 1 };
    expectSuiteError(
      () => planLanternDecryption(tiny, TOY, plan(W), { kind: 'single' }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
  });
});

describe('ledger refusals surface as DecryptionBudgetExceeded', () => {
  let suite: LanternBallotSuite;
  let keys: LanternPollKeys;
  beforeAll(() => {
    suite = toySuite();
    keys = generateLanternPollKeys(suite);
  });

  async function tallyWith(ledger: LanternLedger) {
    const c = lanternContest(suite, keys.pollKey);
    const voter = new TestMember('voter');
    c.poll.vote(voter, c.ballot(voter, [0n, 1n, 0n]));
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    return new LanternPollTallier(suite, keys, ledger).tallyFinalized(list, approvals, verifiers);
  }

  it('a spent budget (reserve resolves false)', async () => {
    const e = await expectSuiteErrorAsync(
      () => tallyWith({ reserve: async () => false }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    expect(e.message).toMatch(/DECRYPTION_LIMIT/);
  });

  it('a failing ledger (reserve throws)', async () => {
    const e = await expectSuiteErrorAsync(
      () =>
        tallyWith({
          reserve: async () => {
            throw new Error('database unavailable');
          },
        }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    expect(e.message).toMatch(/LEDGER/);
  });

  it('the budget plan of a stubbed module that prices tallies above the key limit', async () => {
    const pricey = createLanternBallotSuite(
      { ...lanternModule, aheTallyCost: () => 17 * UNITS },
      { params: TOY, allowInsecureTestParams: true },
    );
    const k = generateLanternPollKeys(pricey);
    const c = lanternContest(pricey, k.pollKey);
    const voter = new TestMember('voter');
    c.poll.vote(voter, c.ballot(voter, [1n, 0n, 0n]));
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    const charges: number[] = [];
    const ledger: LanternLedger = {
      reserve: async (r) => {
        charges.push(r.units);
        return true;
      },
    };
    await expectSuiteErrorAsync(
      () => new LanternPollTallier(pricey, k, ledger).tallyFinalized(list, approvals, verifiers),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    // Refused before any ledger charge.
    expect(charges).toEqual([]);
  });
});
