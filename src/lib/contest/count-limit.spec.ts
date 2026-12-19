import { generateRandomKeysSync } from 'paillier-bigint';
import { VotingMethod } from '../enumerations/voting-method.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { paillierPollKey } from '../suites/paillier-suite.js';
import {
  checkContestCountLimit,
  contestRuleFor,
  COUNTER_MODULUS,
  SLOT_MODULUS,
} from './count-limit.js';
import { createContest } from './manifest.js';

function expectLimit(fn: () => void): void {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BallotSuiteError);
    expect((e as BallotSuiteError).type).toBe(
      BallotSuiteErrorType.CountLimitExceeded,
    );
    return;
  }
  throw new Error('expected CountLimitExceeded');
}

describe('checkContestCountLimit', () => {
  it('has the exact moduli', () => {
    expect(COUNTER_MODULUS).toBe(4_294_967_295n);
    expect(SLOT_MODULUS).toBe(65_535n);
  });

  describe.each([
    ['counters', COUNTER_MODULUS],
    ['single slots', SLOT_MODULUS],
  ])('%s modulus', (_name, modulus) => {
    const at = Number(modulus);
    const limit = (maxCountedBallots: number) => ({
      maxCountedBallots,
      perCounterCap: 1n,
      maxSum: 1n,
      modulus,
    });

    it('accepts a total just below the modulus', () => {
      expect(() => checkContestCountLimit(limit(at - 1))).not.toThrow();
    });
    it('refuses a total exactly at the modulus', () => {
      expectLimit(() => checkContestCountLimit(limit(at)));
    });
    it('refuses a total above the modulus', () => {
      expectLimit(() => checkContestCountLimit(limit(at + 1)));
    });
  });

  it('uses min(perCounterCap, maxSum) with exact bigint arithmetic', () => {
    // 10 × 429,496,729 = 4,294,967,290 < 2^32 - 1
    expect(() =>
      checkContestCountLimit({
        maxCountedBallots: 429_496_729,
        perCounterCap: 10n,
        maxSum: 100n,
        modulus: COUNTER_MODULUS,
      }),
    ).not.toThrow();
    // 10 × 429,496,730 = 4,294,967,300 >= 2^32 - 1
    expectLimit(() =>
      checkContestCountLimit({
        maxCountedBallots: 429_496_730,
        perCounterCap: 10n,
        maxSum: 100n,
        modulus: COUNTER_MODULUS,
      }),
    );
    // maxSum 3 below the cap: 3 × 21,845 = 65,535 is at the slot modulus
    expectLimit(() =>
      checkContestCountLimit({
        maxCountedBallots: 21_845,
        perCounterCap: 10n,
        maxSum: 3n,
        modulus: SLOT_MODULUS,
      }),
    );
    expect(() =>
      checkContestCountLimit({
        maxCountedBallots: 21_844,
        perCounterCap: 10n,
        maxSum: 3n,
        modulus: SLOT_MODULUS,
      }),
    ).not.toThrow();
  });

  it('enforces maxCountedBallots <= maxWeight when given', () => {
    const base = {
      perCounterCap: 1n,
      maxSum: 1n,
      modulus: COUNTER_MODULUS,
      maxWeight: 1000n,
    };
    expect(() =>
      checkContestCountLimit({ ...base, maxCountedBallots: 1000 }),
    ).not.toThrow();
    expectLimit(() => checkContestCountLimit({ ...base, maxCountedBallots: 1001 }));
  });

  it('refuses a non-positive or unsafe ballot count', () => {
    const base = { perCounterCap: 1n, maxSum: 1n, modulus: COUNTER_MODULUS };
    for (const n of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN]) {
      expectLimit(() => checkContestCountLimit({ ...base, maxCountedBallots: n }));
    }
  });
});

describe('contestRuleFor', () => {
  it.each([
    [VotingMethod.Plurality, {}, 1n, 1n, 1n],
    [VotingMethod.YesNo, {}, 1n, 1n, 1n],
    [VotingMethod.Approval, {}, 1n, 1n, 4n],
    [VotingMethod.Score, {}, 10n, 0n, 40n],
    [VotingMethod.Score, { maxScore: 5n }, 5n, 0n, 20n],
    [VotingMethod.Borda, {}, 4n, 1n, 10n],
    [VotingMethod.Weighted, { maxWeight: 50n }, 50n, 1n, 50n],
  ])('%s %o', (method, opts, cap, minSum, maxSum) => {
    expect(contestRuleFor(method, 4, opts)).toEqual({
      perCounterCap: cap,
      minSum,
      maxSum,
    });
  });

  it('needs maxWeight for Weighted', () => {
    expect(() => contestRuleFor(VotingMethod.Weighted, 3)).toThrow(/maxWeight/);
  });
});

describe('createContest count limit', () => {
  const keys = generateRandomKeysSync(256);
  const input = {
    electionId: Uint8Array.of(1),
    contestId: Uint8Array.of(2),
    choices: ['Yes', 'No'],
    method: VotingMethod.Plurality,
    pollKey: paillierPollKey(keys.publicKey),
  };

  it('checks the limit at creation', () => {
    expect(() =>
      createContest({
        ...input,
        maxCountedBallots: 65_534,
        countLimit: { modulus: SLOT_MODULUS },
      }),
    ).not.toThrow();
    expectLimit(() =>
      createContest({
        ...input,
        maxCountedBallots: 65_535,
        countLimit: { modulus: SLOT_MODULUS },
      }),
    );
    expectLimit(() =>
      createContest({
        ...input,
        maxCountedBallots: 11,
        countLimit: { modulus: COUNTER_MODULUS, maxWeight: 10n },
      }),
    );
  });
});
