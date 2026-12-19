/**
 * Contest count limit (external review finding 1).
 *
 * A homomorphic tally is a sum reduced modulo the plaintext modulus. It is
 * correct only while the largest possible total stays below that modulus,
 * so a contest fixes the largest number of ballots it may count, and that
 * number times the largest value one ballot can add to a counter must stay
 * below the modulus. All arithmetic is exact (bigint).
 */
import { VotingMethod } from '../enumerations/voting-method.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';

/** Plaintext modulus of a two-slot Lantern counter: 2^32 - 1. */
export const COUNTER_MODULUS = 4_294_967_295n;
/** Plaintext modulus bound of a single Lantern slot. */
export const SLOT_MODULUS = 65_535n;

/** Inputs to {@link checkContestCountLimit}. */
export interface ContestCountLimit {
  /** Largest number of ballots the contest may count. */
  readonly maxCountedBallots: number;
  /** Largest value one ballot may put in one counter. */
  readonly perCounterCap: bigint;
  /** Largest sum of one ballot's counters. */
  readonly maxSum: bigint;
  /**
   * Plaintext modulus: COUNTER_MODULUS for counters, SLOT_MODULUS for single
   * slots, n for Paillier.
   */
  readonly modulus: bigint;
  /** Suite bound on the number of ballots in one tally (Lantern W). */
  readonly maxWeight?: bigint;
}

/** Ballot rule of a contest: bounds on one ballot's counters. */
export interface ContestRule {
  readonly perCounterCap: bigint;
  readonly minSum: bigint;
  readonly maxSum: bigint;
}

/** Options for {@link contestRuleFor}. */
export interface ContestRuleOptions {
  /** Highest score (Score, STAR). Default 10. */
  readonly maxScore?: bigint;
  /** Largest ballot weight (Weighted, Quadratic). Required for those methods. */
  readonly maxWeight?: bigint;
}

function limitError(message: string): BallotSuiteError {
  return new BallotSuiteError(BallotSuiteErrorType.CountLimitExceeded, message);
}

/**
 * Throws BallotSuiteError(CountLimitExceeded) unless
 * maxCountedBallots × min(perCounterCap, maxSum) < modulus and, when
 * maxWeight is given, maxCountedBallots ≤ maxWeight.
 */
export function checkContestCountLimit(limit: ContestCountLimit): void {
  const { maxCountedBallots, perCounterCap, maxSum, modulus, maxWeight } = limit;
  if (!Number.isSafeInteger(maxCountedBallots) || maxCountedBallots < 1) {
    throw limitError('maxCountedBallots must be a positive safe integer');
  }
  for (const [name, v] of [
    ['perCounterCap', perCounterCap],
    ['maxSum', maxSum],
    ['modulus', modulus],
  ] as const) {
    if (typeof v !== 'bigint' || v < 0n) {
      throw limitError(`${name} must be a non-negative bigint`);
    }
  }
  if (modulus === 0n) throw limitError('modulus must be positive');
  const ballots = BigInt(maxCountedBallots);
  const perBallot = perCounterCap < maxSum ? perCounterCap : maxSum;
  if (ballots * perBallot >= modulus) {
    throw limitError(
      `${maxCountedBallots} ballots × ${perBallot} per counter must stay below ${modulus}`,
    );
  }
  if (maxWeight !== undefined) {
    if (typeof maxWeight !== 'bigint' || maxWeight < 0n) {
      throw limitError('maxWeight must be a non-negative bigint');
    }
    if (ballots > maxWeight) {
      throw limitError(
        `${maxCountedBallots} ballots exceed the suite limit of ${maxWeight}`,
      );
    }
  }
}

/**
 * The ballot rule the vote encoder produces for a method:
 * - Plurality, YesNo, YesNoAbstain, Supermajority, TwoRound, Consensus:
 *   cap 1, sum exactly 1;
 * - Approval: cap 1, sum 1..choiceCount;
 * - Score, STAR: cap maxScore (default 10), sum 0..choiceCount × maxScore;
 * - Borda, RankedChoice, STV: cap choiceCount, sum 1..choiceCount(choiceCount+1)/2;
 * - Weighted, Quadratic: cap maxWeight (required), sum 1..maxWeight;
 * - ConsentBased: cap 1, sum -1..1.
 */
export function contestRuleFor(
  method: VotingMethod,
  choiceCount: number,
  opts: ContestRuleOptions = {},
): ContestRule {
  if (!Number.isSafeInteger(choiceCount) || choiceCount < 2) {
    throw new RangeError('contestRuleFor: choiceCount must be an integer >= 2');
  }
  const n = BigInt(choiceCount);
  switch (method) {
    case VotingMethod.Plurality:
    case VotingMethod.YesNo:
    case VotingMethod.YesNoAbstain:
    case VotingMethod.Supermajority:
    case VotingMethod.TwoRound:
    case VotingMethod.Consensus:
      return { perCounterCap: 1n, minSum: 1n, maxSum: 1n };
    case VotingMethod.Approval:
      return { perCounterCap: 1n, minSum: 1n, maxSum: n };
    case VotingMethod.Score:
    case VotingMethod.STAR: {
      const maxScore = opts.maxScore ?? 10n;
      if (maxScore < 1n) throw new RangeError('maxScore must be positive');
      return { perCounterCap: maxScore, minSum: 0n, maxSum: n * maxScore };
    }
    case VotingMethod.Borda:
    case VotingMethod.RankedChoice:
    case VotingMethod.STV:
      return { perCounterCap: n, minSum: 1n, maxSum: (n * (n + 1n)) / 2n };
    case VotingMethod.Weighted:
    case VotingMethod.Quadratic: {
      const w = opts.maxWeight;
      if (w === undefined || w < 1n) {
        throw new RangeError(`maxWeight is required for ${method} contests`);
      }
      return { perCounterCap: w, minSum: 1n, maxSum: w };
    }
    case VotingMethod.ConsentBased:
      return { perCounterCap: 1n, minSum: -1n, maxSum: 1n };
    default:
      throw new RangeError(`unknown voting method ${String(method)}`);
  }
}
