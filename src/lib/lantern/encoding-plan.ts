/**
 * Lantern encoding plan: how a contest's choices map onto Lantern
 * ciphertexts.
 *
 * pq-crypto 0.6.0 decrypts only proven tallies, and a ballot validity proof
 * covers exactly one ciphertext of two-slot counters (modulus 2^32 - 1,
 * slots / 2 counters per ciphertext). So every Lantern ballot is one
 * proven ciphertext with one counter per choice, and a contest has at most
 * slots / 2 choices (16 at U4608). Single-slot packing (modulus 65535 or
 * 65537) has no proof and could never be decrypted, so it is not offered.
 */
import { VotingMethod } from '../enumerations/voting-method.js';
import type { BallotEncodingPlan } from '../suites/ballot-suite.js';
import { BallotSuiteId } from '../suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import {
  checkContestCountLimit,
  COUNTER_MODULUS,
  type ContestRule,
} from '../contest/count-limit.js';
import type { LanternBallotRule, LanternParams } from './ahe-module.js';

/**
 * Methods Lantern tallies homomorphically (review Q6). Every other method
 * needs individual decryption or a shuffle and stays on the Paillier path.
 */
export const LANTERN_METHODS: readonly VotingMethod[] = Object.freeze([
  VotingMethod.Plurality,
  VotingMethod.YesNo,
  VotingMethod.YesNoAbstain,
  VotingMethod.Supermajority,
  VotingMethod.Approval,
  VotingMethod.Score,
  VotingMethod.Weighted,
  VotingMethod.Borda,
]);

/** Largest per-counter value a Lantern ballot proof accepts. */
export const LANTERN_MAX_PER_COUNTER = 65534;

/** Encoding plan of a Lantern contest. */
export interface LanternEncodingPlan extends BallotEncodingPlan {
  readonly mode: 'counters';
  /** The ballot validity rule every ballot is proven under. */
  readonly rule: LanternBallotRule;
  /** The contest's count limit (from the manifest). */
  readonly maxCountedBallots: number;
  /** Counters one ciphertext holds: slots / 2. */
  readonly countersPerCiphertext: number;
}

/** Inputs to {@link planLanternEncoding}. */
export interface LanternEncodingInput {
  readonly method: VotingMethod;
  readonly choiceCount: number;
  /** The contest's ballot rule (manifest.rule). */
  readonly rule: ContestRule;
  /** The contest's count limit (manifest.maxCountedBallots). */
  readonly maxCountedBallots: number;
}

function smallInt(name: string, v: bigint, min: bigint, max: bigint): number {
  if (typeof v !== 'bigint' || v < min || v > max) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.CountLimitExceeded,
      `Lantern rule ${name} must be within ${min}..${max}`,
    );
  }
  return Number(v);
}

/** Whether Lantern tallies this method. */
export function lanternSupportsMethod(method: VotingMethod): boolean {
  return LANTERN_METHODS.includes(method);
}

/**
 * Plans a Lantern contest. Throws BallotSuiteError:
 * - MethodNotSupported for methods outside {@link LANTERN_METHODS} and for
 *   more choices than one ciphertext holds (slots / 2);
 * - CountLimitExceeded when maxCountedBallots × min(perCounterCap, maxSum)
 *   reaches 2^32 - 1, when maxCountedBallots exceeds params.maxWeight, or
 *   when the rule is outside what a ballot proof accepts (perCounterCap
 *   1..65534, sums 0..choiceCount × perCounterCap).
 */
export function planLanternEncoding(
  params: LanternParams,
  input: LanternEncodingInput,
): LanternEncodingPlan {
  const { method, choiceCount, rule, maxCountedBallots } = input;
  if (!lanternSupportsMethod(method)) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MethodNotSupported,
      `Lantern does not tally ${String(method)}; use the Paillier suite`,
    );
  }
  const perCiphertext = Math.floor(params.slots / 2);
  if (
    !Number.isSafeInteger(choiceCount) ||
    choiceCount < 2 ||
    choiceCount > perCiphertext
  ) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MethodNotSupported,
      `a Lantern ballot holds 2..${perCiphertext} choices (one proven ciphertext)`,
    );
  }
  checkContestCountLimit({
    maxCountedBallots,
    perCounterCap: rule.perCounterCap,
    maxSum: rule.maxSum,
    modulus: COUNTER_MODULUS,
    maxWeight: BigInt(params.maxWeight),
  });
  const maxPerCounter = smallInt(
    'perCounterCap',
    rule.perCounterCap,
    1n,
    BigInt(LANTERN_MAX_PER_COUNTER),
  );
  const reach = BigInt(choiceCount) * rule.perCounterCap;
  const maxSum = smallInt('maxSum', rule.maxSum, 0n, reach);
  const minSum = smallInt('minSum', rule.minSum, 0n, rule.maxSum);
  return Object.freeze({
    ballotSuite: BallotSuiteId.LanternU4608,
    method,
    choiceCount,
    ciphertextsPerBallot: 1,
    mode: 'counters' as const,
    perCounterCap: rule.perCounterCap,
    rule: Object.freeze({ counters: choiceCount, maxPerCounter, minSum, maxSum }),
    maxCountedBallots,
    countersPerCiphertext: perCiphertext,
  });
}

/** Narrows a plan to a Lantern plan, or throws MalformedBallot. */
export function asLanternPlan(plan: BallotEncodingPlan): LanternEncodingPlan {
  const p = plan as Partial<LanternEncodingPlan> | undefined;
  if (
    p?.ballotSuite !== BallotSuiteId.LanternU4608 ||
    p.mode !== 'counters' ||
    p.rule === undefined ||
    p.maxCountedBallots === undefined
  ) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'not a Lantern encoding plan (use the poll encodingPlan)',
    );
  }
  return p as LanternEncodingPlan;
}
