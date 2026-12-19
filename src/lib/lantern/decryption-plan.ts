/**
 * Lantern decryption plan: how many tallies of a contest fit in the
 * decryption budget of its key (single key) or of each key share
 * (threshold).
 *
 * Each tally decryption is charged aheTallyCost units per ciphertext:
 * ceil(2^32 w^2 / W^2) for a proven tally of w ballots. The plan prices
 * every tally at the contest's full count limit (w = maxCountedBallots),
 * the most a tally of the contest can cost. pq-crypto 0.6.0 refuses
 * unproven tallies, so there is no unproven price. One final tally is
 * always reserved; the rest of the budget is the interval-tally cap.
 */
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import type { LanternAheModule, LanternParams } from './ahe-module.js';
import type { LanternEncodingPlan } from './encoding-plan.js';
import { withAheErrors } from './lantern-errors.js';

/** Who decrypts: one key, or t of N trustees. */
export type LanternKeyMode =
  | { readonly kind: 'single' }
  | { readonly kind: 'threshold'; readonly parties: number; readonly threshold: number };

/** Result of {@link planLanternDecryption}. */
export interface LanternDecryptionPlan {
  /** Units one tally of the contest costs (at its count limit). */
  readonly unitsPerTally: number;
  /** Units the key (or each share) may spend in total. */
  readonly limitUnits: number;
  /** Tallies that fit in the budget, final tally included. */
  readonly maxTallies: number;
  /** Interval tallies allowed: maxTallies - 1 (one final tally is reserved). */
  readonly maxIntervalTallies: number;
}

/**
 * Throws BallotSuiteError(TooManyTrustees) when a threshold key has more
 * trustees than params.maxParties.
 */
export function checkLanternTrustees(
  params: LanternParams,
  parties: number,
  threshold: number,
): void {
  if (!Number.isSafeInteger(parties) || parties < 1) {
    throw new RangeError('parties must be a positive integer');
  }
  if (parties > params.maxParties) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.TooManyTrustees,
      `${params.name} supports at most ${params.maxParties} trustees, got ${parties}`,
    );
  }
  if (!Number.isSafeInteger(threshold) || threshold < 1 || threshold > parties) {
    throw new RangeError('threshold must be within 1..parties');
  }
}

/**
 * Plans the decryptions of one contest. Throws
 * BallotSuiteError(DecryptionBudgetExceeded) when not even the final tally
 * fits, and TooManyTrustees for parties > params.maxParties.
 */
export function planLanternDecryption(
  ahe: LanternAheModule,
  params: LanternParams,
  plan: LanternEncodingPlan,
  mode: LanternKeyMode,
): LanternDecryptionPlan {
  const limitUnits = withAheErrors(() => {
    if (mode.kind === 'single') return ahe.aheKeyLedgerLimit(params);
    checkLanternTrustees(params, mode.parties, mode.threshold);
    return ahe.aheShareLedgerLimit(params, mode.parties, mode.threshold);
  });
  const perCiphertext = withAheErrors(() =>
    ahe.aheTallyCost(params, { ballots: plan.maxCountedBallots, proven: true }),
  );
  const unitsPerTally = perCiphertext * plan.ciphertextsPerBallot;
  if (!Number.isSafeInteger(unitsPerTally) || unitsPerTally < 1) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.DecryptionBudgetExceeded,
      'tally cost is not a positive safe integer',
    );
  }
  const maxTallies = Math.floor(limitUnits / unitsPerTally);
  if (maxTallies < 1) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.DecryptionBudgetExceeded,
      `one tally costs ${unitsPerTally} units but the budget is ${limitUnits}`,
    );
  }
  return Object.freeze({
    unitsPerTally,
    limitUnits,
    maxTallies,
    maxIntervalTallies: maxTallies - 1,
  });
}
