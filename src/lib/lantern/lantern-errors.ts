/**
 * Maps pq-crypto AheError codes to voting's BallotSuiteError codes.
 * pq-crypto is never imported: errors are recognized by their string
 * `code` property.
 */
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';

const MAP: Readonly<Record<string, BallotSuiteErrorType>> = Object.freeze({
  WEIGHT_EXCEEDED: BallotSuiteErrorType.TallyWeightExceeded,
  PLAINTEXT_RANGE: BallotSuiteErrorType.CountLimitExceeded,
  CONTEST_MISMATCH: BallotSuiteErrorType.ManifestMismatch,
  DUPLICATE_BALLOT: BallotSuiteErrorType.DuplicateBallot,
  KEY_MISMATCH: BallotSuiteErrorType.KeyMismatch,
  PARAMS_MISMATCH: BallotSuiteErrorType.KeyMismatch,
  DECRYPTION_LIMIT: BallotSuiteErrorType.DecryptionBudgetExceeded,
  LEDGER: BallotSuiteErrorType.DecryptionBudgetExceeded,
  PROOF: BallotSuiteErrorType.MalformedBallot,
  MALFORMED: BallotSuiteErrorType.MalformedBallot,
  UNKNOWN_PARAMS: BallotSuiteErrorType.MalformedBallot,
  INSECURE_PARAMS: BallotSuiteErrorType.MalformedBallot,
});

/** The AheError code of an error, if it has one. */
export function aheErrorCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : undefined;
}

/**
 * Converts an AheError into a BallotSuiteError (keeping it as `cause`).
 * Other errors are returned unchanged. `overrides` replaces the mapping of
 * individual codes.
 */
export function fromAheError(
  error: unknown,
  overrides: Readonly<Record<string, BallotSuiteErrorType>> = {},
): unknown {
  if (error instanceof BallotSuiteError) return error;
  const code = aheErrorCode(error);
  const type = code === undefined ? undefined : (overrides[code] ?? MAP[code]);
  if (type === undefined) return error;
  const detail = error instanceof Error ? error.message : String(code);
  return new BallotSuiteError(type, `Lantern ${code}: ${detail}`, {
    cause: error,
  });
}

/** Runs fn and rethrows AheErrors as BallotSuiteErrors. */
export function withAheErrors<T>(
  fn: () => T,
  overrides?: Readonly<Record<string, BallotSuiteErrorType>>,
): T {
  try {
    return fn();
  } catch (error) {
    throw fromAheError(error, overrides);
  }
}

/** Async variant of {@link withAheErrors}. */
export async function withAheErrorsAsync<T>(
  fn: () => Promise<T>,
  overrides?: Readonly<Record<string, BallotSuiteErrorType>>,
): Promise<T> {
  try {
    return await fn();
  } catch (error) {
    throw fromAheError(error, overrides);
  }
}
