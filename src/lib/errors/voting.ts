import { VotingErrorType } from '../enumerations/voting-error-type.js';

/**
 * Options accepted by {@link VotingError}.
 */
export interface VotingErrorOptions {
  /** Underlying error, if any */
  cause?: unknown;
}

/**
 * Error class for voting-related operations.
 *
 * `type` is the stable machine-readable code. Messages never include key
 * material.
 */
export class VotingError extends Error {
  public readonly type: VotingErrorType;
  public override readonly cause?: unknown;

  /**
   * @param type - The type of error that occurred
   * @param options - Optional error configuration
   * @param _replacements - Accepted for call-site compatibility; unused
   */
  constructor(
    type: VotingErrorType,
    options?: VotingErrorOptions,
    _replacements?: Record<string, string | number>,
  ) {
    super(`VotingError: ${type}`);
    this.name = 'VotingError';
    this.type = type;
    if (options?.cause !== undefined) {
      this.cause = options.cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
