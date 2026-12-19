/**
 * Errors raised by ballot suites and the suite-aware poll layer.
 *
 * These codes are separate from VotingErrorType, whose members are pinned
 * for compatibility.
 */
export enum BallotSuiteErrorType {
  SuiteRefusesRealElection = 'SuiteRefusesRealElection',
  MethodNotSupported = 'MethodNotSupported',
  MalformedBallot = 'MalformedBallot',
  WrongSuite = 'WrongSuite',
  KeyMismatch = 'KeyMismatch',
  DuplicateBallot = 'DuplicateBallot',
  TallyWeightExceeded = 'TallyWeightExceeded',
  DecryptionBudgetExceeded = 'DecryptionBudgetExceeded',
  CountLimitExceeded = 'CountLimitExceeded',
  ManifestMismatch = 'ManifestMismatch',
  ManifestSignatureInvalid = 'ManifestSignatureInvalid',
  NotFinalized = 'NotFinalized',
  TooManyTrustees = 'TooManyTrustees',
  EligibilityRequired = 'EligibilityRequired',
  Ineligible = 'Ineligible',
}

/** Options accepted by {@link BallotSuiteError}. */
export interface BallotSuiteErrorOptions {
  /** Underlying error, if any */
  cause?: unknown;
}

/**
 * Error raised by a ballot suite. `type` is the stable machine-readable code.
 * The message is human-readable detail and never contains key material or
 * plaintext votes.
 */
export class BallotSuiteError extends Error {
  public readonly type: BallotSuiteErrorType;
  public override readonly cause?: unknown;

  constructor(
    type: BallotSuiteErrorType,
    message?: string,
    options?: BallotSuiteErrorOptions,
  ) {
    super(
      message
        ? `BallotSuiteError: ${type}: ${message}`
        : `BallotSuiteError: ${type}`,
    );
    this.name = 'BallotSuiteError';
    this.type = type;
    if (options?.cause !== undefined) {
      this.cause = options.cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
