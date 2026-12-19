/**
 * Lantern ballot suite (experimental), reached through an injected
 * pq-crypto `./ahe` module.
 */
export {
  assertLanternAheModule,
  LANTERN_AHE_FUNCTIONS,
  type LanternAheModule,
  type LanternBallot,
  type LanternBallotRule,
  type LanternCiphertext,
  type LanternKeyPair,
  type LanternKeyShare,
  type LanternLedger,
  type LanternLedgerReservation,
  type LanternParams,
  type LanternParseOptions,
  type LanternPartialDecryption,
  type LanternProvenBallotEntry,
  type LanternPublicKey,
  type LanternSecretKey,
  type LanternTally,
  type LanternVerifiablePartial,
  type LanternVerificationKeys,
  type LanternVerifiedCombination,
} from './ahe-module.js';
export {
  asLanternPlan,
  LANTERN_MAX_PER_COUNTER,
  LANTERN_METHODS,
  lanternSupportsMethod,
  planLanternEncoding,
  type LanternEncodingInput,
  type LanternEncodingPlan,
} from './encoding-plan.js';
export {
  checkLanternTrustees,
  planLanternDecryption,
  type LanternDecryptionPlan,
  type LanternKeyMode,
} from './decryption-plan.js';
export { aheErrorCode, fromAheError } from './lantern-errors.js';
export {
  createLanternBallotSuite,
  generateLanternPollKeys,
  lanternCountLimit,
  lanternPollKey,
  type LanternBallotSuite,
  type LanternPollKeys,
  type LanternSuiteOptions,
} from './lantern-suite.js';
export { LanternPollTallier, type LanternTallierKeys } from './lantern-tallier.js';
export {
  LanternThresholdTally,
  type LanternPrepareOptions,
  type LanternThresholdConfig,
  type LanternThresholdOutcome,
  type PreparedLanternTally,
} from './lantern-threshold.js';
