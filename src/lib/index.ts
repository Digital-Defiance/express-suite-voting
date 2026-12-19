/**
 * Secure Voting System
 *
 * Backend-neutral voting system with:
 * - True Ranked Choice Voting (IRV)
 * - Weighted voting
 * - Borda count
 * - Approval voting
 * - Plurality voting
 * - Proper role separation (Poll vs Tallier)
 * - Homomorphic encryption for privacy
 * - U.S. scale hierarchical aggregation
 *
 * @example
 * ```typescript
 * import { PollFactory, VoteEncoder, PollTallier } from '@digitaldefiance/express-suite-voting';
 *
 * // Each poll gets its own random key (never a member key)
 * const keys = await generatePaillierPollKeys();
 * const pollKey = paillierPollKey(keys.publicKey);
 *
 * // Authority creates poll
 * const poll = PollFactory.createRankedChoice(
 *   ['Alice', 'Bob', 'Charlie'],
 *   authority,
 *   { pollKey },
 * );
 *
 * // Voters cast votes
 * const encoder = new VoteEncoder(pollKey);
 * const vote = encoder.encodeRankedChoice([1, 0, 2], 3);
 * const receipt = poll.vote(voter, vote);
 *
 * // Close and tally
 * poll.close();
 * const tallier = new PollTallier(authority, keys.privateKey, keys.publicKey);
 * const results = tallier.tally(poll);
 * ```
 */

export { Poll, type PollOptions } from './poll-core.js';
export { PollTallier } from './tallier.js';
export { VoteEncoder, type VoteEncoderOptions } from './encoder.js';
export { PollFactory, type PollFactoryOptions } from './factory.js';
export * from './method-results.js';
// Ballot suites
export { BallotSuiteId } from './suites/ballot-suite-id.js';
export {
  BallotSuiteError,
  BallotSuiteErrorType,
  type BallotSuiteErrorOptions,
} from './suites/errors.js';
export type {
  BallotEncodingPlan,
  IBallotSuite,
  IPollKey,
  PollSuiteCheck,
  TallyBinding,
} from './suites/ballot-suite.js';
export {
  paillierSuite,
  paillierPollKey,
  generatePaillierPollKeys,
  paillierCiphertextToBytes,
  paillierCiphertextWidth,
  paillierTallySums,
  paillierKeyFingerprint,
  type PaillierTally,
} from './suites/paillier-suite.js';
export {
  ballotHash,
  copyBallotRecord,
  decodeBallotRecord,
  encodeBallotRecord,
} from './suites/record-encoding.js';
export { VotingSecurityValidator, VOTING_SECURITY } from './security.js';
export { ImmutableAuditLog } from './audit.js';
export { PublicBulletinBoard } from './bulletin-board.js';
export { PollEventLogger } from './event-logger.js';
export {
  PrecinctAggregator,
  CountyAggregator,
  StateAggregator,
  NationalAggregator,
  JurisdictionAggregator,
  type JurisdictionAggregatorOptions,
} from './hierarchical-aggregator.js';
// Contest manifests, eligibility, nullifiers, count limits, finalization
export * from './contest/index.js';
export { BatchVoteProcessor } from './persistent-state.js';

// Re-export enumerations
export * from './enumerations/index.js';

// Re-export interfaces (types only). VOTING is a runtime constant, so it needs an explicit value export.
export type * from './interfaces/index.js';
export { VOTING } from './interfaces/voting-consts.js';

// Re-export threshold voting module
export * from './threshold/index.js';
// Voting service (async, runtime-neutral), isolated Paillier keys, errors
export * from './voting.service.js';
export {
  generatePaillierKeyPairFromSeed,
  PAILLIER_KEYGEN_DEFAULTS,
  type PaillierKeygenOptions,
} from './paillier-keygen.js';
export { IsolatedPublicKey } from './isolated-public.js';
export { IsolatedPrivateKey } from './isolated-private.js';
export { VotingError } from './errors/voting.js';
