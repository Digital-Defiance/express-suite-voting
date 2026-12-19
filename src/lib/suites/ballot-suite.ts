/**
 * Ballot suite interface (R20: ballot-suite agility).
 *
 * A suite encrypts ballots, parses and checks ballot records at the trust
 * boundary, and (for homomorphic suites) adds ballots into tallies.
 * Decryption is not part of the interface: each suite has its own tallier,
 * because key handling differs (Paillier is synchronous, Lantern needs an
 * asynchronous decryption ledger).
 */
import type { VotingMethod } from '../enumerations/voting-method.js';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import type { BallotSuiteId } from './ballot-suite-id.js';
import type { ContestRule } from '../contest/count-limit.js';

/** How a poll's choices map onto a suite's ciphertexts. */
export interface BallotEncodingPlan {
  readonly ballotSuite: BallotSuiteId;
  readonly method: VotingMethod;
  readonly choiceCount: number;
  /** Number of ciphertexts in each ballot record. */
  readonly ciphertextsPerBallot: number;
  /**
   * `paillier`: one ciphertext per choice. `slots` / `counters`: Lantern
   * packing (single slots or two-slot counters).
   */
  readonly mode: 'paillier' | 'slots' | 'counters';
  /** Largest value a single ballot may put in one counter. */
  readonly perCounterCap: bigint;
}

/** What a suite needs to know about a poll to accept or refuse it. */
export interface PollSuiteCheck {
  readonly method: VotingMethod;
  readonly choiceCount: number;
  /** The poll is marked for a real (binding) election. */
  readonly realElection?: boolean;
  /** Largest weight one ballot may carry (Weighted). */
  readonly maxWeight?: bigint;
  /** Largest number of ballots the contest may count. */
  readonly maxCountedBallots?: number;
  /** The contest's ballot rule (from the signed manifest). */
  readonly rule?: ContestRule;
}
/**
 * What binds the ballots of a tally to their contest: the manifest digest
 * and, per ballot and in the same order, the voter key (or nullifier) the
 * ballot context is derived from (expectedBallotContext).
 */
export interface TallyBinding {
  readonly manifestDigest: Uint8Array;
  readonly voterKeys: readonly Uint8Array[];
}

/**
 * A poll's encryption key together with the suite it belongs to. Poll keys
 * are generated per poll; they are never the authority's member keys.
 */
export interface IPollKey<TPublicKey = unknown> {
  readonly suite: IBallotSuite<TPublicKey, unknown, unknown>;
  readonly publicKey: TPublicKey;
}

/**
 * A ballot suite.
 *
 * @typeParam TPublicKey - the suite's public key type
 * @typeParam TCiphertext - one parsed ciphertext
 * @typeParam TTally - an encrypted running tally
 */
export interface IBallotSuite<TPublicKey, TCiphertext, TTally> {
  readonly id: BallotSuiteId;
  readonly name: string;
  /** Experimental suites refuse polls marked as real elections. */
  readonly experimental: boolean;
  supportsMethod(method: VotingMethod): boolean;
  /**
   * Stable fingerprint of a public key (a hash of its canonical encoding).
   * Contest manifests bind the poll key through it.
   */
  publicKeyFingerprint(publicKey: TPublicKey): Uint8Array;
  /** Throws a BallotSuiteError when the suite refuses the poll. */
  assertPollAllowed(check: PollSuiteCheck): void;
  planEncoding(check: PollSuiteCheck): BallotEncodingPlan;
  /**
   * When true, every ballot carries a validity proof bound to
   * expectedBallotContext(manifestDigest, voterKey). The poll then needs a
   * contest manifest and verifies each ballot's proof when it is cast.
   */
  readonly bindsBallotContext?: boolean;
  /**
   * Encrypts one counter value per choice into a ballot record. Suites that
   * bind ballot contexts need `context`; others ignore it.
   */
  encrypt(
    publicKey: TPublicKey,
    plan: BallotEncodingPlan,
    counters: readonly bigint[],
    context?: Uint8Array,
  ): EncryptedVote;
  /**
   * Identifiers of a ballot's ciphertexts. A poll refuses a ballot that
   * repeats an identifier of a ballot already cast (DuplicateBallot).
   */
  ballotDigests?(
    publicKey: TPublicKey,
    plan: BallotEncodingPlan,
    record: EncryptedVote,
  ): readonly string[];
  /**
   * Parses and validates a ballot record. Throws BallotSuiteError
   * (MalformedBallot, WrongSuite, KeyMismatch) on anything that is not a
   * well-formed ballot for this key and plan.
   */
  parseBallot(
    publicKey: TPublicKey,
    plan: BallotEncodingPlan,
    record: EncryptedVote,
  ): TCiphertext[];
  /**
   * Checks a ballot record, including its validity proof when the suite
   * supports proofs. Returns false instead of throwing.
   */
  verifyBallot(
    publicKey: TPublicKey,
    plan: BallotEncodingPlan,
    record: EncryptedVote,
    context?: Uint8Array,
  ): boolean;
  /**
   * Homomorphically adds ballots into an encrypted tally. Suites that bind
   * ballot contexts need `binding`.
   */
  aggregate?(
    publicKey: TPublicKey,
    plan: BallotEncodingPlan,
    ballots: readonly EncryptedVote[],
    binding?: TallyBinding,
  ): TTally;
  /** Homomorphically adds encrypted tallies. */
  combineTallies?(publicKey: TPublicKey, tallies: readonly TTally[]): TTally;
  /**
   * Reserved for a verifiable mix-net (ranked methods without individual
   * decryption). Absent in the homomorphic suites.
   */
  mix?: never;
}
