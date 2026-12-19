import type { IVotingVoter, PlatformID } from './platform.js';
import { VotingMethod } from '../enumerations/index.js';
import { EncryptedVote } from './encrypted-vote.js';
import { VoteReceipt } from './voting-receipt.js';
import type { BallotSuiteId } from '../suites/ballot-suite-id.js';
import type { IPollKey } from '../suites/ballot-suite.js';
import type { RevotePolicy } from '../contest/manifest.js';
/**
 * Poll interface for vote aggregation and management.
 * Holds encrypted votes and issues receipts, but cannot decrypt votes.
 */
export interface IPoll<TID extends PlatformID = Uint8Array> {
  /** Poll ID */
  readonly id: TID;
  /** Array of choice names */
  readonly choices: ReadonlyArray<string>;
  /** Voting method */
  readonly method: VotingMethod;
  /** The poll's own encryption key and ballot suite */
  readonly pollKey: IPollKey<unknown>;
  /** Ballot suite of every ballot in this poll */
  readonly ballotSuite: BallotSuiteId;
  /** Revote policy (absent means 'reject') */
  readonly revotePolicy?: RevotePolicy;
  /** Digest of the poll's signed contest manifest, if it has one */
  readonly manifestDigest?: Uint8Array;
  /** Whether poll is closed to new votes */
  get isClosed(): boolean;
  /** Total number of unique voters */
  get voterCount(): number;
  /** Poll creation timestamp */
  get createdAt(): number;
  /** Poll closed timestamp (undefined if not closed) */
  get closedAt(): number | undefined;
  /**
   * Get the counted ballot records for tallying, one per voter.
   */
  getEncryptedVotes(): ReadonlyMap<string, EncryptedVote>;
  /**
   * Cast a vote.
   */
  vote(voter: IVotingVoter<TID>, vote: EncryptedVote): VoteReceipt<TID>;
  /**
   * Verify a receipt is valid.
   */
  verifyReceipt(
    voter: IVotingVoter<TID>,
    receipt: VoteReceipt<TID>,
  ): boolean;
  /**
   * Close the poll to new votes.
   */
  close(): void;
}
