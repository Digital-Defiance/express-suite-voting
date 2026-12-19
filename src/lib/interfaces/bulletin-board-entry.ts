/**
 * Bulletin board entry structure for published votes.
 */
import type { PlatformID } from './platform.js';
import type { EncryptedVote } from './encrypted-vote.js';

/** Contest and eligibility digests a published ballot is bound to. */
export interface BulletinBoardBinding {
  /** Digest of the contest's signed manifest */
  readonly manifestDigest?: Uint8Array;
  /** Digest of the contest's eligibility policy */
  readonly eligibilityPolicyDigest?: Uint8Array;
  /** Eligibility checkpoint the voter was checked against */
  readonly eligibilityCheckpoint?: Uint8Array;
}

export interface BulletinBoardEntry<TID extends PlatformID = Uint8Array>
  extends BulletinBoardBinding {
  /** Sequence number (monotonically increasing) */
  readonly sequence: number;
  /** Microsecond-precision timestamp */
  readonly timestamp: number;
  /** Poll identifier */
  readonly pollId: TID;
  /** Encrypted ballot record */
  readonly encryptedVote: EncryptedVote;
  /** Hash of voter ID (anonymized) */
  readonly voterIdHash: Uint8Array;
  /** Merkle root of all entries up to this point */
  readonly merkleRoot: Uint8Array;
  /** Hash of this entry (covers the binding digests) */
  readonly entryHash: Uint8Array;
  /** Authority signature */
  readonly signature: Uint8Array;
}
