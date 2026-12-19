/**
 * Bulletin board entry structure for published votes.
 */
import type { PlatformID } from './platform.js';
import type { EncryptedVote } from './encrypted-vote.js';

export interface BulletinBoardEntry<TID extends PlatformID = Uint8Array> {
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
  /** Hash of this entry */
  readonly entryHash: Uint8Array;
  /** Authority signature */
  readonly signature: Uint8Array;
}
