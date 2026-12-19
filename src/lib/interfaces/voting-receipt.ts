import type { PlatformID } from './platform.js';
import type { BallotSuiteId } from '../suites/ballot-suite-id.js';
/**
 * Cryptographically signed receipt proving a vote was cast.
 * Can be used to verify participation without revealing vote content.
 */
export interface VoteReceipt<TID extends PlatformID = Uint8Array> {
  /** Unique identifier of the voter */
  voterId: TID;
  /** Unique identifier of the poll */
  pollId: TID;
  /** Unix timestamp when vote was cast */
  timestamp: number;
  /** Ballot suite of the receipted ballot */
  ballotSuite: BallotSuiteId;
  /** SHA-256 over the suite id and the length-prefixed ciphertexts */
  ballotHash: Uint8Array;
  /** Cryptographic signature from poll authority */
  signature: Uint8Array;
  /** Random nonce for uniqueness */
  nonce: Uint8Array;
}
