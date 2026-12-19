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
  /** Digest of the poll's signed contest manifest, if it has one */
  manifestDigest?: Uint8Array;
  /** Digest of the contest's eligibility policy, if the manifest names one */
  eligibilityPolicyDigest?: Uint8Array;
  /** Eligibility checkpoint of the contest, if the manifest names one */
  eligibilityCheckpoint?: Uint8Array;
}
