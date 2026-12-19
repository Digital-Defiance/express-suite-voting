import type { BallotSuiteId } from '../suites/ballot-suite-id.js';
/**
 * An encrypted ballot record.
 *
 * The record carries only ciphertexts and the suite they belong to. It has
 * no plaintext fields: the choice, weight or ranking exists only inside the
 * ciphertexts. Each suite defines the ciphertext encoding (Paillier: one
 * fixed-width big-endian ciphertext per choice).
 */
export interface EncryptedVote {
  /** Ballot suite that produced the ciphertexts. */
  readonly ballotSuite: BallotSuiteId;
  /** Suite-encoded ciphertexts. */
  readonly ciphertexts: readonly Uint8Array[];
  /** Ballot validity proof, for suites that support one. */
  readonly proof?: Uint8Array;
}
