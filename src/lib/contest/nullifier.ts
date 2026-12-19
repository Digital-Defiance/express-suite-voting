/**
 * Per-poll vote nullifiers (R17).
 *
 * A voter's credential holds a 32-byte token secret. The nullifier for one
 * poll is a hash of the poll id and that secret, so the same credential
 * yields one stable, unlinkable voter key per poll.
 */
import { sha3_256 } from '@noble/hashes/sha3';
import type { IVotingVoter } from '../interfaces/platform.js';
import { concatBytes, u32be, utf8 } from './bytes.js';

const NULLIFIER_LABEL = utf8('bc/vote-nullifier/v1');

/** Byte length of a credential token secret. */
export const VOTE_TOKEN_SECRET_LENGTH = 32;

/**
 * SHA3-256("bc/vote-nullifier/v1" || u32be(len(pollId)) || pollId || tokenSecret).
 *
 * @throws TypeError when an argument is not a Uint8Array
 * @throws RangeError when tokenSecret is not exactly 32 bytes
 */
export function computeVoteNullifier(
  pollIdBytes: Uint8Array,
  tokenSecret: Uint8Array,
): Uint8Array {
  if (!(pollIdBytes instanceof Uint8Array) || !(tokenSecret instanceof Uint8Array)) {
    throw new TypeError('computeVoteNullifier: arguments must be Uint8Arrays');
  }
  if (tokenSecret.length !== VOTE_TOKEN_SECRET_LENGTH) {
    throw new RangeError(
      `computeVoteNullifier: tokenSecret must be exactly ${VOTE_TOKEN_SECRET_LENGTH} bytes`,
    );
  }
  return sha3_256(
    concatBytes([
      NULLIFIER_LABEL,
      u32be(pollIdBytes.length),
      pollIdBytes,
      tokenSecret,
    ]),
  );
}

/**
 * A voter identified only by its nullifier: `id` and `idBytes` are the
 * same copy of the nullifier bytes.
 */
export function nullifierVoter(nullifier: Uint8Array): IVotingVoter<Uint8Array> {
  if (!(nullifier instanceof Uint8Array) || nullifier.length === 0) {
    throw new TypeError('nullifierVoter: nullifier must be a non-empty Uint8Array');
  }
  const bytes = new Uint8Array(nullifier);
  return Object.freeze({ id: bytes, idBytes: bytes });
}
