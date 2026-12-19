/**
 * Vote logger interface for recording encrypted votes.
 */
import type { PlatformID } from './platform.js';
import type { EncryptedVote } from './encrypted-vote.js';
export interface IVoteLogger<TID extends PlatformID = Uint8Array> {
  appendVote(
    voterId: TID,
    encryptedVote: EncryptedVote,
    timestamp: number,
  ): Promise<void>;
  getVoteCount(): number;
  replayVotes(): AsyncGenerator<{
    voterId: TID;
    encryptedVote: EncryptedVote;
    timestamp: number;
  }>;
}
