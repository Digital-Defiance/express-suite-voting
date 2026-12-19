import type { PlatformID } from './platform.js';
import type { EncryptedVote } from './encrypted-vote.js';
import { IVoteLogger } from './vote-logger.js';

/**
 * Vote logger interface - implemented in node-ecies-lib
 */
export interface IVoteLoggerExtended<
  TID extends PlatformID = Uint8Array,
> extends IVoteLogger<TID> {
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
