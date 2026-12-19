import type { PlatformID } from './platform.js';
import type { IPoll } from './poll.js';
import type { PollResults } from './poll-results.js';
import type {
  FinalizedBallotList,
  FinalizedListApproval,
  FinalizedListVerifier,
} from '../contest/finalize.js';

/**
 * Poll tallier interface for decrypting and tallying votes.
 * Holds private key and can decrypt results after poll closes.
 */
export interface IPollTallier<TID extends PlatformID = Uint8Array> {
  /**
   * Tally votes and determine winner(s).
   * Automatically selects appropriate tallying algorithm based on poll's voting method.
   * @param poll - Poll to tally
   * @returns Poll results
   * @throws Error if poll is not closed
   */
  tally(poll: IPoll<TID>): PollResults;
  /**
   * Tally a finalized ballot list approved by at least `threshold` of
   * the given verifiers (optional: suites may provide it).
   */
  tallyFinalized?(
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    verifiers: ReadonlyMap<number, FinalizedListVerifier>,
    threshold?: number,
  ): PollResults;
}
