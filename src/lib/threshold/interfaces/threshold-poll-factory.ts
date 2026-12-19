import type { IVotingAuthority } from '../../interfaces/platform.js';
import type { PlatformID } from '../../interfaces/platform.js';
import type { VotingMethod } from '../../enumerations/index.js';
import type { IPoll } from '../../interfaces/poll.js';
import type { IPollKey } from '../../suites/ballot-suite.js';
import type { IThresholdPoll } from './threshold-poll.js';
import type { ThresholdPollConfig } from './threshold-poll-config.js';

/**
 * Interface for creating threshold-enabled polls.
 */
export interface IThresholdPollFactory<TID extends PlatformID = Uint8Array> {
  /** Create a threshold-enabled poll */
  createThresholdPoll(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    thresholdConfig: ThresholdPollConfig<TID>,
  ): IThresholdPoll<TID>;

  /** Create a standard poll (backward compatible) */
  createStandardPoll(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    pollKey: IPollKey<unknown>,
  ): IPoll<TID>;
}
