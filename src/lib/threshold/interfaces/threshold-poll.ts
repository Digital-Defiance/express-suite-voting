import type { PlatformID } from '../../interfaces/platform.js';
import type { IPoll } from '../../interfaces/poll.js';
import type { ICeremonyCoordinator } from './ceremony-coordinator.js';
import type { IntervalConfig } from './interval-config.js';
import type { IIntervalScheduler } from './interval-scheduler.js';
import type { IPublicTallyFeed } from './public-tally-feed.js';
import type { ThresholdKeyConfig } from './threshold-key-config.js';

/**
 * Extended poll interface with threshold decryption support.
 */
export interface IThresholdPoll<
  TID extends PlatformID = Uint8Array,
> extends IPoll<TID> {
  /** Threshold configuration */
  readonly thresholdConfig: ThresholdKeyConfig;

  /** Interval configuration */
  readonly intervalConfig: IntervalConfig;

  /** Get the interval scheduler */
  readonly intervalScheduler: IIntervalScheduler<TID>;

  /** Get the ceremony coordinator */
  readonly ceremonyCoordinator: ICeremonyCoordinator<TID>;

  /** Get the public tally feed */
  readonly tallyFeed: IPublicTallyFeed<TID>;

  /** Whether threshold decryption is enabled */
  readonly isThresholdEnabled: true;
}
