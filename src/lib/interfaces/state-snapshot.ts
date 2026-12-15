/**
 * State snapshot structure for checkpoint persistence.
 */
import type { PlatformID } from './platform.js';
import { AggregatedTally } from './aggregated-tally.js';
import { CheckpointMetadata } from './checkpoint-metadata.js';

export interface StateSnapshot<TID extends PlatformID = Uint8Array> {
  metadata: CheckpointMetadata;
  tally: AggregatedTally<TID>;
  voteLog: Uint8Array;
}
