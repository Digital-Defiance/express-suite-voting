import type { PlatformID } from './platform.js';
import { AggregatedTally } from './aggregated-tally.js';
import { ICheckpointManager } from './checkpoint-manager.js';
import { CheckpointMetadata } from './checkpoint-metadata.js';
import { StateSnapshot } from './state-snapshot.js';

/**
 * Checkpoint manager interface - implemented in node-ecies-lib
 */
export interface ICheckpointManagerExtended<
  TID extends PlatformID = Uint8Array,
> extends ICheckpointManager<TID> {
  saveCheckpoint(tally: AggregatedTally<TID>): Promise<void>;
  loadLatestCheckpoint(): Promise<StateSnapshot<TID> | null>;
  listCheckpoints(): Promise<CheckpointMetadata[]>;
}
