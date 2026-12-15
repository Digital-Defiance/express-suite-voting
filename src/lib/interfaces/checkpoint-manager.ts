/**
 * Checkpoint manager interface for saving and loading vote tallies.
 */
import type { PlatformID } from './platform.js';
import { AggregatedTally } from './aggregated-tally.js';

export interface ICheckpointManager<TID extends PlatformID = Uint8Array> {
  saveCheckpoint(tally: AggregatedTally<TID>): Promise<void>;
  loadLatestCheckpoint(): Promise<unknown | null>;
  listCheckpoints(): Promise<unknown[]>;
}
