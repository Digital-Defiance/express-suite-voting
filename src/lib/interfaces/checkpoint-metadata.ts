/**
 * Checkpoint metadata structure for tally snapshots.
 */
import { JurisdictionLevel } from '../enumerations/index.js';

export interface CheckpointMetadata {
  jurisdictionId: string;
  level: JurisdictionLevel;
  voterCount: number;
  timestamp: number;
  checkpointNumber: number;
}
