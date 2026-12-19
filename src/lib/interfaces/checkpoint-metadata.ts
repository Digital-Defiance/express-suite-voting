/**
 * Checkpoint metadata structure for tally snapshots.
 */
export interface CheckpointMetadata {
  jurisdictionId: string;
  /** Level code of the jurisdiction (see JurisdictionConfig.levelCode). */
  levelCode: string;
  voterCount: number;
  timestamp: number;
  checkpointNumber: number;
}
