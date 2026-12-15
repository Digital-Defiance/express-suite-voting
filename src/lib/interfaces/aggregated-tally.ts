/**
 * Aggregated tally structure for hierarchical vote counting.
 */
import type { PlatformID } from './platform.js';
import { JurisdictionLevel } from '../enumerations/jurisdictional-level.js';

export interface AggregatedTally<TID extends PlatformID = Uint8Array> {
  jurisdictionId: TID;
  level: JurisdictionLevel;
  encryptedTallies: bigint[];
  voterCount: number;
  timestamp: number;
  childJurisdictions?: TID[];
}
