/**
 * Aggregated tally structure for hierarchical vote counting.
 */
import type { PlatformID } from './platform.js';
import { JurisdictionLevel } from '../enumerations/jurisdictional-level.js';
import type { BallotSuiteId } from '../suites/ballot-suite-id.js';
/**
 * An encrypted tally for one jurisdiction. `tally` is the suite's encrypted
 * tally type (Paillier: PaillierTally).
 */
export interface AggregatedTally<
  TID extends PlatformID = Uint8Array,
  TTally = unknown,
> {
  jurisdictionId: TID;
  level: JurisdictionLevel;
  ballotSuite: BallotSuiteId;
  tally: TTally;
  voterCount: number;
  timestamp: number;
  childJurisdictions?: TID[];
}
