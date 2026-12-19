/**
 * Aggregated tally structure for hierarchical vote counting.
 */
import type { PlatformID } from './platform.js';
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
  /** Level code of the jurisdiction (see JurisdictionConfig.levelCode). */
  levelCode: string;
  ballotSuite: BallotSuiteId;
  tally: TTally;
  voterCount: number;
  timestamp: number;
  childJurisdictions?: TID[];
  /** Contest manifest digest every counted ballot belongs to, if known. */
  manifestDigest?: Uint8Array;
}
