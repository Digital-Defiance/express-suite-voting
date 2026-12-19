/**
 * Jurisdiction configuration structure for hierarchical voting.
 */
import type { PlatformID } from './platform.js';

export interface JurisdictionConfig<TID extends PlatformID = Uint8Array> {
  id: TID;
  name: string;
  /**
   * Level of the jurisdiction. Any string; the JurisdictionLevel values
   * ('precinct', 'county', 'state', 'national') are the well-known codes.
   * Local levels such as 'city' or 'school-district' are allowed.
   */
  levelCode: string;
  /** Host reference of the jurisdiction (for example a district id). */
  jurisdictionRef?: string;
  parentId?: TID;
}
