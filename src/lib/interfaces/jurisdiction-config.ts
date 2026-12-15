/**
 * Jurisdiction configuration structure for hierarchical voting.
 */
import type { PlatformID } from './platform.js';
import { JurisdictionLevel } from '../enumerations/jurisdictional-level.js';

export interface JurisdictionConfig<TID extends PlatformID = Uint8Array> {
  id: TID;
  name: string;
  level: JurisdictionLevel;
  parentId?: TID;
}
