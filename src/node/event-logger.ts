/**
 * Node.js PollEventLogger: `export()` returns a Buffer.
 */
import { PollEventLogger as CoreEventLogger } from '../lib/event-logger.js';
import type { PlatformID } from '../lib/interfaces/platform.js';

export class PollEventLogger<
  TID extends PlatformID = Buffer,
> extends CoreEventLogger<TID> {
  override export(): Buffer {
    return Buffer.from(super.export());
  }
}
