/**
 * Node.js ImmutableAuditLog: entries expose Buffer hash/signature fields.
 */
import { ImmutableAuditLog as CoreAuditLog } from '../lib/audit.js';
import type { AuditEntry } from '../lib/interfaces/index.js';
import type { PlatformID } from '../lib/interfaces/platform.js';

function toBuffer<T extends Uint8Array | undefined>(value: T): T {
  return (value instanceof Uint8Array && !Buffer.isBuffer(value)
    ? Buffer.from(value)
    : value) as T;
}

function entryToBuffer<TID extends PlatformID>(
  entry: AuditEntry<TID>,
): AuditEntry<TID> {
  return {
    ...entry,
    previousHash: toBuffer(entry.previousHash),
    entryHash: toBuffer(entry.entryHash),
    signature: toBuffer(entry.signature),
    voterIdHash: toBuffer(entry.voterIdHash),
  } as AuditEntry<TID>;
}

export class ImmutableAuditLog<
  TID extends PlatformID = Buffer,
> extends CoreAuditLog<TID> {
  override recordPollCreated(
    pollId: TID,
    metadata?: Record<string, unknown>,
  ): AuditEntry<TID> {
    return entryToBuffer(super.recordPollCreated(pollId, metadata));
  }

  override recordVoteCast(
    pollId: TID,
    voterIdHash: Uint8Array,
    metadata?: Record<string, unknown>,
  ): AuditEntry<TID> {
    return entryToBuffer(super.recordVoteCast(pollId, voterIdHash, metadata));
  }

  override recordPollClosed(
    pollId: TID,
    metadata?: Record<string, unknown>,
  ): AuditEntry<TID> {
    return entryToBuffer(super.recordPollClosed(pollId, metadata));
  }

  override getEntries(): readonly AuditEntry<TID>[] {
    return super.getEntries().map(entryToBuffer);
  }

  override getEntriesForPoll(pollId: TID): readonly AuditEntry<TID>[] {
    return super.getEntriesForPoll(pollId).map(entryToBuffer);
  }
}
