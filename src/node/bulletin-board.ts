/**
 * Node.js PublicBulletinBoard: returns Buffer-typed entry fields, frozen
 * entry lists and a Buffer export, and adds `getVotes()`.
 */
import { PublicBulletinBoard as CoreBulletinBoard } from '../lib/bulletin-board.js';
import type {
  BulletinBoardBinding,
  BulletinBoardEntry,
  EncryptedVote,
  TallyProof,
} from '../lib/interfaces/index.js';
import type { IVotingAuthority } from '../lib/interfaces/platform.js';

function entryToBuffer(
  entry: BulletinBoardEntry<Buffer>,
): BulletinBoardEntry<Buffer> {
  return {
    ...entry,
    pollId: Buffer.from(entry.pollId),
    voterIdHash: Buffer.from(entry.voterIdHash),
    entryHash: Buffer.from(entry.entryHash),
    signature: Buffer.from(entry.signature),
    merkleRoot: Buffer.from(entry.merkleRoot),
  };
}

export class PublicBulletinBoard extends CoreBulletinBoard<Buffer> {
  constructor(authority: IVotingAuthority<Buffer>) {
    super(authority);
  }

  override publishVote(
    pollId: Buffer,
    encryptedVote: EncryptedVote,
    voterIdHash: Uint8Array,
    binding?: BulletinBoardBinding,
  ): BulletinBoardEntry<Buffer> {
    return entryToBuffer(
      super.publishVote(pollId, encryptedVote, voterIdHash, binding),
    );
  }

  override getEntries(pollId: Buffer): readonly BulletinBoardEntry<Buffer>[] {
    return Object.freeze(super.getEntries(pollId).map(entryToBuffer));
  }

  override getAllEntries(): readonly BulletinBoardEntry<Buffer>[] {
    return Object.freeze(super.getAllEntries().map(entryToBuffer));
  }

  override getTallyProof(pollId: Buffer): TallyProof<Buffer> | undefined {
    const proof = super.getTallyProof(pollId);
    if (!proof) return undefined;
    return {
      ...proof,
      pollId: Buffer.from(proof.pollId),
      votesHash: Buffer.from(proof.votesHash),
      decryptionProof: Buffer.from(proof.decryptionProof),
      signature: Buffer.from(proof.signature),
    };
  }

  override export(): Buffer {
    return Buffer.from(super.export());
  }

  /** Encrypted votes published to the board, for verification. */
  getVotes(): readonly {
    pollId: Buffer;
    encryptedVote: EncryptedVote;
    voterIdHash: Buffer;
  }[] {
    return this.getAllEntries().map((entry) => ({
      pollId: entry.pollId,
      encryptedVote: entry.encryptedVote,
      voterIdHash: Buffer.from(entry.voterIdHash),
    }));
  }
}
