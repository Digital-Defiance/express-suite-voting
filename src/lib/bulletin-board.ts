/**
 * Public Bulletin Board for Government-Grade Voting
 * Implements requirement 1.2: Append-only, publicly verifiable vote publication
 */
import type { PlatformID, IVotingAuthority } from './interfaces/platform.js';
import { IVotingIdProvider } from './interfaces/platform.js';
import { BulletinBoard } from './interfaces/bulletin-board.js';
import { sha256 } from '@noble/hashes/sha2';
import type {
  BulletinBoardBinding,
  BulletinBoardEntry,
} from './interfaces/bulletin-board-entry.js';
import { TallyProof } from './interfaces/tally-proof.js';
import type { EncryptedVote } from './interfaces/encrypted-vote.js';
import {
  copyBallotRecord as copyRecord,
  encodeBallotRecord,
} from './suites/record-encoding.js';
import { optionalBytes } from './contest/bytes.js';

const BINDING_KEYS = [
  'manifestDigest',
  'eligibilityPolicyDigest',
  'eligibilityCheckpoint',
] as const;

/** Copies the binding digests that are present (rejects non-byte values). */
function copyBinding(
  binding: BulletinBoardBinding | undefined,
): BulletinBoardBinding {
  const out: { -readonly [K in keyof BulletinBoardBinding]: Uint8Array } = {};
  for (const key of BINDING_KEYS) {
    const v = binding?.[key];
    if (v === undefined) continue;
    if (!(v instanceof Uint8Array)) {
      throw new TypeError(`bulletin board binding ${key} must be a Uint8Array`);
    }
    out[key] = new Uint8Array(v);
  }
  return out;
}

/**
 * Append-only public bulletin board with cryptographic verification
 */
export class PublicBulletinBoard<
  TID extends PlatformID = Uint8Array,
> implements BulletinBoard<TID> {
  private readonly entries: BulletinBoardEntry<TID>[] = [];
  private readonly tallyProofs = new Map<string, TallyProof<TID>>();
  private readonly authority: IVotingAuthority<TID>;
  private readonly idProvider: IVotingIdProvider<TID>;
  private sequence = 0;

  constructor(authority: IVotingAuthority<TID>, idProvider?: IVotingIdProvider<TID>) {
    if (!authority) {
      throw new Error('PublicBulletinBoard requires an authority member');
    }
    this.authority = authority;
    // Use provided idProvider or fall back to authority's idProvider
    this.idProvider = idProvider || authority.idProvider;
  }

  /**
   * Create a PublicBulletinBoard using the authority's idProvider
   */
  static fromAuthority<TID extends PlatformID>(
    authority: IVotingAuthority<TID>,
  ): PublicBulletinBoard<TID> {
    return new PublicBulletinBoard(authority);
  }

  publishVote(
    pollId: TID,
    vote: EncryptedVote,
    voterIdHash: Uint8Array,
    binding?: BulletinBoardBinding,
  ): BulletinBoardEntry<TID> {
    const encryptedVote = copyRecord(vote);
    const bound = copyBinding(binding);
    const timestamp = this.getMicrosecondTimestamp();
    const merkleRoot = this.computeMerkleRootInternal([...this.entries]);

    const entryData = this.serializeEntryData({
      sequence: this.sequence,
      timestamp,
      pollId,
      encryptedVote,
      voterIdHash,
      merkleRoot,
      ...bound,
    });

    const entryHash = this.sha256(entryData);
    const signature = this.authority.sign(entryHash);

    const entry: BulletinBoardEntry<TID> = {
      sequence: this.sequence++,
      timestamp,
      pollId,
      encryptedVote,
      voterIdHash,
      merkleRoot,
      entryHash,
      signature,
      ...bound,
    };

    this.entries.push(entry);
    return entry;
  }

  publishTally(
    pollId: TID,
    tallies: bigint[],
    choices: string[],
    encryptedVotes: readonly EncryptedVote[],
  ): TallyProof<TID> {
    const pollIdBytes = this.idProvider.toBytes(pollId);
    const timestamp = this.getMicrosecondTimestamp();
    const votesHash = this.hashEncryptedVotes(encryptedVotes);
    const decryptionProof = this.generateDecryptionProof(
      encryptedVotes,
      tallies,
    );

    const proofData = this.serializeTallyProof({
      pollId,
      tallies,
      choices,
      timestamp,
      votesHash,
      decryptionProof,
    });

    const signature = this.authority.sign(proofData);

    const proof: TallyProof<TID> = {
      pollId,
      tallies,
      choices,
      timestamp,
      votesHash,
      decryptionProof,
      signature,
    };

    this.tallyProofs.set(this.toHex(pollIdBytes), proof);
    return proof;
  }

  getEntries(pollId: TID): readonly BulletinBoardEntry<TID>[] {
    return this.entries.filter((e) => this.pollIdsEqual(e.pollId, pollId));
  }

  getAllEntries(): readonly BulletinBoardEntry<TID>[] {
    return Object.freeze([...this.entries]);
  }

  getTallyProof(pollId: TID): TallyProof<TID> | undefined {
    return this.tallyProofs.get(this.toHex(this.idProvider.toBytes(pollId)));
  }

  verifyEntry(entry: BulletinBoardEntry<TID>): boolean {
    const entryData = this.serializeEntryData({
      sequence: entry.sequence,
      timestamp: entry.timestamp,
      pollId: entry.pollId,
      encryptedVote: entry.encryptedVote,
      voterIdHash: entry.voterIdHash,
      merkleRoot: entry.merkleRoot,
      manifestDigest: entry.manifestDigest,
      eligibilityPolicyDigest: entry.eligibilityPolicyDigest,
      eligibilityCheckpoint: entry.eligibilityCheckpoint,
    });

    const computedHash = this.sha256(entryData);
    if (!this.arraysEqual(computedHash, entry.entryHash)) {
      return false;
    }

    return this.authority.verify(entry.signature, entry.entryHash);
  }

  verifyTallyProof(proof: TallyProof<TID>): boolean {
    const proofData = this.serializeTallyProof({
      pollId: proof.pollId,
      tallies: proof.tallies,
      choices: proof.choices,
      timestamp: proof.timestamp,
      votesHash: proof.votesHash,
      decryptionProof: proof.decryptionProof,
    });

    return this.authority.verify(proof.signature, proofData);
  }

  verifyMerkleTree(): boolean {
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      const expectedRoot = this.computeMerkleRootInternal(
        this.entries.slice(0, i),
      );

      if (!this.arraysEqual(entry.merkleRoot, expectedRoot)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Get the current merkle root as a hex string
   * Returns the merkle root of all entries currently in the bulletin board
   */
  computeMerkleRoot(): string {
    if (this.entries.length === 0) {
      return '0'.repeat(64); // 32 bytes of zeros as hex
    }

    // Get the merkle root from the latest entry
    const latestEntry = this.entries[this.entries.length - 1];
    return this.toHex(latestEntry.merkleRoot);
  }

  export(): Uint8Array {
    const parts: Uint8Array[] = [];

    // Export entries
    parts.push(this.encodeNumber(this.entries.length));
    for (const entry of this.entries) {
      parts.push(this.serializeEntry(entry));
    }

    // Export tally proofs
    parts.push(this.encodeNumber(this.tallyProofs.size));
    for (const proof of this.tallyProofs.values()) {
      parts.push(this.serializeTallyProofFull(proof));
    }

    return this.concat(parts);
  }

  private computeMerkleRootInternal(
    entries: BulletinBoardEntry<TID>[],
  ): Uint8Array {
    if (entries.length === 0) {
      return new Uint8Array(32);
    }

    let hashes = entries.map((e) => e.entryHash);

    while (hashes.length > 1) {
      const nextLevel: Uint8Array[] = [];
      for (let i = 0; i < hashes.length; i += 2) {
        if (i + 1 < hashes.length) {
          nextLevel.push(this.sha256(this.concat([hashes[i], hashes[i + 1]])));
        } else {
          nextLevel.push(hashes[i]);
        }
      }
      hashes = nextLevel;
    }

    return hashes[0];
  }

  private hashEncryptedVotes(votes: readonly EncryptedVote[]): Uint8Array {
    const parts: Uint8Array[] = [this.encodeNumber(votes.length)];
    for (const vote of votes) {
      parts.push(encodeBallotRecord(vote));
    }
    return this.sha256(this.concat(parts));
  }

  private generateDecryptionProof(
    encryptedVotes: readonly EncryptedVote[],
    tallies: bigint[],
  ): Uint8Array {
    // Simplified proof: hash of encrypted votes + tallies
    // In production, use ZK-SNARK or similar
    const parts: Uint8Array[] = [this.encodeNumber(encryptedVotes.length)];
    for (const vote of encryptedVotes) {
      parts.push(encodeBallotRecord(vote));
    }
    for (const tally of tallies) {
      parts.push(this.encodeBigInt(tally));
    }
    return this.sha256(this.concat(parts));
  }

  private serializeEntryData(data: {
    sequence: number;
    timestamp: number;
    pollId: TID;
    encryptedVote: EncryptedVote;
    voterIdHash: Uint8Array;
    merkleRoot: Uint8Array;
  } & BulletinBoardBinding): Uint8Array {
    const parts: Uint8Array[] = [
      this.encodeNumber(data.sequence),
      this.encodeNumber(data.timestamp),
      this.idProvider.toBytes(data.pollId),
      data.voterIdHash,
      data.merkleRoot,
    ];

    parts.push(encodeBallotRecord(data.encryptedVote));
    // Binding digests: 0x00 when absent, 0x01 || u32 length || bytes.
    parts.push(
      optionalBytes(data.manifestDigest),
      optionalBytes(data.eligibilityPolicyDigest),
      optionalBytes(data.eligibilityCheckpoint),
    );

    return this.concat(parts);
  }

  private serializeTallyProof(data: {
    pollId: TID;
    tallies: bigint[];
    choices: string[];
    timestamp: number;
    votesHash: Uint8Array;
    decryptionProof: Uint8Array;
  }): Uint8Array {
    const parts: Uint8Array[] = [
      this.idProvider.toBytes(data.pollId),
      this.encodeNumber(data.timestamp),
      data.votesHash,
      data.decryptionProof,
    ];

    for (const tally of data.tallies) {
      parts.push(this.encodeBigInt(tally));
    }

    for (const choice of data.choices) {
      parts.push(this.encodeString(choice));
    }

    return this.concat(parts);
  }

  private serializeEntry(entry: BulletinBoardEntry<TID>): Uint8Array {
    const pollIdBytes = this.idProvider.toBytes(entry.pollId);
    const parts: Uint8Array[] = [
      this.encodeNumber(entry.sequence),
      this.encodeNumber(entry.timestamp),
      this.encodeNumber(pollIdBytes.length),
      pollIdBytes,
    ];
    const record = encodeBallotRecord(entry.encryptedVote);
    parts.push(
      this.encodeNumber(record.length),
      record,
      this.encodeNumber(entry.voterIdHash.length),
      entry.voterIdHash,
      this.encodeNumber(entry.merkleRoot.length),
      entry.merkleRoot,
      this.encodeNumber(entry.entryHash.length),
      entry.entryHash,
      this.encodeNumber(entry.signature.length),
      entry.signature,
    );

    return this.concat(parts);
  }

  private serializeTallyProofFull(proof: TallyProof<TID>): Uint8Array {
    const pollIdBytes = this.idProvider.toBytes(proof.pollId);
    const parts: Uint8Array[] = [
      this.encodeNumber(pollIdBytes.length),
      pollIdBytes,
      this.encodeNumber(proof.tallies.length),
    ];

    for (const tally of proof.tallies) {
      parts.push(this.encodeBigInt(tally));
    }

    parts.push(this.encodeNumber(proof.choices.length));
    for (const choice of proof.choices) {
      const encoded = this.encodeString(choice);
      parts.push(this.encodeNumber(encoded.length), encoded);
    }

    parts.push(
      this.encodeNumber(proof.timestamp),
      this.encodeNumber(proof.votesHash.length),
      proof.votesHash,
      this.encodeNumber(proof.decryptionProof.length),
      proof.decryptionProof,
      this.encodeNumber(proof.signature.length),
      proof.signature,
    );

    return this.concat(parts);
  }

  private getMicrosecondTimestamp(): number {
    // Get milliseconds since epoch and convert to microseconds
    // performance.now() is relative to process start, not epoch, so we only use Date.now()
    const now = Date.now();
    return now * 1000;
  }

  private sha256(data: Uint8Array): Uint8Array {
    return sha256(data);
  }

  private encodeNumber(n: number): Uint8Array {
    const buffer = new ArrayBuffer(8);
    new DataView(buffer).setBigUint64(0, BigInt(n), false);
    return new Uint8Array(buffer);
  }

  private encodeBigInt(n: bigint): Uint8Array {
    const hex = n.toString(16).padStart(64, '0');
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
  }

  private encodeString(s: string): Uint8Array {
    return new TextEncoder().encode(s);
  }

  private concat(arrays: Uint8Array[]): Uint8Array {
    const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const arr of arrays) {
      result.set(arr, offset);
      offset += arr.length;
    }
    return result;
  }

  private arraysEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  private pollIdsEqual(a: TID, b: TID): boolean {
    // Handle Uint8Array directly
    if (a instanceof Uint8Array && b instanceof Uint8Array) {
      return this.arraysEqual(a, b);
    }
    // For other types, convert to bytes and compare
    const aBytes = this.idProvider.toBytes(a);
    const bBytes = this.idProvider.toBytes(b);
    return this.arraysEqual(aBytes, bBytes);
  }

  private toHex(arr: Uint8Array): string {
    return Array.from(arr)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
}
