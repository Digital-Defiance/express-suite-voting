/**
 * Secure Voting Poll - Browser Compatible
 * Holds encrypted ballot records under a per-poll key.
 */
import { sha256 } from '@noble/hashes/sha2';
import { IVotingAuthority, PlatformID, IVotingVoter } from './interfaces/platform.js';
import { ImmutableAuditLog } from './audit.js';
import { VotingMethod } from './enumerations/index.js';
import { AuditLog, EncryptedVote, VoteReceipt } from './interfaces/index.js';
import { VotingSecurityValidator } from './security.js';
import type { BallotEncodingPlan, IPollKey } from './suites/ballot-suite.js';
import type { BallotSuiteId } from './suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './suites/errors.js';
import {
  ballotHash,
  concatBytes,
  copyBallotRecord as copyRecord,
  u32be,
} from './suites/record-encoding.js';
/** Options for {@link Poll}. */
export interface PollOptions {
  /** Largest weight one ballot may carry (Weighted, Quadratic). */
  maxWeight?: bigint;
  /** Allow methods VotingSecurityValidator marks insecure. */
  allowInsecure?: boolean;
  /** The poll is a real (binding) election. Experimental suites refuse it. */
  realElection?: boolean;
}
const VOTER_ID_HASH_LABEL = new TextEncoder().encode(
  'express-suite-voting/voter-id-hash/v1',
);
/**
 * Poll aggregates encrypted ballot records using only the poll's public key.
 * Cannot decrypt votes - requires a separate tallier with the private key.
 */
export class Poll<TID extends PlatformID> {
  private readonly _id: TID;
  private readonly _choices: ReadonlyArray<string>;
  private readonly _method: VotingMethod;
  private readonly _authority: IVotingAuthority<TID>;
  private readonly _pollKey: IPollKey<unknown>;
  private readonly _plan: BallotEncodingPlan;
  private readonly _votes: Map<string, EncryptedVote> = new Map();
  private readonly _receipts: Map<string, VoteReceipt<TID>> = new Map();
  private readonly _createdAt: number;
  private _closedAt?: number;
  private readonly _maxWeight?: bigint;
  private readonly _auditLog: ImmutableAuditLog<TID>;
  constructor(
    id: TID,
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    pollKey: IPollKey<unknown>,
    options: PollOptions = {},
  ) {
    if (choices.length < 2) throw new Error('Poll requires at least 2 choices');
    if (!pollKey?.suite || pollKey.publicKey === undefined) {
      throw new Error(
        'Poll requires a per-poll key (see generatePaillierPollKeys)',
      );
    }
    VotingSecurityValidator.validate(method, {
      allowInsecure: options.allowInsecure,
    });
    const check = {
      method,
      choiceCount: choices.length,
      realElection: options.realElection,
      maxWeight: options.maxWeight,
    };
    pollKey.suite.assertPollAllowed(check);
    this._plan = pollKey.suite.planEncoding(check);
    this._id = id;
    this._choices = Object.freeze([...choices]);
    this._method = method;
    this._authority = authority;
    this._pollKey = pollKey;
    this._maxWeight = options.maxWeight;
    this._createdAt = Date.now();
    this._auditLog = new ImmutableAuditLog<TID>(authority);
    // Record poll creation in audit log
    this._auditLog.recordPollCreated(id, {
      method,
      choiceCount: choices.length,
      maxWeight: options.maxWeight?.toString(),
      ballotSuite: pollKey.suite.id,
    });
  }
  get id(): TID {
    return this._id;
  }
  get choices(): ReadonlyArray<string> {
    return this._choices;
  }
  get method(): VotingMethod {
    return this._method;
  }
  get pollKey(): IPollKey<unknown> {
    return this._pollKey;
  }
  get ballotSuite(): BallotSuiteId {
    return this._pollKey.suite.id;
  }
  /** The encoding plan every ballot in this poll follows. */
  get encodingPlan(): BallotEncodingPlan {
    return this._plan;
  }
  /** Largest weight one ballot may carry, if configured. */
  get maxWeight(): bigint | undefined {
    return this._maxWeight;
  }
  get isClosed(): boolean {
    return this._closedAt !== undefined;
  }
  get voterCount(): number {
    return this._receipts.size;
  }
  get createdAt(): number {
    return this._createdAt;
  }
  get closedAt(): number | undefined {
    return this._closedAt;
  }

  get auditLog(): AuditLog<TID> {
    return this._auditLog;
  }
  /**
   * Cast a vote. The record is checked structurally (suite id and the
   * suite ballot parser). Plaintext checks happen in the encoder, because
   * the poll never sees the plaintext.
   */
  vote(voter: IVotingVoter<TID>, vote: EncryptedVote): VoteReceipt<TID> {
    if (this.isClosed) throw new Error('Poll is closed');
    const voterId = this._toKey(voter.idBytes);
    if (this._receipts.has(voterId)) throw new Error('Already voted');
    this._validateVote(vote);
    const stored = copyRecord(vote);
    this._votes.set(voterId, stored);
    const receipt = this._generateReceipt(voter, stored);
    this._receipts.set(voterId, receipt);
    const voterIdHash = this._hashVoterId(voter.idBytes);
    this._auditLog.recordVoteCast(this._id, voterIdHash);
    return receipt;
  }
  /**
   * Verify a receipt is valid for this poll
   */
  verifyReceipt(voter: IVotingVoter<TID>, receipt: VoteReceipt<TID>): boolean {
    const voterId = this._toKey(voter.idBytes);
    const stored = this._receipts.get(voterId);
    if (!stored) return false;
    const data = this._receiptData(receipt);
    return this._authority.verify(receipt.signature, data);
  }
  /**
   * Close the poll - no more votes accepted
   */
  close(): void {
    if (this.isClosed) throw new Error('Already closed');
    this._closedAt = Date.now();
    this._auditLog.recordPollClosed(this._id, {
      voterCount: this.voterCount,
      closedAt: this._closedAt,
    });
  }
  /**
   * Get encrypted ballot records for tallying (read-only copies).
   */
  getEncryptedVotes(): ReadonlyMap<string, EncryptedVote> {
    const frozenEntries = Array.from(this._votes.entries()).map(
      ([key, value]) => [key, Object.freeze(copyRecord(value))] as const,
    );
    const readonlyMap = new Map<string, EncryptedVote>(frozenEntries);
    return new Proxy(readonlyMap, {
      get(target, prop) {
        if (prop === 'set' || prop === 'delete' || prop === 'clear') {
          throw new Error('Cannot modify readonly map');
        }
        const value = Reflect.get(target, prop);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    }) as ReadonlyMap<string, EncryptedVote>;
  }
  private _validateVote(vote: EncryptedVote): void {
    if (vote === null || typeof vote !== 'object') {
      throw new BallotSuiteError(
        BallotSuiteErrorType.MalformedBallot,
        'Encrypted data required',
      );
    }
    if (vote.ballotSuite !== this._pollKey.suite.id) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.WrongSuite,
        `poll uses ballot suite ${this._pollKey.suite.id}`,
      );
    }
    this._pollKey.suite.parseBallot(this._pollKey.publicKey, this._plan, vote);
  }
  private _generateReceipt(
    voter: IVotingVoter<TID>,
    vote: EncryptedVote,
  ): VoteReceipt<TID> {
    const nonce = new Uint8Array(16);
    crypto.getRandomValues(nonce);
    const receipt: VoteReceipt<TID> = {
      voterId: voter.id,
      pollId: this._id,
      timestamp: Date.now(),
      ballotSuite: vote.ballotSuite,
      ballotHash: ballotHash(vote),
      signature: new Uint8Array(0),
      nonce,
    };
    const data = this._receiptData(receipt);
    receipt.signature = this._authority.sign(data);
    return receipt;
  }
  /** Length-prefixed receipt fields: the bytes the authority signs. */
  private _receiptData(receipt: VoteReceipt<TID>): Uint8Array {
    const fields = [
      this._authority.idProvider.toBytes(receipt.voterId),
      this._authority.idProvider.toBytes(receipt.pollId),
      new Uint8Array(new BigUint64Array([BigInt(receipt.timestamp)]).buffer),
      receipt.nonce,
      u32be(receipt.ballotSuite),
      receipt.ballotHash,
    ];
    return concatBytes(fields.flatMap((f) => [u32be(f.length), f]));
  }
  private _toKey(id: Uint8Array): string {
    return Array.from(id)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  /**
   * SHA-256(label || u32be(len(pollId)) || pollId || voterId): an anonymized,
   * per-poll voter id for the audit log.
   */
  private _hashVoterId(voterId: Uint8Array): Uint8Array {
    const pollIdBytes = this._authority.idProvider.toBytes(this._id);
    return sha256(
      concatBytes([
        VOTER_ID_HASH_LABEL,
        u32be(pollIdBytes.length),
        pollIdBytes,
        voterId,
      ]),
    );
  }
}
