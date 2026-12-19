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
import { bytesEqual, optionalBytes } from './contest/bytes.js';
import type { IVoterEligibility } from './contest/eligibility.js';
import type { CastBallot, ShardBallots } from './contest/finalize.js';
import {
  contestManifestDigest,
  REVOTE_POLICIES,
  verifyContestManifest,
  expectedBallotContext,
  type ContestKind,
  type ContestManifest,
  type RevotePolicy,
  type SignedContestManifest,
} from './contest/manifest.js';
/** Options for {@link Poll}. */
export interface PollOptions<TID extends PlatformID = Uint8Array> {
  /** Largest weight one ballot may carry (Weighted, Quadratic). */
  maxWeight?: bigint;
  /** Allow methods VotingSecurityValidator marks insecure. */
  allowInsecure?: boolean;
  /** The poll is a real (binding) election. Experimental suites refuse it. */
  realElection?: boolean;
  /**
   * Signed contest manifest. Its signature must verify under the poll
   * authority, and its contest id, choices, method, ballot suite, key
   * fingerprint and revote policy must match the poll.
   */
  signedManifest?: SignedContestManifest;
  /**
   * What happens when a voter casts again. Default 'reject' ("Already
   * voted"), or the manifest's policy when a manifest is given.
   */
  revotePolicy?: RevotePolicy;
  /**
   * Eligibility hook. When set, ballots must be cast with the async
   * {@link Poll.castVote}; the synchronous vote() refuses them.
   */
  eligibility?: IVoterEligibility<TID>;
  /** Kind of contest (default: the manifest's, or an ordinary contest). */
  contestKind?: ContestKind;
  /** Jurisdiction refs of the contest (default: the manifest's, or none). */
  jurisdictionRefs?: readonly string[];
}
const VOTER_ID_HASH_LABEL = new TextEncoder().encode(
  'express-suite-voting/voter-id-hash/v1',
);
function manifestMismatch(field: string): BallotSuiteError {
  return new BallotSuiteError(
    BallotSuiteErrorType.ManifestMismatch,
    `contest manifest ${field} does not match the poll`,
  );
}
function sameStrings(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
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
  /** Every cast ballot, in cast order (replaced ones included). */
  private readonly _ballots: CastBallot[] = [];
  /** Index into _ballots of each voter's counted ballot. */
  private readonly _latest: Map<string, number> = new Map();
  /** Ciphertext digests of every cast ballot (suites with ballotDigests). */
  private readonly _digests: Set<string> = new Set();
  private readonly _receipts: Map<string, VoteReceipt<TID>[]> = new Map();
  private readonly _createdAt: number;
  private _closedAt?: number;
  private readonly _maxWeight?: bigint;
  private readonly _auditLog: ImmutableAuditLog<TID>;
  private readonly _revotePolicy: RevotePolicy;
  private readonly _signedManifest?: SignedContestManifest;
  private readonly _manifestDigest?: Uint8Array;
  private readonly _eligibility?: IVoterEligibility<TID>;
  private readonly _contestKind?: ContestKind;
  private readonly _jurisdictionRefs: readonly string[];
  constructor(
    id: TID,
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    pollKey: IPollKey<unknown>,
    options: PollOptions<TID> = {},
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
    const manifest = options.signedManifest?.manifest;
    const check = {
      method,
      choiceCount: choices.length,
      realElection: options.realElection,
      maxWeight: options.maxWeight,
      maxCountedBallots: manifest?.maxCountedBallots,
      rule: manifest?.rule,
    };
    pollKey.suite.assertPollAllowed(check);
    this._plan = pollKey.suite.planEncoding(check);
    if (
      options.revotePolicy !== undefined &&
      !REVOTE_POLICIES.includes(options.revotePolicy)
    ) {
      throw new Error('revotePolicy must be reject or replace-latest');
    }
    if (options.signedManifest !== undefined) {
      this._manifestDigest = this._checkManifest(
        options.signedManifest,
        id,
        choices,
        method,
        authority,
        pollKey,
        options,
      );
      this._signedManifest = options.signedManifest;
    }
    this._revotePolicy =
      options.revotePolicy ?? manifest?.revotePolicy ?? 'reject';
    this._contestKind = options.contestKind ?? manifest?.contestKind;
    this._jurisdictionRefs = Object.freeze([
      ...(options.jurisdictionRefs ?? manifest?.jurisdictionRefs ?? []),
    ]);
    this._eligibility = options.eligibility;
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
      revotePolicy: this._revotePolicy,
    });
  }
  /** Verifies the manifest signature and its binding to this poll. */
  private _checkManifest(
    signed: SignedContestManifest,
    id: TID,
    choices: readonly string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    pollKey: IPollKey<unknown>,
    options: PollOptions<TID>,
  ): Uint8Array {
    if (!verifyContestManifest(authority, signed)) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.ManifestSignatureInvalid,
        'contest manifest signature does not verify under the poll authority',
      );
    }
    const m: ContestManifest = signed.manifest;
    if (!bytesEqual(m.contestId, authority.idProvider.toBytes(id))) {
      throw manifestMismatch('contestId');
    }
    if (!sameStrings(m.choices, choices)) throw manifestMismatch('choices');
    if (m.method !== method) throw manifestMismatch('method');
    if (m.ballotSuite !== pollKey.suite.id) throw manifestMismatch('ballotSuite');
    if (
      !bytesEqual(
        m.publicKeyFingerprint,
        pollKey.suite.publicKeyFingerprint(pollKey.publicKey),
      )
    ) {
      throw manifestMismatch('publicKeyFingerprint');
    }
    if (
      options.revotePolicy !== undefined &&
      options.revotePolicy !== m.revotePolicy
    ) {
      throw manifestMismatch('revotePolicy');
    }
    if (
      options.contestKind !== undefined &&
      options.contestKind !== m.contestKind
    ) {
      throw manifestMismatch('contestKind');
    }
    if (
      options.jurisdictionRefs !== undefined &&
      !sameStrings(options.jurisdictionRefs, m.jurisdictionRefs)
    ) {
      throw manifestMismatch('jurisdictionRefs');
    }
    return contestManifestDigest(m);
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
  /** What happens when a voter casts again. */
  get revotePolicy(): RevotePolicy {
    return this._revotePolicy;
  }
  /** The signed contest manifest, if the poll has one. */
  get signedManifest(): SignedContestManifest | undefined {
    return this._signedManifest;
  }
  /** Digest of the contest manifest, if the poll has one (a copy). */
  get manifestDigest(): Uint8Array | undefined {
    return this._manifestDigest && new Uint8Array(this._manifestDigest);
  }
  get contestKind(): ContestKind | undefined {
    return this._contestKind;
  }
  get jurisdictionRefs(): readonly string[] {
    return this._jurisdictionRefs;
  }
  /** Whether ballots need the async castVote() with eligibility evidence. */
  get requiresEligibility(): boolean {
    return this._eligibility !== undefined;
  }
  get isClosed(): boolean {
    return this._closedAt !== undefined;
  }
  /** Number of distinct voters (a replaced ballot is not counted twice). */
  get voterCount(): number {
    return this._latest.size;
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
   *
   * Polls configured with an eligibility hook refuse this method
   * (EligibilityRequired); use {@link castVote}.
   */
  vote(voter: IVotingVoter<TID>, vote: EncryptedVote): VoteReceipt<TID> {
    if (this._eligibility) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.EligibilityRequired,
        'this poll checks eligibility; use castVote(voter, ballot, evidence)',
      );
    }
    return this._cast(voter, vote);
  }
  /**
   * Cast a vote after the eligibility hook accepts the voter's evidence.
   * Refuses ineligible voters and voters whose ballot style does not
   * include this poll (Ineligible). Without an eligibility hook this is
   * the same as vote().
   */
  async castVote(
    voter: IVotingVoter<TID>,
    vote: EncryptedVote,
    evidence: unknown,
  ): Promise<VoteReceipt<TID>> {
    if (this.isClosed) throw new Error('Poll is closed');
    if (this._eligibility) {
      const result = await this._eligibility.check(
        new Uint8Array(voter.idBytes),
        evidence,
        {
          id: this._id,
          manifestDigest: this.manifestDigest,
          jurisdictionRefs: this._jurisdictionRefs,
        },
      );
      if (result?.eligible !== true) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.Ineligible,
          typeof result?.reason === 'string' ? result.reason : 'voter is not eligible',
        );
      }
      if (result.ballotStyle !== undefined && !this._inBallotStyle(result.ballotStyle)) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.Ineligible,
          "the voter's ballot style does not include this poll",
        );
      }
    }
    return this._cast(voter, vote);
  }
  private _inBallotStyle(style: readonly TID[]): boolean {
    if (!Array.isArray(style)) return false;
    const own = this._authority.idProvider.toBytes(this._id);
    return style.some((id) => {
      try {
        return bytesEqual(this._authority.idProvider.toBytes(id), own);
      } catch {
        return false;
      }
    });
  }
  private _cast(voter: IVotingVoter<TID>, vote: EncryptedVote): VoteReceipt<TID> {
    if (this.isClosed) throw new Error('Poll is closed');
    const voterKey = new Uint8Array(voter.idBytes);
    const voterId = this._toKey(voterKey);
    const isRepeat = this._latest.has(voterId);
    if (isRepeat && this._revotePolicy === 'reject') {
      throw new Error('Already voted');
    }
    const limit = this._signedManifest?.manifest.maxCountedBallots;
    if (!isRepeat && limit !== undefined && this._latest.size >= limit) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.CountLimitExceeded,
        `the contest counts at most ${limit} ballots`,
      );
    }
    this._validateVote(vote);
    const stored = copyRecord(vote);
    const digests = this._checkCastBinding(stored, voterKey);
    const castAt = Date.now();
    const seq = this._ballots.length;
    this._ballots.push(Object.freeze({ voterKey, record: stored, seq, castAt }));
    this._latest.set(voterId, seq);
    for (const d of digests) this._digests.add(d);
    const receipt = this._generateReceipt(voter, stored, castAt);
    const receipts = this._receipts.get(voterId) ?? [];
    receipts.push(receipt);
    this._receipts.set(voterId, receipts);
    const voterIdHash = this._hashVoterId(voter.idBytes);
    this._auditLog.recordVoteCast(this._id, voterIdHash);
    return receipt;
  }
  /**
   * Verify a receipt: the authority signature over the receipt fields, and
   * that the receipted ballot was cast by this voter in this poll. This
   * proves inclusion only. Under replace-latest every receipt the voter
   * received verifies, so a receipt never shows which ballot counted.
   */
  verifyReceipt(voter: IVotingVoter<TID>, receipt: VoteReceipt<TID>): boolean {
    const voterKey = new Uint8Array(voter.idBytes);
    if (!this._receipts.has(this._toKey(voterKey))) return false;
    if (!(receipt?.ballotHash instanceof Uint8Array)) return false;
    const cast = this._ballots.some(
      (b) =>
        bytesEqual(b.voterKey, voterKey) &&
        bytesEqual(ballotHash(b.record), receipt.ballotHash),
    );
    if (!cast) return false;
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
   * Get the counted ballot records (read-only copies), one per voter.
   * Under replace-latest the counted ballot is known only after close, so
   * this throws while the poll is open.
   */
  getEncryptedVotes(): ReadonlyMap<string, EncryptedVote> {
    if (this._revotePolicy === 'replace-latest' && !this.isClosed) {
      throw new Error(
        'Ballots are final only after the poll closes (revotePolicy replace-latest)',
      );
    }
    const frozenEntries = Array.from(this._latest.entries()).map(
      ([key, index]) =>
        [key, Object.freeze(copyRecord(this._ballots[index].record))] as const,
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
  /**
   * Every ballot cast in this poll (replaced ones included), for
   * cross-shard finalization. Needs a closed poll with a contest manifest.
   */
  getShardBallots(shardId: string): ShardBallots {
    if (!this.isClosed) throw new Error('Poll must be closed');
    if (!this._manifestDigest) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.ManifestMismatch,
        'poll has no contest manifest',
      );
    }
    return Object.freeze({
      manifestDigest: new Uint8Array(this._manifestDigest),
      shardId,
      ballots: Object.freeze(
        this._ballots.map((b) =>
          Object.freeze({
            voterKey: new Uint8Array(b.voterKey),
            record: copyRecord(b.record),
            seq: b.seq,
            castAt: b.castAt,
          }),
        ),
      ),
    });
  }
  /**
   * Suite-specific checks at cast time: a ballot repeating a ciphertext
   * already cast in this poll is refused (DuplicateBallot), and for suites
   * that bind ballot contexts the validity proof must verify for
   * expectedBallotContext(manifestDigest, voterKey) (MalformedBallot).
   * Returns the ballot's digests.
   */
  private _checkCastBinding(
    vote: EncryptedVote,
    voterKey: Uint8Array,
  ): readonly string[] {
    const { suite, publicKey } = this._pollKey;
    const digests = suite.ballotDigests?.(publicKey, this._plan, vote) ?? [];
    if (digests.some((d) => this._digests.has(d))) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.DuplicateBallot,
        'this ballot was already cast in this poll',
      );
    }
    if (suite.bindsBallotContext) {
      if (!this._manifestDigest) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.ManifestMismatch,
          `ballot suite ${suite.name} needs a contest manifest`,
        );
      }
      const context = expectedBallotContext(this._manifestDigest, voterKey);
      if (!suite.verifyBallot(publicKey, this._plan, vote, context)) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.MalformedBallot,
          'the ballot validity proof does not verify for this voter and contest',
        );
      }
    }
    return digests;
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
    timestamp: number,
  ): VoteReceipt<TID> {
    const nonce = new Uint8Array(16);
    crypto.getRandomValues(nonce);
    const manifest = this._signedManifest?.manifest;
    const receipt: VoteReceipt<TID> = {
      voterId: voter.id,
      pollId: this._id,
      timestamp,
      ballotSuite: vote.ballotSuite,
      ballotHash: ballotHash(vote),
      signature: new Uint8Array(0),
      nonce,
      ...(this._manifestDigest
        ? { manifestDigest: new Uint8Array(this._manifestDigest) }
        : {}),
      ...(manifest?.eligibilityPolicyDigest
        ? {
            eligibilityPolicyDigest: new Uint8Array(
              manifest.eligibilityPolicyDigest,
            ),
          }
        : {}),
      ...(manifest?.eligibilityCheckpoint
        ? {
            eligibilityCheckpoint: new Uint8Array(manifest.eligibilityCheckpoint),
          }
        : {}),
    };
    const data = this._receiptData(receipt);
    receipt.signature = this._authority.sign(data);
    return receipt;
  }
  /**
   * The bytes the authority signs: length-prefixed receipt fields, then the
   * manifest digest, eligibility policy digest and eligibility checkpoint
   * (each 0x00 when absent, 0x01 || length-prefixed value when present).
   */
  private _receiptData(receipt: VoteReceipt<TID>): Uint8Array {
    const fields = [
      this._authority.idProvider.toBytes(receipt.voterId),
      this._authority.idProvider.toBytes(receipt.pollId),
      new Uint8Array(new BigUint64Array([BigInt(receipt.timestamp)]).buffer),
      receipt.nonce,
      u32be(receipt.ballotSuite),
      receipt.ballotHash,
    ];
    return concatBytes([
      ...fields.flatMap((f) => [u32be(f.length), f]),
      optionalBytes(receipt.manifestDigest),
      optionalBytes(receipt.eligibilityPolicyDigest),
      optionalBytes(receipt.eligibilityCheckpoint),
    ]);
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
