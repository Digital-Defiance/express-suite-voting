/**
 * Hierarchical Vote Aggregator for U.S. Scale Elections
 * Handles millions of votes through precinct → county → state → national aggregation
 *
 * Aggregation goes through the poll key's ballot suite (`aggregate` and
 * `combineTallies`), so it works for every homomorphic suite. Jurisdiction
 * levels are open strings (`levelCode`); JurisdictionAggregator accepts
 * any level, for example a city or a school district.
 */
import type { PlatformID, IVotingVoter } from './interfaces/platform.js';
import { JurisdictionLevel } from './enumerations/jurisdictional-level.js';
import { AggregatedTally } from './interfaces/aggregated-tally.js';
import { ICheckpointManager } from './interfaces/checkpoint-manager.js';
import { EncryptedVote } from './interfaces/encrypted-vote.js';
import { JurisdictionConfig } from './interfaces/jurisdiction-config.js';
import { IVoteLogger } from './interfaces/vote-logger.js';
import { Poll } from './poll-core.js';
import type { IPollKey } from './suites/ballot-suite.js';
import { BallotSuiteError, BallotSuiteErrorType } from './suites/errors.js';
import { bytesEqual } from './contest/bytes.js';

/** Options for jurisdiction aggregators above the precinct. */
export interface JurisdictionAggregatorOptions {
  /**
   * Contest manifest digest of this aggregation. When set, every child
   * tally must carry the same digest.
   */
  readonly manifestDigest?: Uint8Array;
}

function combineChildTallies<TID extends PlatformID>(
  pollKey: IPollKey<unknown>,
  tallies: readonly AggregatedTally<TID>[],
): unknown {
  const suite = pollKey.suite;
  if (!suite.combineTallies) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MethodNotSupported,
      `ballot suite ${suite.name} cannot combine tallies`,
    );
  }
  for (const t of tallies) {
    if (t.ballotSuite !== suite.id) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.WrongSuite,
        `child tally uses ballot suite ${String(t.ballotSuite)}, expected ${suite.id}`,
      );
    }
  }
  return suite.combineTallies(
    pollKey.publicKey,
    tallies.map((t) => t.tally),
  );
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function idKey<TID extends PlatformID>(id: TID): string {
  if (id instanceof Uint8Array) {
    return Array.from(id)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return String(id);
}

/**
 * Precinct-level aggregator - handles ~900 votes in memory
 * Optional persistence via injected logger/checkpoint manager
 */
export class PrecinctAggregator<TID extends PlatformID = Uint8Array> {
  private readonly poll: Poll<TID>;
  private readonly config: JurisdictionConfig<TID>;
  private readonly logger?: IVoteLogger<TID>;
  private readonly checkpointMgr?: ICheckpointManager<TID>;
  private checkpointInterval = 100;
  constructor(
    poll: Poll<TID>,
    config: JurisdictionConfig<TID>,
    logger?: IVoteLogger<TID>,
    checkpointMgr?: ICheckpointManager<TID>,
  ) {
    if (config.levelCode !== JurisdictionLevel.Precinct) {
      throw new Error('PrecinctAggregator requires precinct-level config');
    }
    this.poll = poll;
    this.config = config;
    this.logger = logger;
    this.checkpointMgr = checkpointMgr;
  }
  async vote(voter: IVotingVoter<TID>, vote: EncryptedVote): Promise<void> {
    this.poll.vote(voter, vote);
    if (this.logger) {
      await this.logger.appendVote(voter.id, vote, Date.now());
    }
    if (
      this.checkpointMgr &&
      // Under replace-latest the counted ballots are known only at close.
      this.poll.revotePolicy !== 'replace-latest' &&
      this.poll.voterCount % this.checkpointInterval === 0
    ) {
      await this.checkpointMgr.saveCheckpoint(this.getTally());
    }
  }
  /**
   * Homomorphic sum of every counted ballot in this precinct. Under
   * replace-latest it is available only after the poll closes.
   */
  getTally(): AggregatedTally<TID> {
    if (this.poll.revotePolicy === 'replace-latest' && !this.poll.isClosed) {
      throw new Error(
        'Precinct tally is available only after close (revotePolicy replace-latest)',
      );
    }
    const { suite, publicKey } = this.poll.pollKey;
    if (!suite.aggregate) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.MethodNotSupported,
        `ballot suite ${suite.name} cannot aggregate ballots`,
      );
    }
    const entries = Array.from(this.poll.getEncryptedVotes().entries());
    const ballots = entries.map(([, record]) => record);
    const manifestDigest = this.poll.manifestDigest;
    // Poll vote maps are keyed by the hex of each voter key.
    const binding = manifestDigest
      ? { manifestDigest, voterKeys: entries.map(([key]) => hexToBytes(key)) }
      : undefined;
    return {
      jurisdictionId: this.config.id,
      levelCode: JurisdictionLevel.Precinct,
      ballotSuite: suite.id,
      tally: suite.aggregate(publicKey, this.poll.encodingPlan, ballots, binding),
      voterCount: this.poll.voterCount,
      timestamp: Date.now(),
      ...(manifestDigest ? { manifestDigest } : {}),
    };
  }
  close(): void {
    this.poll.close();
  }
}

/**
 * Generic jurisdiction aggregator: combines child tallies at any level
 * (county, city, school district, state, ...). Child tallies must use the
 * poll key's suite and, when a manifest digest is known, the same contest
 * manifest (BallotSuiteError ManifestMismatch).
 */
export class JurisdictionAggregator<TID extends PlatformID = Uint8Array> {
  protected readonly config: JurisdictionConfig<TID>;
  protected readonly pollKey: IPollKey<unknown>;
  private readonly childTallies = new Map<string, AggregatedTally<TID>>();
  private readonly manifestDigest?: Uint8Array;
  constructor(
    config: JurisdictionConfig<TID>,
    pollKey: IPollKey<unknown>,
    options: JurisdictionAggregatorOptions = {},
  ) {
    if (typeof config?.levelCode !== 'string' || config.levelCode.length === 0) {
      throw new Error('JurisdictionAggregator requires a levelCode');
    }
    this.config = config;
    this.pollKey = pollKey;
    this.manifestDigest =
      options.manifestDigest && new Uint8Array(options.manifestDigest);
  }
  /** Level code of this jurisdiction. */
  get levelCode(): string {
    return this.config.levelCode;
  }
  /**
   * Adds (or replaces) one child jurisdiction's tally. Throws
   * ManifestMismatch when the child's manifest digest differs from this
   * aggregator's or from the children already added.
   */
  addChildTally(tally: AggregatedTally<TID>): void {
    const expected = this.manifestDigest ?? this.firstChildDigest();
    const hasExpected = this.manifestDigest !== undefined || this.childTallies.size > 0;
    if (hasExpected) {
      const same =
        expected === undefined
          ? tally.manifestDigest === undefined
          : tally.manifestDigest instanceof Uint8Array &&
            bytesEqual(expected, tally.manifestDigest);
      if (!same) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.ManifestMismatch,
          'child tally belongs to another contest manifest',
        );
      }
    }
    this.childTallies.set(idKey(tally.jurisdictionId), tally);
  }
  private firstChildDigest(): Uint8Array | undefined {
    const first = this.childTallies.values().next();
    return first.done ? undefined : first.value.manifestDigest;
  }
  /** Combined tally of every child added so far. */
  getTally(): AggregatedTally<TID> {
    const tallies = Array.from(this.childTallies.values());
    if (tallies.length === 0) {
      throw new Error(this.emptyLabel());
    }
    const manifestDigest = this.manifestDigest ?? tallies[0].manifestDigest;
    return {
      jurisdictionId: this.config.id,
      levelCode: this.config.levelCode,
      ballotSuite: this.pollKey.suite.id,
      tally: combineChildTallies(this.pollKey, tallies),
      voterCount: tallies.reduce((sum, t) => sum + t.voterCount, 0),
      timestamp: Date.now(),
      childJurisdictions: tallies.map((t) => t.jurisdictionId),
      ...(manifestDigest ? { manifestDigest: new Uint8Array(manifestDigest) } : {}),
    };
  }
  /** Error message when getTally() has no children. */
  protected emptyLabel(): string {
    return 'No child tallies to aggregate';
  }
}

/**
 * County-level aggregator - combines precinct tallies
 */
export class CountyAggregator<
  TID extends PlatformID = Uint8Array,
> extends JurisdictionAggregator<TID> {
  constructor(
    config: JurisdictionConfig<TID>,
    pollKey: IPollKey<unknown>,
    options?: JurisdictionAggregatorOptions,
  ) {
    if (config.levelCode !== JurisdictionLevel.County) {
      throw new Error('CountyAggregator requires county-level config');
    }
    super(config, pollKey, options);
  }
  /**
   * Add precinct tally to county aggregate
   */
  addPrecinctTally(tally: AggregatedTally<TID>): void {
    this.addChildTally(tally);
  }
  protected override emptyLabel(): string {
    return 'No precinct tallies to aggregate';
  }
}

/**
 * State-level aggregator - combines county tallies
 */
export class StateAggregator<
  TID extends PlatformID = Uint8Array,
> extends JurisdictionAggregator<TID> {
  constructor(
    config: JurisdictionConfig<TID>,
    pollKey: IPollKey<unknown>,
    options?: JurisdictionAggregatorOptions,
  ) {
    if (config.levelCode !== JurisdictionLevel.State) {
      throw new Error('StateAggregator requires state-level config');
    }
    super(config, pollKey, options);
  }
  addCountyTally(tally: AggregatedTally<TID>): void {
    this.addChildTally(tally);
  }
  protected override emptyLabel(): string {
    return 'No county tallies to aggregate';
  }
}

/**
 * National-level aggregator - combines state tallies
 */
export class NationalAggregator<
  TID extends PlatformID = Uint8Array,
> extends JurisdictionAggregator<TID> {
  constructor(
    config: JurisdictionConfig<TID>,
    pollKey: IPollKey<unknown>,
    options?: JurisdictionAggregatorOptions,
  ) {
    if (config.levelCode !== JurisdictionLevel.National) {
      throw new Error('NationalAggregator requires national-level config');
    }
    super(config, pollKey, options);
  }
  addStateTally(tally: AggregatedTally<TID>): void {
    this.addChildTally(tally);
  }
  protected override emptyLabel(): string {
    return 'No state tallies to aggregate';
  }
}

// Re-export types and enums for convenience
export { JurisdictionLevel } from './enumerations/jurisdictional-level.js';
export type { JurisdictionConfig } from './interfaces/jurisdiction-config.js';
