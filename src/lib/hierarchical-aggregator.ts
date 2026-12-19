/**
 * Hierarchical Vote Aggregator for U.S. Scale Elections
 * Handles millions of votes through precinct → county → state → national aggregation
 *
 * Aggregation goes through the poll key's ballot suite (`aggregate` and
 * `combineTallies`), so it works for every homomorphic suite.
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
    if (config.level !== JurisdictionLevel.Precinct) {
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
      this.poll.voterCount % this.checkpointInterval === 0
    ) {
      await this.checkpointMgr.saveCheckpoint(this.getTally());
    }
  }
  /** Homomorphic sum of every ballot cast in this precinct. */
  getTally(): AggregatedTally<TID> {
    const { suite, publicKey } = this.poll.pollKey;
    if (!suite.aggregate) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.MethodNotSupported,
        `ballot suite ${suite.name} cannot aggregate ballots`,
      );
    }
    const ballots = Array.from(this.poll.getEncryptedVotes().values());
    return {
      jurisdictionId: this.config.id,
      level: JurisdictionLevel.Precinct,
      ballotSuite: suite.id,
      tally: suite.aggregate(publicKey, this.poll.encodingPlan, ballots),
      voterCount: this.poll.voterCount,
      timestamp: Date.now(),
    };
  }
  close(): void {
    this.poll.close();
  }
}

/**
 * County-level aggregator - combines precinct tallies
 */
export class CountyAggregator<TID extends PlatformID = Uint8Array> {
  private readonly config: JurisdictionConfig<TID>;
  private readonly precinctTallies = new Map<string, AggregatedTally<TID>>();
  protected readonly pollKey: IPollKey<unknown>;
  constructor(config: JurisdictionConfig<TID>, pollKey: IPollKey<unknown>) {
    if (config.level !== JurisdictionLevel.County) {
      throw new Error('CountyAggregator requires county-level config');
    }
    this.config = config;
    this.pollKey = pollKey;
  }
  /**
   * Add precinct tally to county aggregate
   */
  addPrecinctTally(tally: AggregatedTally<TID>): void {
    this.precinctTallies.set(idKey(tally.jurisdictionId), tally);
  }
  /**
   * Get aggregated county tally
   */
  getTally(): AggregatedTally<TID> {
    const tallies = Array.from(this.precinctTallies.values());
    if (tallies.length === 0) {
      throw new Error('No precinct tallies to aggregate');
    }
    return {
      jurisdictionId: this.config.id,
      level: JurisdictionLevel.County,
      ballotSuite: this.pollKey.suite.id,
      tally: combineChildTallies(this.pollKey, tallies),
      voterCount: tallies.reduce((sum, t) => sum + t.voterCount, 0),
      timestamp: Date.now(),
      childJurisdictions: tallies.map((t) => t.jurisdictionId),
    };
  }
}

/**
 * State-level aggregator - combines county tallies
 */
export class StateAggregator<TID extends PlatformID = Uint8Array> {
  private readonly config: JurisdictionConfig<TID>;
  private readonly countyTallies = new Map<string, AggregatedTally<TID>>();
  protected readonly pollKey: IPollKey<unknown>;
  constructor(config: JurisdictionConfig<TID>, pollKey: IPollKey<unknown>) {
    if (config.level !== JurisdictionLevel.State) {
      throw new Error('StateAggregator requires state-level config');
    }
    this.config = config;
    this.pollKey = pollKey;
  }
  addCountyTally(tally: AggregatedTally<TID>): void {
    this.countyTallies.set(idKey(tally.jurisdictionId), tally);
  }
  getTally(): AggregatedTally<TID> {
    const tallies = Array.from(this.countyTallies.values());
    if (tallies.length === 0) {
      throw new Error('No county tallies to aggregate');
    }
    return {
      jurisdictionId: this.config.id,
      level: JurisdictionLevel.State,
      ballotSuite: this.pollKey.suite.id,
      tally: combineChildTallies(this.pollKey, tallies),
      voterCount: tallies.reduce((sum, t) => sum + t.voterCount, 0),
      timestamp: Date.now(),
      childJurisdictions: tallies.map((t) => t.jurisdictionId),
    };
  }
}

/**
 * National-level aggregator - combines state tallies
 */
export class NationalAggregator<TID extends PlatformID = Uint8Array> {
  private readonly config: JurisdictionConfig<TID>;
  private readonly stateTallies = new Map<string, AggregatedTally<TID>>();
  protected readonly pollKey: IPollKey<unknown>;
  constructor(config: JurisdictionConfig<TID>, pollKey: IPollKey<unknown>) {
    if (config.level !== JurisdictionLevel.National) {
      throw new Error('NationalAggregator requires national-level config');
    }
    this.config = config;
    this.pollKey = pollKey;
  }
  addStateTally(tally: AggregatedTally<TID>): void {
    this.stateTallies.set(idKey(tally.jurisdictionId), tally);
  }
  getTally(): AggregatedTally<TID> {
    const tallies = Array.from(this.stateTallies.values());
    if (tallies.length === 0) {
      throw new Error('No state tallies to aggregate');
    }
    return {
      jurisdictionId: this.config.id,
      level: JurisdictionLevel.National,
      ballotSuite: this.pollKey.suite.id,
      tally: combineChildTallies(this.pollKey, tallies),
      voterCount: tallies.reduce((sum, t) => sum + t.voterCount, 0),
      timestamp: Date.now(),
      childJurisdictions: tallies.map((t) => t.jurisdictionId),
    };
  }
}

// Re-export types and enums for convenience
export { JurisdictionLevel } from './enumerations/jurisdictional-level.js';
export type { JurisdictionConfig } from './interfaces/jurisdiction-config.js';
