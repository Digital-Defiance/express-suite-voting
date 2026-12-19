/**
 * Threshold Lantern tallies (t of N trustees, N <= params.maxParties).
 *
 * The key comes from the trustees' dealerless pq-crypto ceremony; voting
 * only accepts its outputs (the combined public key and the share
 * verification keys) and never sees a share. A tally runs in three steps:
 *
 * 1. prepare(): the coordinator checks the trustees' approvals of a
 *    finalized ballot list and builds one proven tally of it;
 * 2. partialDecrypt(): each participating trustee checks the approvals
 *    itself, rebuilds the proven tally from the list, charges its own
 *    ledger and returns a partial decryption of that tally with its proof;
 * 3. combine(): anyone verifies every partial against the verification
 *    keys and combines them, or learns which trustees sent a bad partial.
 *
 * The trustee verifiers are fixed when the object is built, so neither
 * side accepts a list without `threshold` approvals from those trustees,
 * and a trustee never decrypts a tally it did not rebuild from such a list.
 *
 * Interval tallies are capped by the decryption plan, so one final tally
 * always fits in every share's budget, and are refused under
 * replace-latest (the counted ballots are known only at close). The cap
 * is counted by the coordinator in prepare() and per share in
 * partialDecrypt().
 */
import type { PollResults } from '../interfaces/index.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { bytesEqual, toHex } from '../contest/bytes.js';
import {
  verifyFinalizedApprovals,
  type FinalizedBallotList,
  type FinalizedListApproval,
  type FinalizedListVerifier,
} from '../contest/finalize.js';
import type {
  LanternKeyShare,
  LanternLedger,
  LanternPublicKey,
  LanternTally,
  LanternVerifiablePartial,
  LanternVerificationKeys,
} from './ahe-module.js';
import {
  checkLanternTrustees,
  planLanternDecryption,
  type LanternDecryptionPlan,
} from './decryption-plan.js';
import type { LanternEncodingPlan } from './encoding-plan.js';
import { withAheErrors, withAheErrorsAsync } from './lantern-errors.js';
import { lanternResult, tallyLanternList } from './lantern-results.js';
import type { LanternBallotSuite } from './lantern-suite.js';

/** Outputs of the dealerless ceremony that voting accepts. */
export interface LanternThresholdConfig {
  readonly publicKey: LanternPublicKey;
  readonly verificationKeys: LanternVerificationKeys;
  readonly parties: number;
  readonly threshold: number;
  /**
   * The trustees' finalized-list verifiers by approval index. At least
   * `threshold` are required; the map is copied at construction and every
   * list is checked against it.
   */
  readonly approvers: ReadonlyMap<number, FinalizedListVerifier>;
}

/**
 * Options for {@link LanternThresholdTally.prepare} and
 * {@link LanternThresholdTally.partialDecrypt}.
 */
export interface LanternPrepareOptions {
  /** An interval tally (default false: the final tally). */
  readonly interval?: boolean;
}

/** A prepared tally, ready for the trustees' partial decryptions. */
export interface PreparedLanternTally {
  readonly list: FinalizedBallotList;
  readonly plan: LanternEncodingPlan;
  readonly decryptionPlan: LanternDecryptionPlan;
  readonly tally: LanternTally;
  readonly interval: boolean;
}

/** Result of {@link LanternThresholdTally.combine}. */
export type LanternThresholdOutcome =
  | { readonly results: PollResults; readonly culprits: readonly [] }
  | { readonly results?: undefined; readonly culprits: readonly number[] };

export class LanternThresholdTally {
  private readonly publicKey: LanternPublicKey;
  private readonly vks: LanternVerificationKeys;
  private readonly parties: number;
  private readonly threshold: number;
  private readonly approvers: ReadonlyMap<number, FinalizedListVerifier>;
  /** Interval tallies prepared so far, per manifest digest. */
  private readonly intervals = new Map<string, number>();
  /** Interval partial decryptions so far, per manifest digest and share. */
  private readonly shareIntervals = new Map<string, number>();
  /** Tallies built by prepare(); combine() accepts only these. */
  private readonly prepared = new WeakSet<PreparedLanternTally>();

  constructor(
    private readonly suite: LanternBallotSuite,
    config: LanternThresholdConfig,
  ) {
    const { publicKey, verificationKeys, parties, threshold, approvers } = config;
    checkLanternTrustees(suite.params, parties, threshold);
    if (publicKey?.params !== suite.params || verificationKeys?.params !== suite.params) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'the threshold key uses another Lantern parameter set',
      );
    }
    if (publicKey.parties !== parties) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        `the public key has ${publicKey.parties} contributors, expected ${parties}`,
      );
    }
    if (
      verificationKeys.parties !== parties ||
      verificationKeys.threshold !== threshold ||
      !bytesEqual(verificationKeys.publicKeyFingerprint, publicKey.fingerprint)
    ) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'the verification keys belong to another key or configuration',
      );
    }
    if (!(approvers instanceof Map)) {
      throw new TypeError('approvers must be a Map of trustee verifiers');
    }
    const bound = new Map<number, FinalizedListVerifier>();
    for (const [index, verify] of approvers) {
      if (typeof verify !== 'function') {
        throw new TypeError(`approver ${index} is not a verifier function`);
      }
      bound.set(index, verify);
    }
    if (bound.size < threshold) {
      throw new RangeError(
        `${bound.size} approvers cannot reach the threshold of ${threshold}`,
      );
    }
    this.publicKey = publicKey;
    this.vks = verificationKeys;
    this.parties = parties;
    this.threshold = threshold;
    this.approvers = bound;
  }

  /** The decryption plan of a contest under this threshold key. */
  decryptionPlan(plan: LanternEncodingPlan): LanternDecryptionPlan {
    return planLanternDecryption(this.suite.ahe, this.suite.params, plan, {
      kind: 'threshold',
      parties: this.parties,
      threshold: this.threshold,
    });
  }

  /** Interval tallies prepared so far for a manifest digest. */
  intervalTallies(manifestDigest: Uint8Array): number {
    return this.intervals.get(toHex(manifestDigest)) ?? 0;
  }

  /**
   * Coordinator side: checks `threshold` approvals of the finalized list
   * from the bound approvers (NotFinalized otherwise) and builds its proven
   * tally. An interval tally is refused under replace-latest and beyond the
   * plan's maxIntervalTallies (DecryptionBudgetExceeded); the final tally is
   * never counted against that cap.
   */
  prepare(
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    options: LanternPrepareOptions = {},
  ): PreparedLanternTally {
    const interval = options.interval === true;
    const { plan, tally, decryptionPlan } = this.verifiedTally(list, approvals, interval);
    if (interval) {
      this.countInterval(this.intervals, toHex(list.manifestDigest), decryptionPlan);
    }
    const prepared: PreparedLanternTally = Object.freeze({
      list,
      plan,
      decryptionPlan,
      tally,
      interval,
    });
    this.prepared.add(prepared);
    return prepared;
  }

  /**
   * Trustee side: one partial decryption with its proof. The participant
   * set must hold the share's own index (RangeError). The trustee checks
   * `threshold` approvals of the list from the bound approvers
   * (NotFinalized otherwise), rebuilds the proven tally from the list, and
   * applies the interval rules for this share (refused under replace-latest
   * and beyond maxIntervalTallies). Only then is the share's own ledger
   * charged and the share read (DecryptionBudgetExceeded when the ledger
   * refuses or fails). A tally supplied by the caller is never decrypted.
   */
  async partialDecrypt(
    share: LanternKeyShare,
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    participants: readonly number[],
    ledger: LanternLedger,
    options: LanternPrepareOptions = {},
  ): Promise<LanternVerifiablePartial> {
    if (
      share?.params !== this.suite.params ||
      !bytesEqual(share.publicKeyFingerprint, this.publicKey.fingerprint)
    ) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'the key share belongs to another key',
      );
    }
    this.checkParticipants(share.index, participants);
    const interval = options.interval === true;
    const { tally, decryptionPlan } = this.verifiedTally(list, approvals, interval);
    if (interval) {
      this.countInterval(
        this.shareIntervals,
        `${toHex(list.manifestDigest)}:${share.index}`,
        decryptionPlan,
      );
    }
    return withAheErrorsAsync(() =>
      this.suite.ahe.ahePartialDecryptVerifiableTally(
        share,
        tally,
        participants,
        this.vks,
        ledger,
      ),
    );
  }

  /**
   * Verifies the partials of the participant set against the tally that
   * prepare() built on this object and combines them. Any other prepared
   * tally is refused (NotFinalized). Returns the results, or the trustees
   * whose partial is missing or invalid (the tally can then be decrypted
   * again by a set without them).
   */
  combine(
    prepared: PreparedLanternTally,
    participants: readonly number[],
    items: readonly LanternVerifiablePartial[],
  ): LanternThresholdOutcome {
    if (!this.prepared.has(prepared)) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.NotFinalized,
        'combine accepts only a tally built by prepare() on this object',
      );
    }
    const { ahe, params } = this.suite;
    const res = withAheErrors(() =>
      ahe.combineVerifiedAhePartialDecryptions(
        this.publicKey,
        this.vks,
        prepared.tally.ciphertext,
        participants,
        items,
      ),
    );
    if (res.culprits.length > 0 || !res.slots) {
      return { culprits: Object.freeze([...res.culprits]) };
    }
    const counters = ahe.decodeCounters(params, res.slots, prepared.plan.choiceCount);
    return { results: lanternResult(prepared.list, counters), culprits: [] as const };
  }

  /**
   * Checks the approvals against the bound approvers, refuses an interval
   * tally under replace-latest, and rebuilds the proven tally of the list.
   */
  private verifiedTally(
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    interval: boolean,
  ): {
    readonly plan: LanternEncodingPlan;
    readonly tally: LanternTally;
    readonly decryptionPlan: LanternDecryptionPlan;
  } {
    verifyFinalizedApprovals(list, approvals, this.approvers, this.threshold);
    if (interval && list.manifest.revotePolicy === 'replace-latest') {
      throw new Error('Interval tallies are refused under revotePolicy replace-latest');
    }
    const { plan, tally } = tallyLanternList(this.suite, this.publicKey, list);
    return { plan, tally, decryptionPlan: this.decryptionPlan(plan) };
  }

  /**
   * The participant set must hold at least `threshold` distinct trustee
   * indices in 1..parties, including the share's own (RangeError).
   */
  private checkParticipants(index: number, participants: readonly number[]): void {
    const set = new Set(participants);
    if (
      !Array.isArray(participants) ||
      set.size !== participants.length ||
      set.size < this.threshold ||
      participants.some((p) => !Number.isSafeInteger(p) || p < 1 || p > this.parties) ||
      !set.has(index)
    ) {
      throw new RangeError(
        `participants must be at least ${this.threshold} distinct trustees of 1..${this.parties}, including trustee ${index}`,
      );
    }
  }

  /** Counts one interval tally, refusing it beyond maxIntervalTallies. */
  private countInterval(
    counts: Map<string, number>,
    key: string,
    decryptionPlan: LanternDecryptionPlan,
  ): void {
    const used = counts.get(key) ?? 0;
    if (used >= decryptionPlan.maxIntervalTallies) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.DecryptionBudgetExceeded,
        `at most ${decryptionPlan.maxIntervalTallies} interval tallies fit; the rest of the budget is the final tally`,
      );
    }
    counts.set(key, used + 1);
  }
}
