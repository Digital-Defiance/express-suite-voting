/**
 * Threshold Lantern tallies (t of N trustees, N <= params.maxParties).
 *
 * The key comes from the trustees' dealerless pq-crypto ceremony; voting
 * only accepts its outputs (the combined public key and the share
 * verification keys) and never sees a share. A tally runs in three steps:
 *
 * 1. prepare(): the coordinator checks the trustees' approvals of a
 *    finalized ballot list and builds one proven tally of it;
 * 2. partialDecrypt(): each participating trustee charges its own ledger
 *    and returns a partial decryption with its proof;
 * 3. combine(): anyone verifies every partial against the verification
 *    keys and combines them, or learns which trustees sent a bad partial.
 *
 * Interval tallies are capped by the decryption plan, so one final tally
 * always fits in every share's budget, and are refused under
 * replace-latest (the counted ballots are known only at close).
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
}

/** Options for {@link LanternThresholdTally.prepare}. */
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
  /** Interval tallies prepared so far, per manifest digest. */
  private readonly intervals = new Map<string, number>();

  constructor(
    private readonly suite: LanternBallotSuite,
    config: LanternThresholdConfig,
  ) {
    const { publicKey, verificationKeys, parties, threshold } = config;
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
    this.publicKey = publicKey;
    this.vks = verificationKeys;
    this.parties = parties;
    this.threshold = threshold;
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
   * Checks `threshold` trustee approvals of the finalized list
   * (NotFinalized otherwise) and builds its proven tally. An interval tally
   * is refused under replace-latest and beyond the plan's
   * maxIntervalTallies (DecryptionBudgetExceeded); the final tally is never
   * counted against that cap.
   */
  prepare(
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    verifiers: ReadonlyMap<number, FinalizedListVerifier>,
    options: LanternPrepareOptions = {},
  ): PreparedLanternTally {
    const interval = options.interval === true;
    verifyFinalizedApprovals(list, approvals, verifiers, this.threshold);
    if (interval && list.manifest.revotePolicy === 'replace-latest') {
      throw new Error('Interval tallies are refused under revotePolicy replace-latest');
    }
    const { plan, tally } = tallyLanternList(this.suite, this.publicKey, list);
    const decryptionPlan = this.decryptionPlan(plan);
    if (interval) {
      const key = toHex(list.manifestDigest);
      const used = this.intervals.get(key) ?? 0;
      if (used >= decryptionPlan.maxIntervalTallies) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.DecryptionBudgetExceeded,
          `at most ${decryptionPlan.maxIntervalTallies} interval tallies fit; the rest of the budget is the final tally`,
        );
      }
      this.intervals.set(key, used + 1);
    }
    return Object.freeze({ list, plan, decryptionPlan, tally, interval });
  }

  /**
   * Trustee side: one partial decryption of a prepared tally with its
   * proof, charged to the trustee's own ledger before the share is read
   * (DecryptionBudgetExceeded when the ledger refuses or fails).
   */
  async partialDecrypt(
    share: LanternKeyShare,
    prepared: PreparedLanternTally,
    participants: readonly number[],
    ledger: LanternLedger,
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
    return withAheErrorsAsync(() =>
      this.suite.ahe.ahePartialDecryptVerifiableTally(
        share,
        prepared.tally,
        participants,
        this.vks,
        ledger,
      ),
    );
  }

  /**
   * Verifies the partials of the participant set and combines them. Returns
   * the results, or the trustees whose partial is missing or invalid (the
   * tally can then be decrypted again by a set without them).
   */
  combine(
    prepared: PreparedLanternTally,
    participants: readonly number[],
    items: readonly LanternVerifiablePartial[],
  ): LanternThresholdOutcome {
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
}
