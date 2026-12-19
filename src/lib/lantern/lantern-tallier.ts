/**
 * Single-key Lantern tallier. It holds the poll's secret key and its
 * decryption ledger, and tallies only finalized ballot lists approved by
 * the required signers. There is no synchronous tally path: every
 * decryption is charged to the ledger first.
 */
import type { PollResults } from '../interfaces/index.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import {
  verifyFinalizedApprovals,
  type FinalizedBallotList,
  type FinalizedListApproval,
  type FinalizedListVerifier,
} from '../contest/finalize.js';
import type {
  LanternLedger,
  LanternPublicKey,
  LanternSecretKey,
} from './ahe-module.js';
import {
  planLanternDecryption,
  type LanternDecryptionPlan,
} from './decryption-plan.js';
import type { LanternEncodingPlan } from './encoding-plan.js';
import { withAheErrorsAsync } from './lantern-errors.js';
import { lanternResult, tallyLanternList } from './lantern-results.js';
import type { LanternBallotSuite } from './lantern-suite.js';

/** Key material of a single-key Lantern tallier. */
export interface LanternTallierKeys {
  readonly publicKey: LanternPublicKey;
  readonly secretKey: LanternSecretKey;
}

export class LanternPollTallier {
  private _disposed = false;

  /**
   * @param suite - the Lantern suite of the poll
   * @param keys - the poll's key pair (generateLanternPollKeys)
   * @param ledger - durable decryption ledger for this key
   */
  constructor(
    private readonly suite: LanternBallotSuite,
    private readonly keys: LanternTallierKeys,
    private readonly ledger: LanternLedger,
  ) {
    if (!keys?.secretKey) throw new Error('private key must be provided');
    if (!keys.publicKey) throw new Error('public key must be provided');
    if (typeof ledger?.reserve !== 'function') {
      throw new Error('a decryption ledger must be provided');
    }
    if (
      keys.secretKey.params !== suite.params ||
      keys.publicKey.params !== suite.params
    ) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'the key uses another Lantern parameter set',
      );
    }
  }

  /** The decryption plan of a contest under this key. */
  decryptionPlan(plan: LanternEncodingPlan): LanternDecryptionPlan {
    return planLanternDecryption(this.suite.ahe, this.suite.params, plan, {
      kind: 'single',
    });
  }

  /**
   * Tallies a finalized ballot list. The list must carry `threshold` valid
   * approvals from `verifiers` (NotFinalized otherwise); for a single-key
   * poll the authority is the one verifier. The manifest must name this
   * suite and key. Every ballot proof is checked again against its context
   * (expectedBallotContext(manifestDigest, voterKey)), the decryption is
   * charged to the ledger (DecryptionBudgetExceeded when it refuses or
   * fails), and the counters give the result.
   */
  async tallyFinalized(
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    verifiers: ReadonlyMap<number, FinalizedListVerifier>,
    threshold = 1,
  ): Promise<PollResults> {
    if (this._disposed) throw new Error('LanternPollTallier has been disposed');
    verifyFinalizedApprovals(list, approvals, verifiers, threshold);
    const { plan, tally } = tallyLanternList(this.suite, this.keys.publicKey, list);
    this.decryptionPlan(plan);
    const { ahe, params } = this.suite;
    const slots = await withAheErrorsAsync(() =>
      ahe.aheDecryptTally(this.keys.secretKey, tally, this.ledger),
    );
    return lanternResult(list, ahe.decodeCounters(params, slots, plan.choiceCount));
  }

  /** Zeroes the secret key seed. The tallier refuses every later tally. */
  dispose(): void {
    this.keys.secretKey.seed.fill(0);
    this._disposed = true;
  }

  get disposed(): boolean {
    return this._disposed;
  }
}
