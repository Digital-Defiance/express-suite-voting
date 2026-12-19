/**
 * Shared steps of the Lantern talliers: checking a finalized list against
 * the suite and key, building the proven tally, and reading the result.
 */
import type { PollResults } from '../interfaces/index.js';
import { additiveResult } from '../method-results.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { bytesEqual } from '../contest/bytes.js';
import type { FinalizedBallotList } from '../contest/finalize.js';
import type { LanternPublicKey, LanternTally } from './ahe-module.js';
import type { LanternEncodingPlan } from './encoding-plan.js';
import type { LanternBallotSuite } from './lantern-suite.js';

/** A finalized list turned into one proven Lantern tally. */
export interface LanternListTally {
  readonly plan: LanternEncodingPlan;
  readonly tally: LanternTally;
}

/**
 * Checks that the list's manifest names this suite and key, then adds
 * every ballot into one proven tally whose contexts and contest come from
 * the manifest digest and each ballot's voter key. The tally's weight is
 * recomputed by pq-crypto from the ballots.
 */
export function tallyLanternList(
  suite: LanternBallotSuite,
  publicKey: LanternPublicKey,
  list: FinalizedBallotList,
): LanternListTally {
  const manifest = list.manifest;
  if (manifest.ballotSuite !== suite.id) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.WrongSuite,
      'the Lantern tallier tallies Lantern contests only',
    );
  }
  if (!bytesEqual(manifest.publicKeyFingerprint, suite.publicKeyFingerprint(publicKey))) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.KeyMismatch,
      'the contest manifest names another poll key',
    );
  }
  const plan = suite.planEncoding({
    method: manifest.method,
    choiceCount: manifest.choices.length,
    rule: manifest.rule,
    maxCountedBallots: manifest.maxCountedBallots,
  });
  if (list.ballots.length === 0) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'the finalized list has no ballots to tally',
    );
  }
  const tally = suite.aggregate(
    publicKey,
    plan,
    list.ballots.map((b) => b.record),
    {
      manifestDigest: list.manifestDigest,
      voterKeys: list.ballots.map((b) => b.voterKey),
    },
  );
  if (tally.ballots !== list.ballots.length) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'the tally weight does not match the finalized list',
    );
  }
  return { plan, tally };
}

/** The poll result from decrypted counters (Lantern methods are additive). */
export function lanternResult(
  list: FinalizedBallotList,
  counters: bigint[],
): PollResults {
  return additiveResult(
    {
      method: list.manifest.method,
      choices: list.manifest.choices,
      voterCount: list.ballots.length,
    },
    counters,
  );
}
