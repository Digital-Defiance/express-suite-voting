/**
 * Test helpers for the Lantern suite: the injected pq-crypto `./ahe`
 * module (mapped to its source by jest.config.ts), toy parameters, an
 * in-memory ledger, Lantern polls with signed manifests, finalized lists,
 * and an in-process dealerless t-of-N ceremony (TEST ONLY: real trustees
 * run the ceremony on separate machines with sealed share bundles).
 */
import { expect } from '@jest/globals';
import * as ahe from '@digitaldefiance/express-suite-pq-crypto/ahe';
import * as aheTesting from '@digitaldefiance/express-suite-pq-crypto/ahe/testing';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import { Poll } from '../../src/lib/poll-core.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  approveFinalizedList,
  finalizeContestBallots,
  type FinalizedBallotList,
  type FinalizedListApproval,
  type FinalizedListVerifier,
} from '../../src/lib/contest/finalize.js';
import {
  createContest,
  expectedBallotContext,
  signContestManifest,
  type CreateContestInput,
  type SignedContestManifest,
} from '../../src/lib/contest/manifest.js';
import type { ContestRule } from '../../src/lib/contest/count-limit.js';
import type { EncryptedVote } from '../../src/lib/interfaces/encrypted-vote.js';
import type { IPollKey } from '../../src/lib/suites/ballot-suite.js';
import {
  createLanternBallotSuite,
  lanternCountLimit,
  type LanternAheModule,
  type LanternBallotSuite,
  type LanternPublicKey,
} from '../../src/lantern.js';

export { ahe, aheTesting };

/** The real module, typed as voting sees it. */
export const lanternModule: LanternAheModule = ahe;

export const TOY = aheTesting.AHE_PARAMS_TOY;

/** A Lantern suite over toy parameters. */
export function toySuite(): LanternBallotSuite {
  return createLanternBallotSuite(lanternModule, {
    params: TOY,
    allowInsecureTestParams: true,
  });
}

export const newLedger = () => aheTesting.createInMemoryAheLedger();

export function expectSuiteError(fn: () => unknown, type: BallotSuiteErrorType): BallotSuiteError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BallotSuiteError);
    expect((e as BallotSuiteError).type).toBe(type);
    return e as BallotSuiteError;
  }
  throw new Error(`expected BallotSuiteError ${type}`);
}

export async function expectSuiteErrorAsync(
  fn: () => Promise<unknown>,
  type: BallotSuiteErrorType,
): Promise<BallotSuiteError> {
  try {
    await fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BallotSuiteError);
    expect((e as BallotSuiteError).type).toBe(type);
    return e as BallotSuiteError;
  }
  throw new Error(`expected BallotSuiteError ${type}`);
}

/** Options of {@link lanternContest}. */
export interface ContestOptions {
  readonly method?: VotingMethod;
  readonly choices?: readonly string[];
  readonly maxCountedBallots?: number;
  readonly rule?: ContestRule;
  readonly maxScore?: bigint;
  readonly maxWeight?: bigint;
  readonly revotePolicy?: CreateContestInput['revotePolicy'];
  readonly realElection?: boolean;
  readonly electionId?: Uint8Array;
}

/** A Lantern poll with a signed manifest, and everything a test needs around it. */
export interface LanternContest {
  readonly suite: LanternBallotSuite;
  readonly authority: TestMember;
  readonly pollKey: IPollKey<LanternPublicKey>;
  readonly signed: SignedContestManifest;
  readonly poll: Poll<Uint8Array>;
  readonly pollId: Uint8Array;
  readonly choices: readonly string[];
  /** Encrypts counters for a voter, with the context the poll expects. */
  ballot(voter: TestMember, counters: readonly bigint[]): EncryptedVote;
}

export function lanternContest(
  suite: LanternBallotSuite,
  pollKey: IPollKey<LanternPublicKey>,
  opts: ContestOptions = {},
): LanternContest {
  const authority = new TestMember('Authority');
  const method = opts.method ?? VotingMethod.Plurality;
  const choices = opts.choices ?? ['A', 'B', 'C'];
  const pollId = authority.idProvider.generate();
  const signed = signContestManifest(
    authority,
    createContest({
      electionId: opts.electionId ?? Uint8Array.of(0xe1, 0x26),
      contestId: authority.idProvider.toBytes(pollId),
      choices,
      method,
      maxCountedBallots: opts.maxCountedBallots ?? 50,
      pollKey,
      countLimit: lanternCountLimit(suite),
      rule: opts.rule,
      maxScore: opts.maxScore,
      maxWeight: opts.maxWeight,
      revotePolicy: opts.revotePolicy,
    }),
  );
  const poll = new Poll(pollId, [...choices], method, authority, pollKey, {
    signedManifest: signed,
    realElection: opts.realElection,
  });
  const digest = poll.manifestDigest!;
  return {
    suite,
    authority,
    pollKey,
    signed,
    poll,
    pollId,
    choices,
    ballot(voter, counters) {
      const context = expectedBallotContext(digest, voter.idBytes);
      return suite.encrypt(pollKey.publicKey, poll.encodingPlan, counters, context);
    },
  };
}

/** Closes the poll, finalizes its one shard, and has the authority approve it. */
export function finalizeAndApprove(c: LanternContest): {
  list: FinalizedBallotList;
  approvals: FinalizedListApproval[];
  verifiers: Map<number, FinalizedListVerifier>;
} {
  if (!c.poll.isClosed) c.poll.close();
  const list = finalizeContestBallots(c.signed, [c.poll.getShardBallots('shard-1')], c.authority);
  const approvals = [approveFinalizedList(list, { index: 0, sign: (d) => c.authority.sign(d) })];
  const verifiers = new Map<number, FinalizedListVerifier>([
    [0, (s, d) => c.authority.verify(s, d)],
  ]);
  return { list, approvals, verifiers };
}

/**
 * TEST ONLY: an in-process dealerless t-of-N ceremony at toy parameters,
 * modelled on pq-crypto's ahe.e2e.spec.ts (without the sealed transport):
 * a jointly chosen matrix seed, one secret per trustee, commitments, the
 * combined public key, share bundles, assembled shares and the combined
 * share verification keys.
 */
export function dealerlessCeremony(parties: number, threshold: number, context = 'voting-lantern-test') {
  const nonces = Array.from({ length: parties }, () => crypto.getRandomValues(new Uint8Array(32)));
  const commitments = nonces.map((n, i) => ahe.commitAheMatrixNonce(context, i + 1, n));
  const config = {
    params: TOY,
    parties,
    threshold,
    matrixSeed: ahe.deriveAheMatrixSeed(context, nonces, commitments),
    allowInsecureTestParams: true,
  };
  const secrets = Array.from({ length: parties }, (_, i) => ahe.createAheTrusteeSecret(i + 1));
  const contributions = secrets.map((s) => ahe.createAheContribution(config, s));
  const contributionCommitments = contributions.map((c) => ahe.commitAheContribution(config, c));
  const publicKey = ahe.combineAhePublicKey(config, contributionCommitments, contributions);
  const bundles = secrets.map((s) => ahe.createAheShareBundles(config, s));
  const shares = secrets.map((s) =>
    ahe.assembleAheKeyShare(config, s.index, publicKey, bundles.map((b) => b.get(s.index)!), contributions),
  );
  const records = shares.map((s) =>
    ahe.serializeAheVerificationKeyRecord(config, ahe.createAheVerificationKeyRecord(config, s)),
  );
  const verificationKeys = ahe.combineAheVerificationKeys(config, publicKey, records);
  return { config, publicKey, shares, verificationKeys };
}
