/**
 * Ballot checks at cast time (proof bound to the manifest and voter,
 * duplicates, key and record shape), proven tallies with the manifest's
 * contexts, aggregators and their weight bound, persistence refusal, and
 * per-poll keys.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { JurisdictionLevel } from '../../src/lib/enumerations/jurisdictional-level.js';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import { CountyAggregator, PrecinctAggregator } from '../../src/lib/hierarchical-aggregator.js';
import { expectedBallotContext } from '../../src/lib/contest/manifest.js';
import { Poll } from '../../src/lib/poll-core.js';
import { BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import { NodeCheckpointManager } from '../../src/node/node-persistent-state.js';
import {
  createLanternBallotSuite,
  generateLanternPollKeys,
  LanternPollTallier,
  type LanternBallotSuite,
  type LanternPollKeys,
  type LanternTally,
} from '../../src/lantern.js';
import {
  expectSuiteError,
  expectSuiteErrorAsync,
  finalizeAndApprove,
  lanternContest,
  lanternModule,
  newLedger,
  TOY,
  toySuite,
} from './helpers.js';

describe('Lantern ballots at cast time', () => {
  let suite: LanternBallotSuite;
  let keys: LanternPollKeys;
  beforeAll(() => {
    suite = toySuite();
    keys = generateLanternPollKeys(suite);
  });

  it('accepts a ballot proven for this voter and this manifest', () => {
    const c = lanternContest(suite, keys.pollKey);
    const voter = new TestMember('voter');
    const receipt = c.poll.vote(voter, c.ballot(voter, [0n, 0n, 1n]));
    expect(c.poll.verifyReceipt(voter, receipt)).toBe(true);
  });

  it("refuses a ballot proven for another voter's context", () => {
    const c = lanternContest(suite, keys.pollKey);
    const alice = new TestMember('alice');
    const mallory = new TestMember('mallory');
    expectSuiteError(() => c.poll.vote(mallory, c.ballot(alice, [1n, 0n, 0n])), BallotSuiteErrorType.MalformedBallot);
  });

  it("refuses a ballot proven for another manifest's context", () => {
    const c = lanternContest(suite, keys.pollKey);
    const other = lanternContest(suite, keys.pollKey, { electionId: Uint8Array.of(0xe2) });
    const voter = new TestMember('voter');
    expectSuiteError(() => c.poll.vote(voter, other.ballot(voter, [1n, 0n, 0n])), BallotSuiteErrorType.MalformedBallot);
  });

  it('refuses a ballot already cast, before checking its proof', () => {
    const c = lanternContest(suite, keys.pollKey, { revotePolicy: 'replace-latest' });
    const voter = new TestMember('voter');
    const ballot = c.ballot(voter, [1n, 0n, 0n]);
    c.poll.vote(voter, ballot);
    // The same voter replaying the same ciphertext, and another voter copying it.
    expectSuiteError(() => c.poll.vote(voter, ballot), BallotSuiteErrorType.DuplicateBallot);
    expectSuiteError(() => c.poll.vote(new TestMember('copier'), ballot), BallotSuiteErrorType.DuplicateBallot);
    // A relabelled copy (different weight field) is still the same ballot.
    const bytes = new Uint8Array(ballot.ciphertexts[0]);
    bytes[8] = 7;
    expectSuiteError(
      () => c.poll.vote(voter, { ...ballot, ciphertexts: [bytes] }),
      BallotSuiteErrorType.DuplicateBallot,
    );
  });

  it('refuses a ballot without its proof, from another key, or of another shape', () => {
    const c = lanternContest(suite, keys.pollKey);
    const voter = new TestMember('voter');
    const ballot = c.ballot(voter, [1n, 0n, 0n]);
    expectSuiteError(() => c.poll.vote(voter, { ...ballot, proof: undefined }), BallotSuiteErrorType.MalformedBallot);
    expectSuiteError(
      () => c.poll.vote(voter, { ...ballot, ciphertexts: [ballot.ciphertexts[0], ballot.ciphertexts[0]] }),
      BallotSuiteErrorType.MalformedBallot,
    );
    expectSuiteError(
      () => c.poll.vote(voter, { ...ballot, ciphertexts: [Uint8Array.of(1, 2, 3)] }),
      BallotSuiteErrorType.MalformedBallot,
    );
    const otherKeys = generateLanternPollKeys(suite);
    const context = expectedBallotContext(c.poll.manifestDigest!, voter.idBytes);
    const foreign = suite.encrypt(otherKeys.publicKey, c.poll.encodingPlan, [1n, 0n, 0n], context);
    expectSuiteError(() => c.poll.vote(voter, foreign), BallotSuiteErrorType.KeyMismatch);
    expect(c.poll.voterCount).toBe(0);
  });

  it('accepts a ballot read back from a Node Buffer at an offset', () => {
    const c = lanternContest(suite, keys.pollKey);
    const voter = new TestMember('voter');
    const ballot = c.ballot(voter, [0n, 1n, 0n]);
    const backing = Buffer.alloc(ballot.ciphertexts[0].length + 5);
    backing.set(ballot.ciphertexts[0], 5);
    const view = backing.subarray(5);
    c.poll.vote(voter, { ...ballot, ciphertexts: [view] });
    backing.fill(0);
    expect(c.poll.voterCount).toBe(1);
  });
});

describe('Lantern tallies', () => {
  let suite: LanternBallotSuite;
  let keys: LanternPollKeys;
  beforeAll(() => {
    suite = toySuite();
    keys = generateLanternPollKeys(suite);
  });

  it("refuses a proven tally whose contexts are built from another voter's key", () => {
    const c = lanternContest(suite, keys.pollKey);
    const voters = [new TestMember('a'), new TestMember('b')];
    for (const v of voters) c.poll.vote(v, c.ballot(v, [1n, 0n, 0n]));
    c.poll.close();
    const records = Array.from(c.poll.getEncryptedVotes().values());
    const digest = c.poll.manifestDigest!;
    const own = voters.map((v) => v.idBytes);
    const plan = c.poll.encodingPlan;
    // Correct binding: accepted.
    expect(suite.aggregate(keys.publicKey, plan, records, { manifestDigest: digest, voterKeys: own }).ballots).toBe(2);
    // Each ballot checked against the other voter's context.
    expectSuiteError(
      () => suite.aggregate(keys.publicKey, plan, records, { manifestDigest: digest, voterKeys: [...own].reverse() }),
      BallotSuiteErrorType.MalformedBallot,
    );
    // Another manifest's contexts.
    expectSuiteError(
      () => suite.aggregate(keys.publicKey, plan, records, { manifestDigest: new Uint8Array(32).fill(1), voterKeys: own }),
      BallotSuiteErrorType.MalformedBallot,
    );
    // One voter key for both ballots: a repeated context.
    expectSuiteError(
      () => suite.aggregate(keys.publicKey, plan, records, { manifestDigest: digest, voterKeys: [own[0], own[0]] }),
      BallotSuiteErrorType.DuplicateBallot,
    );
    expectSuiteError(
      () => suite.aggregate(keys.publicKey, c.poll.encodingPlan, records),
      BallotSuiteErrorType.ManifestMismatch,
    );
  });

  it('the tally weight is the ballot count recomputed by pq-crypto', () => {
    const c = lanternContest(suite, keys.pollKey);
    for (let i = 0; i < 3; i++) {
      const v = new TestMember('v');
      c.poll.vote(v, c.ballot(v, [0n, 1n, 0n]));
    }
    const tally = new PrecinctAggregator(c.poll, { id: c.pollId, name: 'P1', levelCode: JurisdictionLevel.Precinct }).getTally()
      .tally as LanternTally;
    expect(tally.ballots).toBe(3);
    expect(tally.proven).toBe(true);
    expect(tally.contest).toEqual(c.poll.manifestDigest);
  });

  it('two precinct tallies of one contest combine at the county and decrypt to the sum', async () => {
    const c = lanternContest(suite, keys.pollKey);
    const precinct2 = new Poll(c.pollId, [...c.choices], VotingMethod.Plurality, c.authority, keys.pollKey, {
      signedManifest: c.signed,
    });
    const want = [0n, 0n, 0n];
    const cast = (poll: Poll<Uint8Array>, choice: number) => {
      const v = new TestMember('v');
      const counters = [0n, 0n, 0n];
      counters[choice] = 1n;
      want[choice] += 1n;
      poll.vote(v, suite.encrypt(keys.publicKey, poll.encodingPlan, counters, expectedBallotContext(poll.manifestDigest!, v.idBytes)));
    };
    [0, 1, 0].forEach((ch) => cast(c.poll, ch));
    [2, 0].forEach((ch) => cast(precinct2, ch));
    const p1 = new PrecinctAggregator(c.poll, { id: Uint8Array.of(1), name: 'P1', levelCode: JurisdictionLevel.Precinct });
    const p2 = new PrecinctAggregator(precinct2, { id: Uint8Array.of(2), name: 'P2', levelCode: JurisdictionLevel.Precinct });
    const county = new CountyAggregator({ id: Uint8Array.of(9), name: 'County', levelCode: JurisdictionLevel.County }, keys.pollKey);
    county.addPrecinctTally(p1.getTally());
    county.addPrecinctTally(p2.getTally());
    const combined = county.getTally();
    const tally = combined.tally as LanternTally;
    expect(combined.voterCount).toBe(5);
    expect(tally.ballots).toBe(5);
    // Decrypt the combined tally directly to check the sum (voting's own
    // talliers decrypt finalized lists only).
    const slots = await lanternModule.aheDecryptTally(keys.secretKey, tally, newLedger());
    expect(lanternModule.decodeCounters(TOY, slots, 3)).toEqual(want);
  });

  it('combining the same precinct twice, or tallies of two contests, is refused', () => {
    const a = lanternContest(suite, keys.pollKey);
    const b = lanternContest(suite, keys.pollKey);
    const tallyOf = (c: typeof a) => {
      const v = new TestMember('v');
      c.poll.vote(v, c.ballot(v, [1n, 0n, 0n]));
      return new PrecinctAggregator(c.poll, { id: Uint8Array.of(1), name: 'P', levelCode: JurisdictionLevel.Precinct }).getTally()
        .tally as LanternTally;
    };
    const ta = tallyOf(a);
    const tb = tallyOf(b);
    expectSuiteError(() => suite.combineTallies(keys.publicKey, [ta, ta]), BallotSuiteErrorType.DuplicateBallot);
    expectSuiteError(() => suite.combineTallies(keys.publicKey, [ta, tb]), BallotSuiteErrorType.ManifestMismatch);
  });

  it('a combined tally above W fails with TallyWeightExceeded (stubbed module)', () => {
    const weightError = Object.assign(new Error('at most 1048576 ballots per tally'), { code: 'WEIGHT_EXCEEDED' });
    const stubbed = createLanternBallotSuite(
      {
        ...lanternModule,
        aheCombineTallies: () => {
          throw weightError;
        },
      },
      { params: TOY, allowInsecureTestParams: true },
    );
    const e = expectSuiteError(
      () => stubbed.combineTallies(keys.publicKey, [{} as LanternTally]),
      BallotSuiteErrorType.TallyWeightExceeded,
    );
    expect(e.cause).toBe(weightError);
  });

  it('Lantern tallies are process-local: the node checkpoint manager refuses them', async () => {
    const c = lanternContest(suite, keys.pollKey);
    const v = new TestMember('v');
    c.poll.vote(v, c.ballot(v, [1n, 0n, 0n]));
    const config = { id: Uint8Array.of(1), name: 'P1', levelCode: JurisdictionLevel.Precinct };
    const tally = new PrecinctAggregator(c.poll, config).getTally();
    const dir = mkdtempSync(join(tmpdir(), 'voting-lantern-'));
    try {
      await expectSuiteErrorAsync(
        () => new NodeCheckpointManager(config, dir).saveCheckpoint(tally),
        BallotSuiteErrorType.WrongSuite,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('Lantern per-poll keys and the single-key tallier', () => {
  it('generates a fresh random key per poll', () => {
    const suite = toySuite();
    const a = generateLanternPollKeys(suite);
    const b = generateLanternPollKeys(suite);
    expect(a.publicKey.fingerprint).not.toEqual(b.publicKey.fingerprint);
    expect(a.secretKey.seed).not.toEqual(b.secretKey.seed);
    expect(a.pollKey.suite).toBe(suite);
  });

  it('dispose() zeroes the secret seed and refuses later tallies', async () => {
    const suite = toySuite();
    const keys = generateLanternPollKeys(suite);
    const c = lanternContest(suite, keys.pollKey);
    const v = new TestMember('v');
    c.poll.vote(v, c.ballot(v, [1n, 0n, 0n]));
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    const tallier = new LanternPollTallier(suite, keys, newLedger());
    expect((await tallier.tallyFinalized(list, approvals, verifiers)).tallies).toEqual([1n, 0n, 0n]);
    expect(keys.secretKey.seed.some((b) => b !== 0)).toBe(true);
    tallier.dispose();
    expect(tallier.disposed).toBe(true);
    expect(keys.secretKey.seed.every((b) => b === 0)).toBe(true);
    await expect(tallier.tallyFinalized(list, approvals, verifiers)).rejects.toThrow(/disposed/);
  });

  it('refuses a list without the approvals, or for another key', async () => {
    const suite = toySuite();
    const keys = generateLanternPollKeys(suite);
    const c = lanternContest(suite, keys.pollKey);
    const v = new TestMember('v');
    c.poll.vote(v, c.ballot(v, [1n, 0n, 0n]));
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    await expectSuiteErrorAsync(
      () => new LanternPollTallier(suite, keys, newLedger()).tallyFinalized(list, [], verifiers),
      BallotSuiteErrorType.NotFinalized,
    );
    const other = generateLanternPollKeys(suite);
    await expectSuiteErrorAsync(
      () => new LanternPollTallier(suite, other, newLedger()).tallyFinalized(list, approvals, verifiers),
      BallotSuiteErrorType.KeyMismatch,
    );
  });
});
