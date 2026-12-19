import { generateRandomKeysSync } from 'paillier-bigint';
import { VoteEncoder } from '../encoder.js';
import { VotingMethod } from '../enumerations/voting-method.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { paillierPollKey } from '../suites/paillier-suite.js';
import { PollTallier } from '../tallier.js';
import { TestMember } from '../testing/test-member.js';
import {
  approveFinalizedList,
  finalizeContestBallots,
  verifyFinalizedApprovals,
  type FinalizedListVerifier,
  type ShardBallots,
} from './finalize.js';
import {
  contestManifestDigest,
  createContest,
  signContestManifest,
  type RevotePolicy,
  type SignedContestManifest,
} from './manifest.js';

function expectType(fn: () => unknown, type: BallotSuiteErrorType): void {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(BallotSuiteError);
    expect((e as BallotSuiteError).type).toBe(type);
    return;
  }
  throw new Error(`expected ${type}`);
}

const hex = (b: Uint8Array) =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

describe('cross-shard finalization', () => {
  const keys = generateRandomKeysSync(512);
  const pollKey = paillierPollKey(keys.publicKey);
  const encoder = new VoteEncoder(pollKey);
  const authority = new TestMember('Authority');
  const intruder = new TestMember('Intruder');
  const trustees = [0, 1, 2].map((i) => new TestMember(`Trustee ${i}`));
  const verifiers = new Map<number, FinalizedListVerifier>(
    trustees.map((t, i) => [i, (s, d) => t.verify(s, d)]),
  );
  const choices = ['Alice', 'Bob', 'Carol'];

  function contest(
    revotePolicy: RevotePolicy,
    maxCountedBallots = 100,
    signer: TestMember = authority,
  ): SignedContestManifest {
    return signContestManifest(
      signer,
      createContest({
        electionId: Uint8Array.of(0xe1),
        contestId: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12),
        choices,
        method: VotingMethod.Plurality,
        maxCountedBallots,
        pollKey,
        countLimit: { modulus: keys.publicKey.n },
        revotePolicy,
      }),
    );
  }

  /** entries: [voter, choice, castAt] */
  function shard(
    signed: SignedContestManifest,
    shardId: string,
    entries: [number, number, number][],
  ): ShardBallots {
    return {
      manifestDigest: contestManifestDigest(signed.manifest),
      shardId,
      ballots: entries.map(([voter, choice, castAt], seq) => ({
        voterKey: Uint8Array.of(voter),
        record: encoder.encodePlurality(choice, choices.length),
        seq,
        castAt,
      })),
    };
  }

  const picked = (list: ReturnType<typeof finalizeContestBallots>) =>
    list.ballots.map((b) => `${b.voterKey[0]}@${b.shardId}#${b.seq}`);

  it('rejects a shard with another manifest digest', () => {
    const a = contest('reject');
    const b = contest('replace-latest');
    expectType(
      () =>
        finalizeContestBallots(
          a,
          [shard(a, 'p1', [[1, 0, 10]]), shard(b, 'p2', [[2, 0, 10]])],
          authority,
        ),
      BallotSuiteErrorType.ManifestMismatch,
    );
  });

  it('rejects a manifest not signed by the authority', () => {
    const forged = contest('reject', 100, intruder);
    expectType(
      () => finalizeContestBallots(forged, [shard(forged, 'p1', [])], authority),
      BallotSuiteErrorType.ManifestSignatureInvalid,
    );
  });

  it('rejects duplicate shard ids', () => {
    const m = contest('reject');
    expectType(
      () =>
        finalizeContestBallots(
          m,
          [shard(m, 'p1', [[1, 0, 1]]), shard(m, 'p1', [[2, 0, 1]])],
          authority,
        ),
      BallotSuiteErrorType.ManifestMismatch,
    );
  });

  it('reject keeps the earliest ballot per voter across shards', () => {
    const m = contest('reject');
    const list = finalizeContestBallots(
      m,
      [
        shard(m, 'p1', [[1, 0, 100], [2, 1, 20]]),
        shard(m, 'p2', [[1, 1, 50], [3, 2, 30]]),
      ],
      authority,
    );
    expect(picked(list)).toEqual(['2@p1#1', '1@p2#0', '3@p2#1']);
  });

  it('replace-latest keeps the latest ballot per voter across shards', () => {
    const m = contest('replace-latest');
    const list = finalizeContestBallots(
      m,
      [
        shard(m, 'p1', [[1, 0, 100], [2, 1, 20]]),
        shard(m, 'p2', [[1, 1, 50], [3, 2, 30], [3, 0, 40]]),
      ],
      authority,
    );
    expect(picked(list)).toEqual(['1@p1#0', '2@p1#1', '3@p2#2']);
  });

  it('breaks castAt ties by shard id, then sequence', () => {
    const entries: [number, number, number][] = [[1, 0, 5], [1, 1, 5]];
    const r = contest('reject');
    const rList = finalizeContestBallots(
      r,
      [shard(r, 'b', [[1, 2, 5]]), shard(r, 'a', entries)],
      authority,
    );
    expect(picked(rList)).toEqual(['1@a#0']);
    const l = contest('replace-latest');
    const lList = finalizeContestBallots(
      l,
      [shard(l, 'b', [[1, 2, 5]]), shard(l, 'a', entries)],
      authority,
    );
    expect(picked(lList)).toEqual(['1@b#0']);
    const lSame = finalizeContestBallots(l, [shard(l, 'a', entries)], authority);
    expect(picked(lSame)).toEqual(['1@a#1']);
  });

  it('refuses two shards that fit separately but exceed the limit together', () => {
    const m = contest('reject', 3);
    const s1 = shard(m, 'p1', [[1, 0, 1], [2, 0, 2]]);
    const s2 = shard(m, 'p2', [[3, 0, 3], [4, 0, 4]]);
    expect(() => finalizeContestBallots(m, [s1], authority)).not.toThrow();
    expect(() => finalizeContestBallots(m, [s2], authority)).not.toThrow();
    expectType(
      () => finalizeContestBallots(m, [s1, s2], authority),
      BallotSuiteErrorType.CountLimitExceeded,
    );
    // A voter present in both shards counts once.
    const s3 = shard(m, 'p3', [[1, 1, 9], [3, 0, 10]]);
    expect(finalizeContestBallots(m, [s1, s3], authority).ballots).toHaveLength(3);
  });

  it('produces the same digests whatever the shard order', () => {
    const m = contest('reject');
    const s1 = shard(m, 'p1', [[1, 0, 1]]);
    const s2 = shard(m, 'p2', [[2, 1, 2]]);
    const x = finalizeContestBallots(m, [s1, s2], authority);
    const y = finalizeContestBallots(m, [s2, s1], authority);
    expect(hex(x.listDigest)).toBe(hex(y.listDigest));
    expect(hex(x.aggregateDigest)).toBe(hex(y.aggregateDigest));
    expect(hex(x.manifestDigest)).toBe(hex(contestManifestDigest(m.manifest)));
  });

  describe('approvals', () => {
    const m = contest('reject');
    const list = finalizeContestBallots(
      m,
      [shard(m, 'p1', [[1, 0, 1], [2, 1, 2]])],
      authority,
    );
    const approve = (i: number) =>
      approveFinalizedList(list, {
        index: i,
        sign: (d) => trustees[i].sign(d),
      });

    it('needs the threshold number of distinct valid approvals', () => {
      expectType(
        () => verifyFinalizedApprovals(list, [approve(0)], verifiers, 2),
        BallotSuiteErrorType.NotFinalized,
      );
      expectType(
        () =>
          verifyFinalizedApprovals(list, [approve(0), approve(0)], verifiers, 2),
        BallotSuiteErrorType.NotFinalized,
      );
      expect(
        verifyFinalizedApprovals(list, [approve(2), approve(0)], verifiers, 2),
      ).toEqual([0, 2]);
    });

    it('ignores forged and unknown approvals', () => {
      const forged = approveFinalizedList(list, {
        index: 1,
        sign: (d) => intruder.sign(d),
      });
      const unknown = approveFinalizedList(list, {
        index: 7,
        sign: (d) => intruder.sign(d),
      });
      expectType(
        () =>
          verifyFinalizedApprovals(
            list,
            [approve(0), forged, unknown],
            verifiers,
            2,
          ),
        BallotSuiteErrorType.NotFinalized,
      );
    });

    it('refuses a list changed after approval', () => {
      const approvals = [approve(0), approve(1)];
      const trimmed = { ...list, ballots: list.ballots.slice(1) };
      expectType(
        () => verifyFinalizedApprovals(trimmed, approvals, verifiers, 2),
        BallotSuiteErrorType.NotFinalized,
      );
    });
  });

  describe('PollTallier.tallyFinalized', () => {
    const tallier = new PollTallier(authority, keys.privateKey, keys.publicKey);
    const authorityVerifier = new Map<number, FinalizedListVerifier>([
      [0, (s, d) => authority.verify(s, d)],
    ]);

    it('refuses a list without the required approvals', () => {
      const m = contest('reject');
      const list = finalizeContestBallots(m, [shard(m, 'p1', [[1, 0, 1]])], authority);
      expectType(
        () => tallier.tallyFinalized(list, [], authorityVerifier),
        BallotSuiteErrorType.NotFinalized,
      );
      const one = approveFinalizedList(list, {
        index: 0,
        sign: (d) => trustees[0].sign(d),
      });
      expectType(
        () => tallier.tallyFinalized(list, [one], verifiers, 2),
        BallotSuiteErrorType.NotFinalized,
      );
    });

    it('counts only the latest ballot per voter under replace-latest', () => {
      const m = contest('replace-latest');
      const list = finalizeContestBallots(
        m,
        [
          shard(m, 'p1', [[1, 0, 1], [2, 0, 2], [1, 2, 9]]),
          shard(m, 'p2', [[3, 1, 3], [2, 1, 8]]),
        ],
        authority,
      );
      const approval = approveFinalizedList(list, {
        index: 0,
        sign: (d) => authority.sign(d),
      });
      const results = tallier.tallyFinalized(list, [approval], authorityVerifier);
      expect(results.tallies).toEqual([0n, 2n, 1n]);
      expect(results.voterCount).toBe(3);
      expect(results.choices).toEqual(choices);
    });

    it('accepts a trustee-approved list at threshold 2 of 3', () => {
      const m = contest('reject');
      const list = finalizeContestBallots(
        m,
        [shard(m, 'p1', [[1, 0, 1], [2, 0, 2]]), shard(m, 'p2', [[3, 2, 3]])],
        authority,
      );
      const approvals = [1, 2].map((i) =>
        approveFinalizedList(list, { index: i, sign: (d) => trustees[i].sign(d) }),
      );
      expect(tallier.tallyFinalized(list, approvals, verifiers, 2).tallies).toEqual([
        2n,
        0n,
        1n,
      ]);
    });

    it('refuses a contest for another poll key', () => {
      const other = generateRandomKeysSync(512);
      const otherTallier = new PollTallier(
        authority,
        other.privateKey,
        other.publicKey,
      );
      const m = contest('reject');
      const list = finalizeContestBallots(m, [shard(m, 'p1', [[1, 0, 1]])], authority);
      const approval = approveFinalizedList(list, {
        index: 0,
        sign: (d) => authority.sign(d),
      });
      expectType(
        () => otherTallier.tallyFinalized(list, [approval], authorityVerifier),
        BallotSuiteErrorType.KeyMismatch,
      );
    });
  });
});
