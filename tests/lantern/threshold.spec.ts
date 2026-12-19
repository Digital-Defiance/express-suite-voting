/**
 * Dealerless 3-of-5 threshold tallies: verified partials combine to the
 * plaintext totals, a corrupted partial names its trustee, more than
 * maxParties trustees are refused, and interval tallies stop at the plan's
 * cap while the final tally stays possible.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import {
  approveFinalizedList,
  finalizeContestBallots,
  type FinalizedListVerifier,
} from '../../src/lib/contest/finalize.js';
import { BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  LanternThresholdTally,
  lanternPollKey,
  type LanternBallotSuite,
  type LanternKeyShare,
  type LanternVerifiablePartial,
} from '../../src/lantern.js';
import {
  dealerlessCeremony,
  expectSuiteError,
  expectSuiteErrorAsync,
  lanternContest,
  newLedger,
  TOY,
  toySuite,
  type ContestOptions,
} from './helpers.js';

const N = 5;
const T = 3;

describe('Lantern 3-of-5 dealerless threshold tally (toy parameters)', () => {
  let suite: LanternBallotSuite;
  let ceremony: ReturnType<typeof dealerlessCeremony>;
  const trustees = Array.from({ length: N }, (_, i) => new TestMember(`trustee-${i + 1}`));
  const verifiers = new Map<number, FinalizedListVerifier>(
    trustees.map((t, i) => [i + 1, (s: Uint8Array, d: Uint8Array) => t.verify(s, d)] as const),
  );

  beforeAll(() => {
    suite = toySuite();
    ceremony = dealerlessCeremony(N, T);
  });

  function tallyFor() {
    return new LanternThresholdTally(suite, {
      publicKey: ceremony.publicKey,
      verificationKeys: ceremony.verificationKeys,
      parties: N,
      threshold: T,
    });
  }

  function contestWith(ballots: readonly (readonly bigint[])[], opts: ContestOptions = {}) {
    const c = lanternContest(suite, lanternPollKey(suite, ceremony.publicKey), opts);
    for (const counters of ballots) {
      const v = new TestMember('voter');
      c.poll.vote(v, c.ballot(v, counters));
    }
    c.poll.close();
    const list = finalizeContestBallots(c.signed, [c.poll.getShardBallots('s1')], c.authority);
    const approvals = [1, 2, 4].map((i) =>
      approveFinalizedList(list, { index: i, sign: (d) => trustees[i - 1].sign(d) }),
    );
    return { c, list, approvals };
  }

  async function partials(
    t: LanternThresholdTally,
    prepared: ReturnType<LanternThresholdTally['prepare']>,
    who: readonly number[],
  ): Promise<LanternVerifiablePartial[]> {
    const ledger = newLedger();
    const out: LanternVerifiablePartial[] = [];
    for (const i of who) {
      out.push(await t.partialDecrypt(ceremony.shares[i - 1] as LanternKeyShare, prepared, who, ledger));
    }
    return out;
  }

  it('verified partials of trustees {1, 3, 5} combine to the plaintext totals', async () => {
    const ballots = [[1n, 0n, 0n], [0n, 1n, 0n], [1n, 0n, 0n], [0n, 0n, 1n]];
    const { list, approvals } = contestWith(ballots);
    const t = tallyFor();
    const prepared = t.prepare(list, approvals, verifiers);
    expect(prepared.tally.ballots).toBe(4);
    const who = [1, 3, 5];
    const items = await partials(t, prepared, who);
    const out = t.combine(prepared, who, items);
    expect(out.culprits).toEqual([]);
    expect(out.results?.tallies).toEqual([2n, 1n, 1n]);
    expect(out.results?.winner).toBe(0);

    // Trustee 3 shifts one counter: it is named, and nothing is decrypted.
    const d = new Uint32Array(items[1].partial.d);
    d[1] = (d[1] + 0x10000) >>> 0;
    const tampered = [items[0], { ...items[1], partial: { ...items[1].partial, d } }, items[2]];
    const bad = t.combine(prepared, who, tampered);
    expect(bad.results).toBeUndefined();
    expect(bad.culprits).toEqual([3]);

    // A set without trustee 3 decrypts again.
    const again = [1, 2, 5];
    const retry = t.combine(prepared, again, await partials(t, prepared, again));
    expect(retry.results?.tallies).toEqual([2n, 1n, 1n]);
  });

  it('refuses a list approved by fewer trustees than the threshold', () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]]);
    expectSuiteError(() => tallyFor().prepare(list, approvals.slice(0, 2), verifiers), BallotSuiteErrorType.NotFinalized);
  });

  it('refuses more trustees than params.maxParties (9 > 8)', () => {
    expectSuiteError(
      () =>
        new LanternThresholdTally(suite, {
          publicKey: ceremony.publicKey,
          verificationKeys: ceremony.verificationKeys,
          parties: TOY.maxParties + 1,
          threshold: 5,
        }),
      BallotSuiteErrorType.TooManyTrustees,
    );
  });

  it('refuses verification keys of another configuration', () => {
    expectSuiteError(
      () =>
        new LanternThresholdTally(suite, {
          publicKey: ceremony.publicKey,
          verificationKeys: ceremony.verificationKeys,
          parties: N,
          threshold: 2,
        }),
      BallotSuiteErrorType.KeyMismatch,
    );
  });

  it('caps interval tallies at maxIntervalTallies and keeps the final tally possible', async () => {
    // At the full count limit one tally costs a full decryption: a 3-of-5
    // share fits floor(16 / 3) = 5 tallies, so 4 interval tallies + final.
    const { list, approvals } = contestWith([[0n, 1n, 0n], [0n, 1n, 0n]], { maxCountedBallots: TOY.maxWeight });
    const t = tallyFor();
    const first = t.prepare(list, approvals, verifiers, { interval: true });
    expect(first.decryptionPlan).toMatchObject({ maxTallies: 5, maxIntervalTallies: 4 });
    for (let i = 1; i < 4; i++) t.prepare(list, approvals, verifiers, { interval: true });
    expect(t.intervalTallies(list.manifestDigest)).toBe(4);
    expectSuiteError(
      () => t.prepare(list, approvals, verifiers, { interval: true }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    // The final tally is still prepared and decrypts within every share's budget.
    const final = t.prepare(list, approvals, verifiers);
    expect(final.interval).toBe(false);
    const who = [2, 3, 4];
    expect(t.combine(final, who, await partials(t, final, who)).results?.tallies).toEqual([0n, 2n, 0n]);
  });

  it("a share's spent ledger refuses its partial decryption", async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]]);
    const t = tallyFor();
    const prepared = t.prepare(list, approvals, verifiers);
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(ceremony.shares[0] as LanternKeyShare, prepared, [1, 2, 3], { reserve: async () => false }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
  });

  it('refuses interval tallies under replace-latest', () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]], { revotePolicy: 'replace-latest' });
    expect(() => tallyFor().prepare(list, approvals, verifiers, { interval: true })).toThrow(/replace-latest/);
    expect(() => tallyFor().prepare(list, approvals, verifiers)).not.toThrow();
  });

  it('tallies an approval contest through the threshold path', async () => {
    const { list, approvals } = contestWith([[1n, 1n, 0n], [0n, 1n, 1n]], {
      method: VotingMethod.Approval,
    });
    const t = tallyFor();
    const prepared = t.prepare(list, approvals, verifiers);
    const who = [1, 2, 3];
    expect(t.combine(prepared, who, await partials(t, prepared, who)).results?.tallies).toEqual([1n, 2n, 1n]);
  });
});
