/**
 * Dealerless 3-of-5 threshold tallies: verified partials combine to the
 * plaintext totals, a corrupted partial names its trustee, more than
 * maxParties trustees are refused, interval tallies stop at the plan's
 * cap while the final tally stays possible, and trustees refuse any list
 * or tally the bound approvers did not approve, before any ledger charge.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { VotingMethod } from '../../src/lib/enumerations/voting-method.js';
import {
  approveFinalizedList,
  computeFinalizedDigests,
  finalizeContestBallots,
  type FinalizedBallotList,
  type FinalizedListApproval,
  type FinalizedListVerifier,
} from '../../src/lib/contest/finalize.js';
import { BallotSuiteErrorType } from '../../src/lib/suites/errors.js';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  LanternThresholdTally,
  lanternPollKey,
  type LanternBallotSuite,
  type LanternKeyShare,
  type LanternLedger,
  type LanternPrepareOptions,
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
  function tallyFor(approvers: ReadonlyMap<number, FinalizedListVerifier> = verifiers) {
    return new LanternThresholdTally(suite, {
      publicKey: ceremony.publicKey,
      verificationKeys: ceremony.verificationKeys,
      parties: N,
      threshold: T,
      approvers,
    });
  }
  function share(i: number): LanternKeyShare {
    return ceremony.shares[i - 1] as LanternKeyShare;
  }
  /** A ledger that counts reserve() calls. */
  function countingLedger(): LanternLedger & { calls: number } {
    const inner = newLedger();
    const ledger = {
      calls: 0,
      reserve: (r: Parameters<LanternLedger['reserve']>[0]) => {
        ledger.calls++;
        return inner.reserve(r);
      },
    };
    return ledger;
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
  /** The list cut down to its first ballot, with consistent digests. */
  function oneBallotList(list: FinalizedBallotList): FinalizedBallotList {
    const ballots = [list.ballots[0]];
    return { ...list, ballots, ...computeFinalizedDigests(list.manifestDigest, ballots) };
  }
  async function partials(
    t: LanternThresholdTally,
    list: FinalizedBallotList,
    approvals: readonly FinalizedListApproval[],
    who: readonly number[],
    options: LanternPrepareOptions = {},
  ): Promise<LanternVerifiablePartial[]> {
    const ledger = newLedger();
    const out: LanternVerifiablePartial[] = [];
    for (const i of who) {
      out.push(await t.partialDecrypt(share(i), list, approvals, who, ledger, options));
    }
    return out;
  }
  it('verified partials of trustees {1, 3, 5} combine to the plaintext totals', async () => {
    const ballots = [[1n, 0n, 0n], [0n, 1n, 0n], [1n, 0n, 0n], [0n, 0n, 1n]];
    const { list, approvals } = contestWith(ballots);
    const t = tallyFor();
    const prepared = t.prepare(list, approvals);
    expect(prepared.tally.ballots).toBe(4);
    const who = [1, 3, 5];
    const items = await partials(t, list, approvals, who);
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
    const retry = t.combine(prepared, again, await partials(t, list, approvals, again));
    expect(retry.results?.tallies).toEqual([2n, 1n, 1n]);
  });
  it('refuses a list approved by fewer trustees than the threshold', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]]);
    const t = tallyFor();
    expectSuiteError(() => t.prepare(list, approvals.slice(0, 2)), BallotSuiteErrorType.NotFinalized);
    const ledger = countingLedger();
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), list, approvals.slice(0, 2), [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    expect(ledger.calls).toBe(0);
  });
  it('a coordinator asking for one ballot is refused, with no budget charged', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n], [0n, 1n, 0n]]);
    const t = tallyFor();
    const prepared = t.prepare(list, approvals);
    const forged = oneBallotList(list);
    const ledger = countingLedger();
    // The old API took a prepared tally; a forged one-ballot prepared object
    // is not accepted in place of the list.
    const forgedPrepared = { ...prepared, list: forged } as unknown as FinalizedBallotList;
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), forgedPrepared, approvals, [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), forged, approvals, [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    expect(ledger.calls).toBe(0);
  });
  it('a trustee refuses a one-ballot list cut from an approved list, before any ledger charge', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n], [0n, 1n, 0n]]);
    const forged = oneBallotList(list);
    const t = tallyFor();
    const ledger = countingLedger();
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), forged, approvals, [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    expectSuiteError(() => t.prepare(forged, approvals), BallotSuiteErrorType.NotFinalized);
    expect(ledger.calls).toBe(0);
  });
  it('a trustee refuses a list approved by signers outside its bound approvers', async () => {
    const { list } = contestWith([[1n, 0n, 0n], [0n, 1n, 0n]]);
    const forged = oneBallotList(list);
    // A coordinator signs with its own keys under the trustees' indices.
    const impostors = [1, 2, 3].map((i) => new TestMember(`impostor-${i}`));
    const forgedApprovals = [1, 2, 3].map((i) =>
      approveFinalizedList(forged, { index: i, sign: (d) => impostors[i - 1].sign(d) }),
    );
    const t = tallyFor();
    const ledger = countingLedger();
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), forged, forgedApprovals, [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    expect(ledger.calls).toBe(0);
  });
  it('a trustee refuses approvals from trustees outside its bound set', async () => {
    // Approved by trustees {1, 2, 4}; this trustee binds only {1, 2, 3, 5}.
    const { list, approvals } = contestWith([[1n, 0n, 0n], [0n, 1n, 0n]]);
    const bound = new Map([...verifiers].filter(([i]) => i !== 4));
    const ledger = countingLedger();
    await expectSuiteErrorAsync(
      () => tallyFor(bound).partialDecrypt(share(1), list, approvals, [1, 2, 3], ledger),
      BallotSuiteErrorType.NotFinalized,
    );
    expect(ledger.calls).toBe(0);
  });
  it('a trustee refuses a participant set without itself or below the threshold', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]]);
    const t = tallyFor();
    const ledger = countingLedger();
    for (const who of [[2, 3, 4], [1, 2], [1, 1, 2], [1, 2, 6]]) {
      await expect(t.partialDecrypt(share(1), list, approvals, who, ledger)).rejects.toThrow(RangeError);
    }
    expect(ledger.calls).toBe(0);
  });
  it('combine refuses a prepared tally it did not build', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n], [0n, 1n, 0n]]);
    const t = tallyFor();
    const prepared = t.prepare(list, approvals);
    const who = [1, 2, 3];
    const items = await partials(t, list, approvals, who);
    expectSuiteError(() => t.combine({ ...prepared }, who, items), BallotSuiteErrorType.NotFinalized);
    expectSuiteError(
      () => tallyFor().combine(prepared, who, items),
      BallotSuiteErrorType.NotFinalized,
    );
    expect(t.combine(prepared, who, items).results?.tallies).toEqual([1n, 1n, 0n]);
  });
  it('refuses fewer approvers than the threshold', () => {
    const two = new Map([...verifiers].slice(0, 2));
    expect(() => tallyFor(two)).toThrow(RangeError);
  });
  it('refuses more trustees than params.maxParties (9 > 8)', () => {
    expectSuiteError(
      () =>
        new LanternThresholdTally(suite, {
          publicKey: ceremony.publicKey,
          verificationKeys: ceremony.verificationKeys,
          parties: TOY.maxParties + 1,
          threshold: 5,
          approvers: verifiers,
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
          approvers: verifiers,
        }),
      BallotSuiteErrorType.KeyMismatch,
    );
  });
  it('caps interval tallies at maxIntervalTallies and keeps the final tally possible', async () => {
    // At the full count limit one tally costs a full decryption: a 3-of-5
    // share fits floor(16 / 3) = 5 tallies, so 4 interval tallies + final.
    const { list, approvals } = contestWith([[0n, 1n, 0n], [0n, 1n, 0n]], { maxCountedBallots: TOY.maxWeight });
    const t = tallyFor();
    const first = t.prepare(list, approvals, { interval: true });
    expect(first.decryptionPlan).toMatchObject({ maxTallies: 5, maxIntervalTallies: 4 });
    for (let i = 1; i < 4; i++) t.prepare(list, approvals, { interval: true });
    expect(t.intervalTallies(list.manifestDigest)).toBe(4);
    expectSuiteError(
      () => t.prepare(list, approvals, { interval: true }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    // The final tally is still prepared and decrypts within every share's budget.
    const final = t.prepare(list, approvals);
    expect(final.interval).toBe(false);
    const who = [2, 3, 4];
    expect(t.combine(final, who, await partials(t, list, approvals, who)).results?.tallies).toEqual([0n, 2n, 0n]);
  });
  it('each share counts the interval cap itself, before any ledger charge', async () => {
    const { list, approvals } = contestWith([[0n, 1n, 0n]], { maxCountedBallots: TOY.maxWeight });
    const t = tallyFor();
    const ledger = countingLedger();
    for (let i = 0; i < 4; i++) {
      await t.partialDecrypt(share(1), list, approvals, [1, 2, 3], ledger, { interval: true });
    }
    expect(ledger.calls).toBe(4);
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), list, approvals, [1, 2, 3], ledger, { interval: true }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
    expect(ledger.calls).toBe(4);
    // Another share has its own count, and the final partial is still allowed.
    await t.partialDecrypt(share(2), list, approvals, [1, 2, 3], ledger, { interval: true });
    await t.partialDecrypt(share(1), list, approvals, [1, 2, 3], ledger);
    expect(ledger.calls).toBe(6);
  });
  it("a share's spent ledger refuses its partial decryption", async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]]);
    const t = tallyFor();
    await expectSuiteErrorAsync(
      () => t.partialDecrypt(share(1), list, approvals, [1, 2, 3], { reserve: async () => false }),
      BallotSuiteErrorType.DecryptionBudgetExceeded,
    );
  });
  it('refuses interval tallies under replace-latest', async () => {
    const { list, approvals } = contestWith([[1n, 0n, 0n]], { revotePolicy: 'replace-latest' });
    expect(() => tallyFor().prepare(list, approvals, { interval: true })).toThrow(/replace-latest/);
    const ledger = countingLedger();
    await expect(
      tallyFor().partialDecrypt(share(1), list, approvals, [1, 2, 3], ledger, { interval: true }),
    ).rejects.toThrow(/replace-latest/);
    expect(ledger.calls).toBe(0);
    expect(() => tallyFor().prepare(list, approvals)).not.toThrow();
  });
  it('tallies an approval contest through the threshold path', async () => {
    const { list, approvals } = contestWith([[1n, 1n, 0n], [0n, 1n, 1n]], {
      method: VotingMethod.Approval,
    });
    const t = tallyFor();
    const prepared = t.prepare(list, approvals);
    const who = [1, 2, 3];
    expect(t.combine(prepared, who, await partials(t, list, approvals, who)).results?.tallies).toEqual([1n, 2n, 1n]);
  });
});
