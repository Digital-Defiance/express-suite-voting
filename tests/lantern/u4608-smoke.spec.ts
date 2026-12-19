/**
 * One Lantern-U4608 contest end to end at production parameters. Slow;
 * runs only with VOTING_LANTERN_FULL=1.
 */
import { describe, expect, it } from '@jest/globals';
import { TestMember } from '../../src/lib/testing/test-member.js';
import {
  createLanternBallotSuite,
  generateLanternPollKeys,
  LanternPollTallier,
} from '../../src/lantern.js';
import { ahe, finalizeAndApprove, lanternContest, lanternModule, newLedger } from './helpers.js';

const run = process.env.VOTING_LANTERN_FULL === '1' ? describe : describe.skip;

run('Lantern-U4608 smoke test (VOTING_LANTERN_FULL=1)', () => {
  it('two proven ballots tally through the ledger', async () => {
    const suite = createLanternBallotSuite(lanternModule, { params: ahe.AHE_PARAMS_U4608 });
    const keys = generateLanternPollKeys(suite);
    const c = lanternContest(suite, keys.pollKey, { maxCountedBallots: 1000 });
    for (const counters of [[1n, 0n, 0n], [0n, 0n, 1n]]) {
      const v = new TestMember('voter');
      c.poll.vote(v, c.ballot(v, counters));
    }
    const { list, approvals, verifiers } = finalizeAndApprove(c);
    const ledger = newLedger();
    const results = await new LanternPollTallier(suite, keys, ledger).tallyFinalized(list, approvals, verifiers);
    expect(results.tallies).toEqual([1n, 0n, 1n]);
  }, 900_000);
});
