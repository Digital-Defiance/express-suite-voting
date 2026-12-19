/**
 * Poll integration of the contest rules: signed manifests, eligibility,
 * revote policy, receipts, shards, aggregators and the bulletin board.
 */
import { generateRandomKeysSync } from 'paillier-bigint';
import { PublicBulletinBoard } from '../bulletin-board.js';
import { VoteEncoder } from '../encoder.js';
import { JurisdictionLevel } from '../enumerations/jurisdictional-level.js';
import { VotingMethod } from '../enumerations/voting-method.js';
import {
  CountyAggregator,
  JurisdictionAggregator,
  PrecinctAggregator,
} from '../hierarchical-aggregator.js';
import { Poll, type PollOptions } from '../poll-core.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { paillierPollKey, paillierTallySums } from '../suites/paillier-suite.js';
import { PollTallier } from '../tallier.js';
import { TestMember } from '../testing/test-member.js';
import { IntervalTriggerType } from '../threshold/enumerations/interval-trigger-type.js';
import { GuardianRegistry } from '../threshold/guardian-registry.js';
import { ThresholdPoll } from '../threshold/threshold-poll.js';
import type { EligibilityPollInfo, IVoterEligibility } from './eligibility.js';
import {
  approveFinalizedList,
  finalizeContestBallots,
  type FinalizedListVerifier,
} from './finalize.js';
import {
  contestManifestDigest,
  createContest,
  signContestManifest,
  type CreateContestInput,
  type SignedContestManifest,
} from './manifest.js';
import { computeVoteNullifier, nullifierVoter } from './nullifier.js';

async function expectTypeAsync(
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
  throw new Error(`expected ${type}`);
}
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

describe('Poll with contest rules', () => {
  const keys = generateRandomKeysSync(512);
  const otherKeys = generateRandomKeysSync(512);
  const pollKey = paillierPollKey(keys.publicKey);
  const encoder = new VoteEncoder(pollKey);
  const authority = new TestMember('Authority');
  const intruder = new TestMember('Intruder');
  const choices = ['Yes', 'No'];
  const pollId = Uint8Array.of(0xc0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);
  const voter = (i: number) =>
    nullifierVoter(computeVoteNullifier(pollId, new Uint8Array(32).fill(i)));
  const yes = () => encoder.encodePlurality(0, 2);
  const no = () => encoder.encodePlurality(1, 2);

  function signed(
    overrides: Partial<CreateContestInput> = {},
    signer: TestMember = authority,
  ): SignedContestManifest {
    return signContestManifest(
      signer,
      createContest({
        electionId: Uint8Array.of(0xe1),
        contestId: pollId,
        choices,
        method: VotingMethod.YesNo,
        maxCountedBallots: 100,
        pollKey,
        countLimit: { modulus: keys.publicKey.n },
        jurisdictionRefs: ['county:king'],
        contestKind: 'measure',
        eligibilityPolicyDigest: new Uint8Array(32).fill(5),
        eligibilityCheckpoint: Uint8Array.of(9, 9),
        ...overrides,
      }),
    );
  }
  function poll(options: PollOptions<Uint8Array> = {}): Poll<Uint8Array> {
    return new Poll(pollId, choices, VotingMethod.YesNo, authority, pollKey, options);
  }

  describe('without contest options (unchanged behaviour)', () => {
    it('votes synchronously and rejects a second ballot', async () => {
      const p = poll();
      expect(p.revotePolicy).toBe('reject');
      expect(p.manifestDigest).toBeUndefined();
      expect(p.requiresEligibility).toBe(false);
      const receipt = p.vote(voter(1), yes());
      expect(receipt.manifestDigest).toBeUndefined();
      expect(p.verifyReceipt(voter(1), receipt)).toBe(true);
      expect(() => p.vote(voter(1), no())).toThrow('Already voted');
      await expect(p.castVote(voter(1), no(), undefined)).rejects.toThrow(
        'Already voted',
      );
      await p.castVote(voter(2), no(), undefined);
      expect(p.voterCount).toBe(2);
      expect(p.getEncryptedVotes().size).toBe(2);
    });
  });

  describe('signed manifest', () => {
    it('binds the poll to a verified manifest and adopts its settings', () => {
      const m = signed({ revotePolicy: 'replace-latest' });
      const p = poll({ signedManifest: m });
      expect(p.manifestDigest).toEqual(contestManifestDigest(m.manifest));
      expect(p.revotePolicy).toBe('replace-latest');
      expect(p.contestKind).toBe('measure');
      expect(p.jurisdictionRefs).toEqual(['county:king']);
    });

    it('refuses a manifest the authority did not sign', () => {
      expectType(
        () => poll({ signedManifest: signed({}, intruder) }),
        BallotSuiteErrorType.ManifestSignatureInvalid,
      );
    });

    it.each([
      ['contestId', { contestId: Uint8Array.of(1) }, {}],
      ['choices order', { choices: ['No', 'Yes'] }, {}],
      ['method', { method: VotingMethod.Plurality }, {}],
      [
        'key fingerprint',
        { pollKey: paillierPollKey(otherKeys.publicKey) },
        {},
      ],
      ['revotePolicy', {}, { revotePolicy: 'replace-latest' as const }],
      ['contestKind', {}, { contestKind: 'recall' as const }],
      ['jurisdictionRefs', {}, { jurisdictionRefs: ['city:seattle'] }],
    ])('refuses a manifest with another %s', (_name, manifestOverrides, options) => {
      expectType(
        () => poll({ signedManifest: signed(manifestOverrides), ...options }),
        BallotSuiteErrorType.ManifestMismatch,
      );
    });

    it('enforces maxCountedBallots on distinct voters', () => {
      const p = poll({ signedManifest: signed({ maxCountedBallots: 2 }) });
      p.vote(voter(1), yes());
      p.vote(voter(2), yes());
      expectType(() => p.vote(voter(3), yes()), BallotSuiteErrorType.CountLimitExceeded);
      const r = poll({
        signedManifest: signed({ maxCountedBallots: 1, revotePolicy: 'replace-latest' }),
      });
      r.vote(voter(1), yes());
      expect(() => r.vote(voter(1), no())).not.toThrow();
    });

    it('binds the manifest and eligibility digests into receipts', () => {
      const m = signed();
      const p = poll({ signedManifest: m });
      const receipt = p.vote(voter(1), yes());
      expect(receipt.manifestDigest).toEqual(contestManifestDigest(m.manifest));
      expect(receipt.eligibilityPolicyDigest).toEqual(new Uint8Array(32).fill(5));
      expect(receipt.eligibilityCheckpoint).toEqual(Uint8Array.of(9, 9));
      expect(p.verifyReceipt(voter(1), receipt)).toBe(true);
      for (const field of [
        'manifestDigest',
        'eligibilityPolicyDigest',
        'eligibilityCheckpoint',
      ] as const) {
        const changed = new Uint8Array(receipt[field] as Uint8Array);
        changed[0] ^= 1;
        expect(p.verifyReceipt(voter(1), { ...receipt, [field]: changed })).toBe(
          false,
        );
        expect(
          p.verifyReceipt(voter(1), { ...receipt, [field]: undefined }),
        ).toBe(false);
      }
    });
  });

  describe('eligibility hook', () => {
    function hook(
      decide: (
        voterKey: Uint8Array,
        evidence: unknown,
        info: EligibilityPollInfo<Uint8Array>,
      ) => Awaited<ReturnType<IVoterEligibility<Uint8Array>['check']>>,
    ): IVoterEligibility<Uint8Array> & { calls: unknown[][] } {
      const calls: unknown[][] = [];
      return {
        calls,
        async check(voterKey, evidence, info) {
          calls.push([voterKey, evidence, info]);
          return decide(voterKey, evidence, info);
        },
      };
    }

    it('accepts an eligible voter and passes key, evidence and poll info', async () => {
      const m = signed();
      const eligibility = hook(() => ({ eligible: true }));
      const p = poll({ signedManifest: m, eligibility });
      const receipt = await p.castVote(voter(1), yes(), { credential: 'c-1' });
      expect(p.verifyReceipt(voter(1), receipt)).toBe(true);
      const [key, evidence, info] = eligibility.calls[0] as [
        Uint8Array,
        unknown,
        EligibilityPollInfo<Uint8Array>,
      ];
      expect(key).toEqual(voter(1).idBytes);
      expect(evidence).toEqual({ credential: 'c-1' });
      expect(info.id).toBe(pollId);
      expect(info.manifestDigest).toEqual(contestManifestDigest(m.manifest));
      expect(info.jurisdictionRefs).toEqual(['county:king']);
    });

    it('refuses an ineligible voter with the reason', async () => {
      const p = poll({
        eligibility: hook(() => ({ eligible: false, reason: 'not a county resident' })),
      });
      const e = await expectTypeAsync(
        () => p.castVote(voter(1), yes(), {}),
        BallotSuiteErrorType.Ineligible,
      );
      expect(e.message).toContain('not a county resident');
      expect(p.voterCount).toBe(0);
    });

    it('refuses a ballot style that does not contain the poll', async () => {
      const p = poll({
        eligibility: hook(() => ({
          eligible: true,
          ballotStyle: [Uint8Array.of(1), Uint8Array.of(2)],
        })),
      });
      await expectTypeAsync(
        () => p.castVote(voter(1), yes(), {}),
        BallotSuiteErrorType.Ineligible,
      );
      const ok = poll({
        eligibility: hook(() => ({
          eligible: true,
          ballotStyle: [Uint8Array.of(1), new Uint8Array(pollId)],
        })),
      });
      await expect(ok.castVote(voter(1), yes(), {})).resolves.toBeDefined();
    });

    it('refuses the synchronous vote() when eligibility is configured', () => {
      const p = poll({ eligibility: hook(() => ({ eligible: true })) });
      expect(p.requiresEligibility).toBe(true);
      expectType(() => p.vote(voter(1), yes()), BallotSuiteErrorType.EligibilityRequired);
    });

    it('does not apply the reserved weight', async () => {
      const p = poll({
        eligibility: hook(() => ({ eligible: true, weight: 5n })),
      });
      await p.castVote(voter(1), yes(), {});
      p.close();
      const results = new PollTallier(authority, keys.privateKey, keys.publicKey).tally(p);
      expect(results.tallies).toEqual([1n, 0n]);
    });
  });

  describe('replace-latest', () => {
    it('keeps every ballot, verifies every receipt, counts the latest', () => {
      const p = poll({ signedManifest: signed({ revotePolicy: 'replace-latest' }) });
      const first = p.vote(voter(1), yes());
      const second = p.vote(voter(1), no());
      p.vote(voter(2), yes());
      expect(p.voterCount).toBe(2);
      expect(() => p.getEncryptedVotes()).toThrow(/after the poll closes/);
      // Both receipts verify: a receipt proves inclusion, not which ballot counted.
      expect(p.verifyReceipt(voter(1), first)).toBe(true);
      expect(p.verifyReceipt(voter(1), second)).toBe(true);
      expect(Object.keys(first).sort()).toEqual(Object.keys(second).sort());
      expect(p.verifyReceipt(voter(2), first)).toBe(false);
      p.close();
      expect(p.getEncryptedVotes().size).toBe(2);
      const results = new PollTallier(authority, keys.privateKey, keys.publicKey).tally(p);
      expect(results.tallies).toEqual([1n, 1n]);
      expect(results.voterCount).toBe(2);
      // Receipts still verify after close.
      expect(p.verifyReceipt(voter(1), first)).toBe(true);
    });

    it('refuses a precinct tally before close', () => {
      const p = poll({ signedManifest: signed({ revotePolicy: 'replace-latest' }) });
      const precinct = new PrecinctAggregator(p, {
        id: Uint8Array.of(1),
        name: 'Precinct 1',
        levelCode: JurisdictionLevel.Precinct,
      });
      p.vote(voter(1), yes());
      p.vote(voter(1), no());
      expect(() => precinct.getTally()).toThrow(/only after close/);
      precinct.close();
      const tally = precinct.getTally();
      expect(tally.voterCount).toBe(1);
      expect(tally.manifestDigest).toEqual(p.manifestDigest);
      const sums = paillierTallySums(tally).map((c) => keys.privateKey.decrypt(c));
      expect(sums).toEqual([0n, 1n]);
    });

    it('refuses interval scheduling on a threshold poll', () => {
      const config = {
        thresholdConfig: { totalShares: 3, threshold: 2 },
        intervalConfig: {
          triggerType: IntervalTriggerType.VoteCountBased,
          voteCountInterval: 10,
          minimumIntervalMs: 0,
          ceremonyTimeoutMs: 1000,
        },
        guardianRegistry: new GuardianRegistry<Uint8Array>(3),
      };
      const replace = new ThresholdPoll(
        pollId,
        choices,
        VotingMethod.YesNo,
        authority,
        keys.publicKey,
        config,
        { revotePolicy: 'replace-latest' },
      );
      expect(replace.revotePolicy).toBe('replace-latest');
      expect(() => replace.intervalScheduler.start(pollId)).toThrow(
        /replace-latest/,
      );
      replace.vote(voter(1), yes());
      replace.vote(voter(1), no());
      expect(replace.voterCount).toBe(1);
      const reject = new ThresholdPoll(
        pollId,
        choices,
        VotingMethod.YesNo,
        authority,
        keys.publicKey,
        config,
      );
      expect(() => reject.intervalScheduler.start(pollId)).not.toThrow();
      reject.intervalScheduler.stop(pollId);
    });
  });

  describe('shards of one contest', () => {
    it('finalizes ballots from two precinct polls and tallies the approved list', () => {
      const m = signed({ revotePolicy: 'replace-latest' });
      const p1 = poll({ signedManifest: m });
      const p2 = poll({ signedManifest: m });
      p1.vote(voter(1), yes());
      p1.vote(voter(2), yes());
      p2.vote(voter(3), no());
      p1.close();
      p2.close();
      expect(() => poll({ signedManifest: m }).getShardBallots('x')).toThrow(
        'Poll must be closed',
      );
      const list = finalizeContestBallots(
        m,
        [p1.getShardBallots('p1'), p2.getShardBallots('p2')],
        authority,
      );
      expect(list.ballots).toHaveLength(3);
      const verifiers = new Map<number, FinalizedListVerifier>([
        [0, (s, d) => authority.verify(s, d)],
      ]);
      const tallier = new PollTallier(authority, keys.privateKey, keys.publicKey);
      expectType(
        () => tallier.tallyFinalized(list, [], verifiers),
        BallotSuiteErrorType.NotFinalized,
      );
      const approval = approveFinalizedList(list, {
        index: 0,
        sign: (d) => authority.sign(d),
      });
      expect(tallier.tallyFinalized(list, [approval], verifiers).tallies).toEqual([
        2n,
        1n,
      ]);
    });

    it('needs a manifest for shard ballots', () => {
      const p = poll();
      p.close();
      expectType(() => p.getShardBallots('p1'), BallotSuiteErrorType.ManifestMismatch);
    });
  });

  describe('aggregators', () => {
    function precinctTally(m: SignedContestManifest, id: number) {
      const p = poll({ signedManifest: m });
      const precinct = new PrecinctAggregator(p, {
        id: Uint8Array.of(id),
        name: `Precinct ${id}`,
        levelCode: JurisdictionLevel.Precinct,
      });
      p.vote(voter(id), yes());
      precinct.close();
      return precinct.getTally();
    }

    it('rejects child tallies of another manifest', () => {
      const a = signed();
      const b = signed({ maxCountedBallots: 99 });
      const county = new CountyAggregator(
        { id: Uint8Array.of(50), name: 'King', levelCode: JurisdictionLevel.County },
        pollKey,
        { manifestDigest: contestManifestDigest(a.manifest) },
      );
      county.addPrecinctTally(precinctTally(a, 1));
      expectType(
        () => county.addPrecinctTally(precinctTally(b, 2)),
        BallotSuiteErrorType.ManifestMismatch,
      );
      expect(county.getTally().manifestDigest).toEqual(
        contestManifestDigest(a.manifest),
      );
      // Without an own digest, children must still agree with each other.
      const loose = new CountyAggregator(
        { id: Uint8Array.of(51), name: 'Pierce', levelCode: JurisdictionLevel.County },
        pollKey,
      );
      loose.addPrecinctTally(precinctTally(b, 3));
      expectType(
        () => loose.addPrecinctTally(precinctTally(a, 4)),
        BallotSuiteErrorType.ManifestMismatch,
      );
    });

    it('JurisdictionAggregator combines tallies at any level code', () => {
      const m = signed();
      const city = new JurisdictionAggregator(
        {
          id: Uint8Array.of(70),
          name: 'Seattle',
          levelCode: 'city',
          jurisdictionRef: 'city:seattle',
        },
        pollKey,
      );
      expect(city.levelCode).toBe('city');
      city.addChildTally(precinctTally(m, 1));
      city.addChildTally(precinctTally(m, 2));
      const tally = city.getTally();
      expect(tally.levelCode).toBe('city');
      expect(tally.voterCount).toBe(2);
      expect(paillierTallySums(tally).map((c) => keys.privateKey.decrypt(c))).toEqual([
        2n,
        0n,
      ]);
      expect(() =>
        new JurisdictionAggregator(
          { id: Uint8Array.of(1), name: 'x', levelCode: '' },
          pollKey,
        ),
      ).toThrow(/levelCode/);
      expect(() => new JurisdictionAggregator(
        { id: Uint8Array.of(1), name: 'x', levelCode: 'city' },
        pollKey,
      ).getTally()).toThrow('No child tallies to aggregate');
    });
  });

  describe('bulletin board binding', () => {
    it('covers the manifest and eligibility digests in the entry hash', () => {
      const board = new PublicBulletinBoard(authority);
      const binding = {
        manifestDigest: new Uint8Array(32).fill(1),
        eligibilityPolicyDigest: new Uint8Array(32).fill(2),
        eligibilityCheckpoint: Uint8Array.of(3),
      };
      const entry = board.publishVote(pollId, yes(), new Uint8Array(32), binding);
      expect(entry.manifestDigest).toEqual(binding.manifestDigest);
      expect(entry.entryHash).toHaveLength(32);
      expect(board.verifyEntry(entry)).toBe(true);
      for (const field of Object.keys(binding) as (keyof typeof binding)[]) {
        const changed = new Uint8Array(binding[field]);
        changed[0] ^= 1;
        expect(board.verifyEntry({ ...entry, [field]: changed })).toBe(false);
        expect(board.verifyEntry({ ...entry, [field]: undefined })).toBe(false);
      }
      const plain = board.publishVote(pollId, yes(), new Uint8Array(32));
      expect(plain.manifestDigest).toBeUndefined();
      expect(board.verifyEntry(plain)).toBe(true);
    });
  });
});
