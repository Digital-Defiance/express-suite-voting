import { describe, it, expect, beforeAll } from '@jest/globals';
import { VoteEncoder } from './encoder.js';
import { PollFactory } from './factory.js';
import {
  PrecinctAggregator,
  CountyAggregator,
  StateAggregator,
  NationalAggregator,
  JurisdictionLevel,
  type JurisdictionConfig,
} from './hierarchical-aggregator.js';
import { TestMember } from './testing/test-member.js';
import { TestVoterPool } from './testing/test-voter-pool.js';
import type { KeyPair } from 'paillier-bigint';
import type { IPollKey } from './suites/ballot-suite.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { paillierPollKey, type PaillierTally } from './suites/paillier-suite.js';

describe('Hierarchical Aggregator', () => {
  let authority: TestMember;
  let pollKeys: KeyPair;
  let pollKey: IPollKey<unknown>;
  const choices = ['Alice', 'Bob', 'Charlie'];

  beforeAll(async () => {
    await TestVoterPool.initialize(20);
    authority = TestVoterPool.getAuthority();
    pollKeys = TestVoterPool.getPollKeys();
    pollKey = paillierPollKey(pollKeys.publicKey);
  }, 120000);

  describe('PrecinctAggregator', () => {
    it('should create precinct aggregator', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'Precinct 1',
        levelCode: JurisdictionLevel.Precinct,
      };
      const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
      const precinct = new PrecinctAggregator(poll, config);

      expect(precinct).toBeDefined();
    });

    it('should reject non-precinct config', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'County 1',
        levelCode: JurisdictionLevel.County,
      };
      const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });

      expect(() => new PrecinctAggregator(poll, config)).toThrow(
        'PrecinctAggregator requires precinct-level config',
      );
    });

    it('should handle votes and generate tally', async () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'Precinct 1',
        levelCode: JurisdictionLevel.Precinct,
      };
      const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
      const precinct = new PrecinctAggregator(poll, config);
      const encoder = new VoteEncoder(pollKey);

      // Cast 3 votes
      for (let i = 0; i < 3; i++) {
        const vote = encoder.encodePlurality(i % 3, choices.length);
        await precinct.vote(TestVoterPool.getVoter(i), vote);
      }

      const tally = precinct.getTally();
      expect(tally.jurisdictionId).toEqual(config.id);
      expect(tally.levelCode).toBe(JurisdictionLevel.Precinct);
      expect(tally.voterCount).toBe(3);
      expect(tally.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect((tally.tally as PaillierTally).sums).toHaveLength(3);
    });

    it('sums every ballot in the precinct tally', async () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([7]),
        name: 'Precinct 7',
        levelCode: JurisdictionLevel.Precinct,
      };
      const poll = PollFactory.createPlurality(choices, authority, { pollKey });
      const precinct = new PrecinctAggregator(poll, config);
      const encoder = new VoteEncoder(pollKey);
      // Two votes for Alice, one for Bob
      await precinct.vote(TestVoterPool.getVoter(0), encoder.encodePlurality(0, 3));
      await precinct.vote(TestVoterPool.getVoter(1), encoder.encodePlurality(1, 3));
      await precinct.vote(TestVoterPool.getVoter(2), encoder.encodePlurality(0, 3));
      const tally = precinct.getTally();
      const sums = (tally.tally as PaillierTally).sums.map((c) =>
        pollKeys.privateKey.decrypt(c),
      );
      expect(sums).toEqual([2n, 1n, 0n]);
      expect((tally.tally as PaillierTally).ballots).toBe(3);
    });
    it('should close poll', async () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'Precinct 1',
        levelCode: JurisdictionLevel.Precinct,
      };
      const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
      const precinct = new PrecinctAggregator(poll, config);

      precinct.close();
      expect(poll.isClosed).toBe(true);
    });
  });

  describe('CountyAggregator', () => {
    it('should create county aggregator', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1, 0]),
        name: 'County 1',
        levelCode: JurisdictionLevel.County,
      };
      const county = new CountyAggregator(config, pollKey);

      expect(county).toBeDefined();
    });

    it('should reject non-county config', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'Precinct 1',
        levelCode: JurisdictionLevel.Precinct,
      };

      expect(
        () => new CountyAggregator(config, pollKey),
      ).toThrow('CountyAggregator requires county-level config');
    });

    it('should aggregate precinct tallies', async () => {
      const countyConfig: JurisdictionConfig = {
        id: new Uint8Array([1, 0]),
        name: 'County 1',
        levelCode: JurisdictionLevel.County,
      };
      const county = new CountyAggregator(
        countyConfig,
        pollKey,
      );

      for (let p = 0; p < 2; p++) {
        const precinctConfig: JurisdictionConfig = {
          id: new Uint8Array([1, p]),
          name: `Precinct ${p}`,
          levelCode: JurisdictionLevel.Precinct,
          parentId: countyConfig.id,
        };
        const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
        const precinct = new PrecinctAggregator(poll, precinctConfig);
        const encoder = new VoteEncoder(pollKey);

        for (let i = 0; i < 5; i++) {
          const vote = encoder.encodePlurality(i % 3, choices.length);
          await precinct.vote(TestVoterPool.getVoter(p * 5 + i), vote);
        }

        county.addPrecinctTally(precinct.getTally());
      }

      const tally = county.getTally();
      expect(tally.levelCode).toBe(JurisdictionLevel.County);
      expect(tally.voterCount).toBe(10);
      expect(tally.childJurisdictions).toHaveLength(2);
    });

    it('should throw if no precincts added', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1, 0]),
        name: 'County 1',
        levelCode: JurisdictionLevel.County,
      };
      const county = new CountyAggregator(config, pollKey);

      expect(() => county.getTally()).toThrow(
        'No precinct tallies to aggregate',
      );
    });
  });

  describe('StateAggregator', () => {
    it('should create state aggregator', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'State 1',
        levelCode: JurisdictionLevel.State,
      };
      const state = new StateAggregator(config, pollKey);

      expect(state).toBeDefined();
    });

    it('should reject non-state config', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'County 1',
        levelCode: JurisdictionLevel.County,
      };

      expect(
        () => new StateAggregator(config, pollKey),
      ).toThrow('StateAggregator requires state-level config');
    });

    it('should aggregate county tallies', async () => {
      const stateConfig: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'State 1',
        levelCode: JurisdictionLevel.State,
      };
      const state = new StateAggregator(
        stateConfig,
        pollKey,
      );

      for (let c = 0; c < 2; c++) {
        const countyConfig: JurisdictionConfig = {
          id: new Uint8Array([1, c]),
          name: `County ${c}`,
          levelCode: JurisdictionLevel.County,
          parentId: stateConfig.id,
        };
        const county = new CountyAggregator(
          countyConfig,
          pollKey,
        );

        const precinctConfig: JurisdictionConfig = {
          id: new Uint8Array([1, c, 0]),
          name: `Precinct ${c}-0`,
          levelCode: JurisdictionLevel.Precinct,
          parentId: countyConfig.id,
        };
        const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
        const precinct = new PrecinctAggregator(poll, precinctConfig);
        const encoder = new VoteEncoder(pollKey);

        for (let i = 0; i < 3; i++) {
          const vote = encoder.encodePlurality(i % 3, choices.length);
          await precinct.vote(TestVoterPool.getVoter(c * 3 + i), vote);
        }

        county.addPrecinctTally(precinct.getTally());
        state.addCountyTally(county.getTally());
      }

      const tally = state.getTally();
      expect(tally.levelCode).toBe(JurisdictionLevel.State);
      expect(tally.voterCount).toBe(6);
      expect(tally.childJurisdictions).toHaveLength(2);
    });
  });

  describe('NationalAggregator', () => {
    it('should create national aggregator', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([0]),
        name: 'National',
        levelCode: JurisdictionLevel.National,
      };
      const national = new NationalAggregator(
        config,
        pollKey,
      );

      expect(national).toBeDefined();
    });

    it('should reject non-national config', () => {
      const config: JurisdictionConfig = {
        id: new Uint8Array([1]),
        name: 'State 1',
        levelCode: JurisdictionLevel.State,
      };

      expect(
        () => new NationalAggregator(config, pollKey),
      ).toThrow('NationalAggregator requires national-level config');
    });

    it('should aggregate state tallies', async () => {
      const nationalConfig: JurisdictionConfig = {
        id: new Uint8Array([0]),
        name: 'National',
        levelCode: JurisdictionLevel.National,
      };
      const national = new NationalAggregator(
        nationalConfig,
        pollKey,
      );

      let voterIndex = 0;
      for (let s = 0; s < 2; s++) {
        const stateConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1]),
          name: `State ${s}`,
          levelCode: JurisdictionLevel.State,
        };
        const state = new StateAggregator(
          stateConfig,
          pollKey,
        );

        const countyConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1, 0]),
          name: `County ${s}-0`,
          levelCode: JurisdictionLevel.County,
          parentId: stateConfig.id,
        };
        const county = new CountyAggregator(
          countyConfig,
          pollKey,
        );

        const precinctConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1, 0, 0]),
          name: `Precinct ${s}-0-0`,
          levelCode: JurisdictionLevel.Precinct,
          parentId: countyConfig.id,
        };
        const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
        const precinct = new PrecinctAggregator(poll, precinctConfig);
        const encoder = new VoteEncoder(pollKey);

        for (let i = 0; i < 2; i++) {
          const vote = encoder.encodePlurality(i % 3, choices.length);
          await precinct.vote(TestVoterPool.getVoter(voterIndex++), vote);
        }

        county.addPrecinctTally(precinct.getTally());
        state.addCountyTally(county.getTally());
        national.addStateTally(state.getTally());
      }

      const tally = national.getTally();
      expect(tally.levelCode).toBe(JurisdictionLevel.National);
      expect(tally.voterCount).toBe(4);
      expect(tally.childJurisdictions).toHaveLength(2);
    });
  });

  describe('Full Hierarchy Integration', () => {
    it('should aggregate from precinct to national', async () => {
      const encoder = new VoteEncoder(pollKey);
      const nationalConfig: JurisdictionConfig = {
        id: new Uint8Array([0]),
        name: 'USA',
        levelCode: JurisdictionLevel.National,
      };
      const national = new NationalAggregator(
        nationalConfig,
        pollKey,
      );

      let voterIndex = 0;
      for (let s = 0; s < 2; s++) {
        const stateConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1]),
          name: `State ${s}`,
          levelCode: JurisdictionLevel.State,
        };
        const state = new StateAggregator(
          stateConfig,
          pollKey,
        );
        const countyConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1, 0]),
          name: `County ${s}-0`,
          levelCode: JurisdictionLevel.County,
          parentId: stateConfig.id,
        };
        const county = new CountyAggregator(
          countyConfig,
          pollKey,
        );
        const precinctConfig: JurisdictionConfig = {
          id: new Uint8Array([s + 1, 0, 0]),
          name: `Precinct ${s}-0-0`,
          levelCode: JurisdictionLevel.Precinct,
          parentId: countyConfig.id,
        };
        const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
        const precinct = new PrecinctAggregator(poll, precinctConfig);

        for (let v = 0; v < 2; v++) {
          const vote = encoder.encodePlurality(v % 3, choices.length);
          await precinct.vote(TestVoterPool.getVoter(voterIndex++), vote);
        }

        county.addPrecinctTally(precinct.getTally());
        state.addCountyTally(county.getTally());
        national.addStateTally(state.getTally());
      }

      const tally = national.getTally();
      expect(tally.voterCount).toBe(4);
      expect(tally.levelCode).toBe(JurisdictionLevel.National);
      expect(tally.childJurisdictions).toHaveLength(2);
    });
  });
});
