/**
 * Voting System - Stress Tests & Attack Scenarios
 * Tests system under load and adversarial conditions
 */
import { generateRandomKeysSync as generateKeyPair } from 'paillier-bigint';
import type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
import { IVotingIdProvider } from './interfaces/platform.js';
import type { IVotingAuthority } from './interfaces/platform.js';
import { VoteEncoder } from './encoder.js';
import { PollFactory } from './factory.js';
import { PollTallier } from './tallier.js';
import type { IPollKey } from './suites/ballot-suite.js';
import { paillierPollKey } from './suites/paillier-suite.js';

// Mock Member for testing
class MockMember implements IVotingAuthority {
  public readonly name = 'Mock User';
  public readonly hasVotingPrivateKey = true;
  constructor(
    public readonly id: Uint8Array,
    public readonly publicKey: Uint8Array,
    public readonly votingPublicKey: PublicKey,
    public readonly votingPrivateKey: PrivateKey,
  ) { // Use same ID as creator for simplicity
  }
  get idBytes(): Uint8Array {
    return this.id;
  }
  // Add idProvider for voting system compatibility
  get idProvider(): IVotingIdProvider<Uint8Array> {
    return {
      byteLength: 12,
      generate: () => new Uint8Array(12),
      toBytes: (id: Uint8Array) => id,
    };
  }
  sign(_data: Uint8Array): Uint8Array {
    return new Uint8Array(64); // Mock signature
  }
  verify(_signature: Uint8Array, _data: Uint8Array): boolean {
    return true; // Mock verification
  }
}

function createMockMember(id: number, keyPair?: KeyPair): MockMember {
  const keys = keyPair || generateKeyPair(512);
  const idBytes = new Uint8Array(4);
  idBytes[0] = (id >> 24) & 0xff;
  idBytes[1] = (id >> 16) & 0xff;
  idBytes[2] = (id >> 8) & 0xff;
  idBytes[3] = id & 0xff;
  return new MockMember(
    idBytes,
    new Uint8Array([id & 0xff]),
    keys.publicKey,
    keys.privateKey,
  );
}

describe('Voting System - Stress & Security Tests', () => {
  let sharedKeyPair: KeyPair;
  let pollKeys: KeyPair;
  let pollKey: IPollKey<unknown>;

  beforeAll(() => {
    // Generate keys ONCE for all tests - this is the major bottleneck
    sharedKeyPair = generateKeyPair(512); // Use 512-bit for faster tests
    pollKeys = sharedKeyPair;
    pollKey = paillierPollKey(pollKeys.publicKey);
  });
  describe('Large Scale Tests', () => {
    test('should handle 1000 voters', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 1000 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );
      const poll = PollFactory.createPlurality(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      // Cast 1000 votes
      voters.forEach((voter, i) => {
        poll.vote(voter, encoder.encodePlurality(i % 3, 3));
      });

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.voterCount).toBe(1000);
      expect(results.tallies[0] + results.tallies[1] + results.tallies[2]).toBe(
        1000n,
      );
    }, 30000); // 30s timeout

    test('should handle 100 choices', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 50 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );
      const choices = Array.from({ length: 100 }, (_, i) => `Choice ${i}`);
      const poll = PollFactory.createPlurality(choices, authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      voters.forEach((voter, i) => {
        poll.vote(voter, encoder.encodePlurality(i % 100, 100));
      });

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.choices).toHaveLength(100);
      expect(results.voterCount).toBe(50);
    }, 30000);
  });

  describe('Attack Scenarios', () => {
    test('should prevent vote manipulation by modifying encrypted votes', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createPlurality(['A', 'B'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      poll.vote(voter, encoder.encodePlurality(0, 2));

      // Try to access and modify encrypted votes
      const encryptedVotes = poll.getEncryptedVotes();
      expect(encryptedVotes).toBeDefined();

      // Votes are readonly - cannot be modified
      expect(() => {
        (encryptedVotes as Map<string, unknown>).clear();
      }).toThrow();
    });

    test('should prevent tallying before poll closes', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createPlurality(['A', 'B'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );

      poll.vote(voter, encoder.encodePlurality(0, 2));

      expect(() => {
        tallier.tally(poll);
      }).toThrow('Poll must be closed');
    });

    test('should prevent double closing', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const poll = PollFactory.createPlurality(['A', 'B'], authority, { pollKey: pollKey });

      poll.close();

      expect(() => {
        poll.close();
      }).toThrow('Already closed');
    });

    test('should reject invalid choice indices', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createPlurality(['A', 'B'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      expect(() => {
        poll.vote(voter, encoder.encodePlurality(-1, 2));
      }).toThrow('Invalid choice');

      expect(() => {
        poll.vote(voter, encoder.encodePlurality(5, 2));
      }).toThrow('Invalid choice');
    });

    test('should reject duplicate rankings in RCV', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createRankedChoice(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      expect(() => {
        poll.vote(voter, encoder.encodeRankedChoice([0, 1, 0], 3));
      }).toThrow('Duplicate');
    });

    test('should reject negative weights', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createWeighted(['A', 'B'], authority, 1000n, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      expect(() => {
        poll.vote(voter, encoder.encodeWeighted(0, -10n, 2));
      }).toThrow();
    });

    test('should reject zero weights', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createWeighted(['A', 'B'], authority, 1000n, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      expect(() => {
        poll.vote(voter, encoder.encodeWeighted(0, 0n, 2));
      }).toThrow('positive');
    });
  });

  describe('Correctness Verification', () => {
    test('plurality: sum of tallies equals voter count', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 100 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );
      const poll = PollFactory.createPlurality(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      voters.forEach((voter, i) => {
        poll.vote(voter, encoder.encodePlurality(i % 3, 3));
      });

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      const sum = results.tallies.reduce((a, b) => a + b, 0n);
      expect(sum).toBe(BigInt(voters.length));
    });

    test('approval: tallies can exceed voter count', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 10 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );
      const poll = PollFactory.createApproval(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      // Each voter approves all 3
      voters.forEach((voter) => {
        poll.vote(voter, encoder.encodeApproval([0, 1, 2], 3));
      });

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.tallies[0]).toBe(10n);
      expect(results.tallies[1]).toBe(10n);
      expect(results.tallies[2]).toBe(10n);
    });

    test('borda: points distributed correctly', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createBorda(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      // Ranking: A > B > C should give A=3, B=2, C=1
      poll.vote(voter, encoder.encodeBorda([0, 1, 2], 3));

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.tallies[0]).toBe(3n);
      expect(results.tallies[1]).toBe(2n);
      expect(results.tallies[2]).toBe(1n);
    });

    test('RCV: eliminated candidates not counted in later rounds', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 10 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );
      const poll = PollFactory.createRankedChoice(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      // A: 4, B: 3, C: 3 first round
      // B eliminated (higher index breaks ties), votes transfer
      for (let i = 0; i < 4; i++) {
        poll.vote(voters[i], encoder.encodeRankedChoice([0, 1], 3));
      }
      for (let i = 4; i < 7; i++) {
        poll.vote(voters[i], encoder.encodeRankedChoice([1, 0], 3));
      }
      for (let i = 7; i < 10; i++) {
        poll.vote(voters[i], encoder.encodeRankedChoice([2, 0], 3));
      }

      poll.close();
      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.eliminated).toContain(1); // B eliminated (lowest index breaks ties)
      expect(results.rounds!.length).toBeGreaterThan(1);
    });
  });

  describe('Determinism Tests', () => {
    test('same votes should produce same results', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voters = Array.from({ length: 10 }, (_, i) =>
        createMockMember(i + 1, sharedKeyPair),
      );

      // Run poll twice with identical votes
      const runPoll = () => {
        const poll = PollFactory.createPlurality(['A', 'B'], authority, { pollKey: pollKey });
        const encoder = new VoteEncoder(pollKey);

        voters.forEach((voter, i) => {
          poll.vote(voter, encoder.encodePlurality(i % 2, 2));
        });

        poll.close();
        const tallier = new PollTallier(
          authority,
          pollKeys.privateKey,
          pollKeys.publicKey,
        );
        return tallier.tally(poll);
      };

      const results1 = runPoll();
      const results2 = runPoll();

      expect(results1.winner).toBe(results2.winner);
      expect(results1.tallies).toEqual(results2.tallies);
    });
  });

  describe('Boundary Conditions', () => {
    test('should handle maximum bigint weights', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const maxWeight = 2n ** 32n;
      const poll = PollFactory.createWeighted(['A', 'B'], authority, maxWeight, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      poll.vote(voter, encoder.encodeWeighted(0, maxWeight, 2));
      poll.close();

      const tallier = new PollTallier(
        authority,
        pollKeys.privateKey,
        pollKeys.publicKey,
      );
      const results = tallier.tally(poll);

      expect(results.tallies[0]).toBe(maxWeight);
    });

    test('should handle empty rankings in RCV', () => {
      const authority = createMockMember(0, sharedKeyPair);
      const voter = createMockMember(1, sharedKeyPair);
      const poll = PollFactory.createRankedChoice(['A', 'B', 'C'], authority, { pollKey: pollKey });
      const encoder = new VoteEncoder(pollKey);

      expect(() => {
        poll.vote(voter, encoder.encodeRankedChoice([], 3));
      }).toThrow();
    });
  });
});
