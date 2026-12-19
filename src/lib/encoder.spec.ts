/**
 * VoteEncoder Tests
 * Tests vote encryption for all voting methods
 */
import { generateRandomKeysSync as generateKeyPair } from 'paillier-bigint';
import type { PrivateKey, PublicKey } from 'paillier-bigint';
import { VoteEncoder } from './encoder.js';
import { VotingMethod } from './enumerations/voting-method.js';
import type { EncryptedVote } from './interfaces/encrypted-vote.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { paillierPollKey, paillierSuite } from './suites/paillier-suite.js';

describe('VoteEncoder', () => {
  let encoder: VoteEncoder;
  let publicKey: PublicKey;
  let privateKey: PrivateKey;
  // Decrypts choice i of a Paillier ballot record.
  const dec = (vote: EncryptedVote, i: number): bigint => {
    const plan = paillierSuite.planEncoding({
      method: VotingMethod.Plurality,
      choiceCount: vote.ciphertexts.length,
    });
    return privateKey.decrypt(
      paillierSuite.parseBallot(publicKey, plan, vote)[i],
    );
  };

  beforeAll(() => {
    const keyPair = generateKeyPair(512);
    publicKey = keyPair.publicKey;
    privateKey = keyPair.privateKey;
    encoder = new VoteEncoder(paillierPollKey(publicKey));
  });

  describe('Plurality Encoding', () => {
    test('should encrypt vote for selected choice', () => {
      const vote = encoder.encodePlurality(1, 3);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(vote.ciphertexts).toHaveLength(3);
      expect(vote.ciphertexts[0]).toBeInstanceOf(Uint8Array);
    });

    test('should decrypt to correct values', () => {
      const vote = encoder.encodePlurality(1, 3);

      expect(dec(vote, 0)).toBe(0n);
      expect(dec(vote, 1)).toBe(1n);
      expect(dec(vote, 2)).toBe(0n);
    });

    test('should produce different ciphertexts for same vote', () => {
      const vote1 = encoder.encodePlurality(0, 2);
      const vote2 = encoder.encodePlurality(0, 2);

      expect(vote1.ciphertexts[0]).not.toEqual(vote2.ciphertexts[0]);
    });
  });

  describe('Approval Encoding', () => {
    test('should encrypt multiple approvals', () => {
      const vote = encoder.encodeApproval([0, 2], 4);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(vote.ciphertexts).toHaveLength(4);
    });

    test('should decrypt to correct approvals', () => {
      const vote = encoder.encodeApproval([0, 2], 4);

      expect(dec(vote, 0)).toBe(1n);
      expect(dec(vote, 1)).toBe(0n);
      expect(dec(vote, 2)).toBe(1n);
      expect(dec(vote, 3)).toBe(0n);
    });

    test('should reject an empty approval set', () => {
      expect(() => encoder.encodeApproval([], 3)).toThrow('Choices required');
    });
  });

  describe('Weighted Encoding', () => {
    test('should encrypt weight for choice', () => {
      const vote = encoder.encodeWeighted(1, 500n, 3);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(vote.ciphertexts).toHaveLength(3);
    });

    test('should decrypt to correct weight', () => {
      const vote = encoder.encodeWeighted(1, 500n, 3);

      expect(dec(vote, 0)).toBe(0n);
      expect(dec(vote, 1)).toBe(500n);
      expect(dec(vote, 2)).toBe(0n);
    });

    test('should handle large weights', () => {
      const largeWeight = 2n ** 32n;
      const vote = encoder.encodeWeighted(0, largeWeight, 2);

      expect(dec(vote, 0)).toBe(largeWeight);
    });
  });

  describe('Borda Encoding', () => {
    test('should assign points by ranking', () => {
      const vote = encoder.encodeBorda([2, 0, 1], 3);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(vote.ciphertexts).toHaveLength(3);
    });

    test('should decrypt to correct points', () => {
      const vote = encoder.encodeBorda([2, 0, 1], 3);

      // First choice (index 2) gets 3 points
      expect(dec(vote, 2)).toBe(3n);
      // Second choice (index 0) gets 2 points
      expect(dec(vote, 0)).toBe(2n);
      // Third choice (index 1) gets 1 point
      expect(dec(vote, 1)).toBe(1n);
    });

    test('should handle partial rankings', () => {
      const vote = encoder.encodeBorda([1, 0], 4);

      expect(dec(vote, 1)).toBe(2n);
      expect(dec(vote, 0)).toBe(1n);
      expect(dec(vote, 2)).toBe(0n);
      expect(dec(vote, 3)).toBe(0n);
    });
  });

  describe('Ranked Choice Encoding', () => {
    test('should store ranking positions', () => {
      const vote = encoder.encodeRankedChoice([1, 2, 0], 3);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(vote.ciphertexts).toHaveLength(3);
    });

    test('should decrypt to ranking positions', () => {
      const vote = encoder.encodeRankedChoice([1, 2, 0], 3);

      // Index 1 is first choice (rank 1)
      expect(dec(vote, 1)).toBe(1n);
      // Index 2 is second choice (rank 2)
      expect(dec(vote, 2)).toBe(2n);
      // Index 0 is third choice (rank 3)
      expect(dec(vote, 0)).toBe(3n);
    });

    test('should handle partial rankings', () => {
      const vote = encoder.encodeRankedChoice([2, 0], 4);

      expect(dec(vote, 2)).toBe(1n);
      expect(dec(vote, 0)).toBe(2n);
      expect(dec(vote, 1)).toBe(0n);
      expect(dec(vote, 3)).toBe(0n);
    });
  });

  describe('Generic Encode Method', () => {
    test('should encode plurality via generic method', () => {
      const vote = encoder.encode(
        VotingMethod.Plurality,
        { choiceIndex: 1 },
        3,
      );

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(dec(vote, 1)).toBe(1n);
    });

    test('should encode approval via generic method', () => {
      const vote = encoder.encode(
        VotingMethod.Approval,
        { choices: [0, 2] },
        3,
      );

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(dec(vote, 0)).toBe(1n);
      expect(dec(vote, 2)).toBe(1n);
    });

    test('should encode weighted via generic method', () => {
      const vote = encoder.encode(
        VotingMethod.Weighted,
        { choiceIndex: 0, weight: 100n },
        2,
      );

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(dec(vote, 0)).toBe(100n);
    });

    test('should encode borda via generic method', () => {
      const vote = encoder.encode(VotingMethod.Borda, { rankings: [1, 0] }, 2);

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(dec(vote, 1)).toBe(2n);
    });

    test('should encode ranked choice via generic method', () => {
      const vote = encoder.encode(
        VotingMethod.RankedChoice,
        { rankings: [0, 1] },
        2,
      );

      expect(vote.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(dec(vote, 0)).toBe(1n);
    });

    test('should throw for missing required data', () => {
      expect(() => {
        encoder.encode(VotingMethod.Plurality, {}, 2);
      }).toThrow('Choice required');

      expect(() => {
        encoder.encode(VotingMethod.Approval, {}, 2);
      }).toThrow('Choices required');

      expect(() => {
        encoder.encode(VotingMethod.Weighted, { choiceIndex: 0 }, 2);
      }).toThrow('weight required');

      expect(() => {
        encoder.encode(VotingMethod.Borda, {}, 2);
      }).toThrow('Rankings required');
    });
  });

  describe('Edge Cases', () => {
    test('should handle single choice', () => {
      const vote = encoder.encodePlurality(0, 1);
      expect(vote.ciphertexts).toHaveLength(1);
      expect(dec(vote, 0)).toBe(1n);
    });

    test('should handle many choices', () => {
      const vote = encoder.encodePlurality(50, 100);
      expect(vote.ciphertexts).toHaveLength(100);
      expect(dec(vote, 50)).toBe(1n);
    });

    test('should reject zero weight', () => {
      expect(() => encoder.encodeWeighted(0, 0n, 2)).toThrow(
        'Weight must be positive',
      );
    });
  });
  describe('Plaintext validation and records', () => {
    test('the record carries only the suite id and ciphertexts', () => {
      const vote = encoder.encodeWeighted(1, 7n, 3);
      expect(Object.keys(vote).sort()).toEqual(['ballotSuite', 'ciphertexts']);
    });
    test('should reject an out-of-range choice', () => {
      expect(() => encoder.encodePlurality(3, 3)).toThrow('Invalid choice');
      expect(() => encoder.encodePlurality(-1, 3)).toThrow('Invalid choice');
      expect(() => encoder.encodeApproval([0, 5], 3)).toThrow('Invalid choice');
      expect(() => encoder.encodeBorda([0, 3], 3)).toThrow('Invalid choice');
    });
    test('should reject duplicate and empty rankings', () => {
      expect(() => encoder.encodeRankedChoice([0, 0], 3)).toThrow(
        'Duplicate ranking',
      );
      expect(() => encoder.encodeBorda([1, 1], 3)).toThrow('Duplicate ranking');
      expect(() => encoder.encodeRankedChoice([], 3)).toThrow(
        'Rankings required',
      );
    });
    test('should enforce the maximum weight', () => {
      const capped = new VoteEncoder(paillierPollKey(publicKey), {
        maxWeight: 100n,
      });
      expect(dec(capped.encodeWeighted(0, 100n, 2), 0)).toBe(100n);
      expect(() => capped.encodeWeighted(0, 101n, 2)).toThrow(
        'Weight exceeds maximum',
      );
    });
    test('ConsentBased objection is encoded as n - 1', () => {
      const vote = encoder.encode(
        VotingMethod.ConsentBased,
        { choiceIndex: 1, weight: -1n },
        2,
      );
      expect(dec(vote, 1)).toBe(publicKey.n - 1n);
      expect(dec(vote, 0)).toBe(0n);
    });
    test('requires a poll key', () => {
      expect(() => new VoteEncoder(undefined as never)).toThrow(
        'generatePaillierPollKeys',
      );
    });
  });
});
