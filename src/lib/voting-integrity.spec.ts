/**
 * Voting System Integrity Tests
 * Government-grade requirement: Verifiable, auditable, tamper-proof voting
 */

import { VotingMethod } from './enumerations/index.js';
import type { EncryptedVote } from './interfaces/index.js';
import type { AuditEntry } from './interfaces/audit-entry.js';
import { Poll } from './poll-core.js';
import type { KeyPair } from 'paillier-bigint';
import { VoteEncoder } from './encoder.js';
import type { IPollKey } from './suites/ballot-suite.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import {
  generatePaillierPollKeys,
  paillierPollKey,
} from './suites/paillier-suite.js';
// Encodes a vote for the given poll with a real Paillier encryption.
function ballot(
  poll: Poll<Uint8Array>,
  data: { choiceIndex?: number; choices?: number[]; rankings?: number[]; weight?: bigint },
): EncryptedVote {
  return new VoteEncoder(poll.pollKey, { maxWeight: poll.maxWeight }).encode(
    poll.method,
    data,
    poll.choices.length,
  );
}
import { TestMember } from './testing/test-member.js';

jest.setTimeout(300000);

describe('Voting System Integrity', () => {
  let authority: TestMember;
  let voters: TestMember[];
  let pollKeys: KeyPair;
  let pollKey: IPollKey<unknown>;

  beforeAll(async () => {
    const auth = TestMember.create('Authority');
    pollKeys = await generatePaillierPollKeys({ bitLength: 1024 });
    pollKey = paillierPollKey(pollKeys.publicKey);
    authority = auth;

    // Create voters
    voters = [];
    for (let i = 0; i < 5; i++) {
      voters.push(TestMember.create(`Voter${i}`));
    }
  });

  describe('Vote Uniqueness and Integrity', () => {
    it('should prevent double voting', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      poll.vote(voters[0], vote());

      expect(() => {
        poll.vote(voters[0], vote());
      }).toThrow('Already voted');
    });

    it('should generate unique receipts for each vote', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const receipts = voters.slice(0, 3).map((voter, i) => {
        const vote = (): EncryptedVote =>
          ballot(poll, {
          choiceIndex: i % 2,
          });
        return poll.vote(voter, vote());
      });

      // All receipts should be unique
      const signatures = receipts.map((r) =>
        Buffer.from(r.signature).toString('hex'),
      );
      const uniqueSignatures = new Set(signatures);
      expect(uniqueSignatures.size).toBe(3);

      // All nonces should be unique
      const nonces = receipts.map((r) => Buffer.from(r.nonce).toString('hex'));
      const uniqueNonces = new Set(nonces);
      expect(uniqueNonces.size).toBe(3);
    });

    it('should verify valid receipts', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      const receipt = poll.vote(voters[0], vote());
      expect(poll.verifyReceipt(voters[0], receipt)).toBe(true);
    });

    it('should reject forged receipts', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      const receipt = poll.vote(voters[0], vote());

      // Tamper with signature
      receipt.signature[0] ^= 0xff;

      expect(poll.verifyReceipt(voters[0], receipt)).toBe(false);
    });

    it('should reject receipts from wrong voter', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      const receipt = poll.vote(voters[0], vote());

      // Try to verify with different voter
      expect(poll.verifyReceipt(voters[1], receipt)).toBe(false);
    });
  });

  describe('Vote Validation', () => {
    it('should reject votes with invalid choice index', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const invalidVote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 5, // Out of range
        });

      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('Invalid choice');
    });

    it('should reject votes with negative choice index', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const invalidVote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: -1,
        });

      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('Invalid choice');
    });

    it('should reject votes without encrypted data', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const invalidVote = (): EncryptedVote => ({
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: [],
      });
      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('fewer entries');
    });

    it('should validate approval voting choices', () => {
      const poll = new Poll(
        authority.id,
        ['A', 'B', 'C', 'D'],
        VotingMethod.Approval,
        authority,
        pollKey,
      );

      const validVote = (): EncryptedVote =>
        ballot(poll, {
        choices: [0, 2, 3],
        });

      expect(() => {
        poll.vote(voters[0], validVote());
      }).not.toThrow();
    });

    it('should reject approval votes with invalid choices', () => {
      const poll = new Poll(
        authority.id,
        ['A', 'B', 'C', 'D'],
        VotingMethod.Approval,
        authority,
        pollKey,
      );

      const invalidVote = (): EncryptedVote =>
        ballot(poll, {
        choices: [0, 5], // 5 is out of range
        });

      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('Invalid choice');
    });

    it('should validate weighted votes', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Weighted,
        authority,
        pollKey,
        { maxWeight: 100n },
      );

      const validVote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        weight: 50n,
        });

      expect(() => {
        poll.vote(voters[0], validVote());
      }).not.toThrow();
    });

    it('should reject weighted votes exceeding maximum', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Weighted,
        authority,
        pollKey,
        { maxWeight: 100n },
      );

      const invalidVote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        weight: 150n, // Exceeds max
        });

      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('Weight exceeds maximum');
    });

    it('should reject weighted votes with zero or negative weight', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Weighted,
        authority,
        pollKey,
      );

      const zeroVote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        weight: 0n,
        });

      expect(() => {
        poll.vote(voters[0], zeroVote());
      }).toThrow('Weight must be positive');
    });

    it('should validate ranked choice votes', () => {
      const poll = new Poll(
        authority.id,
        ['A', 'B', 'C'],
        VotingMethod.RankedChoice,
        authority,
        pollKey,
      );

      const validVote = (): EncryptedVote =>
        ballot(poll, {
        rankings: [2, 0, 1], // C, A, B
        });

      expect(() => {
        poll.vote(voters[0], validVote());
      }).not.toThrow();
    });

    it('should reject ranked votes with duplicates', () => {
      const poll = new Poll(
        authority.id,
        ['A', 'B', 'C'],
        VotingMethod.RankedChoice,
        authority,
        pollKey,
      );

      const invalidVote = (): EncryptedVote =>
        ballot(poll, {
        rankings: [0, 1, 0], // Duplicate 0
        });

      expect(() => {
        poll.vote(voters[0], invalidVote());
      }).toThrow('Duplicate ranking');
    });
  });

  describe('Poll Lifecycle', () => {
    it('should prevent voting after poll closes', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      poll.close();

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      expect(() => {
        poll.vote(voters[0], vote());
      }).toThrow('Poll is closed');
    });

    it('should prevent double closing', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      poll.close();

      expect(() => {
        poll.close();
      }).toThrow('Already closed');
    });

    it('should track voter count accurately', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      expect(poll.voterCount).toBe(0);

      voters.slice(0, 3).forEach((voter, i) => {
        const vote = (): EncryptedVote =>
          ballot(poll, {
          choiceIndex: i % 2,
          });
        poll.vote(voter, vote());
      });

      expect(poll.voterCount).toBe(3);
    });

    it('should record creation and closure timestamps', () => {
      const beforeCreate = Date.now();

      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const afterCreate = Date.now();

      expect(poll.createdAt).toBeGreaterThanOrEqual(beforeCreate);
      expect(poll.createdAt).toBeLessThanOrEqual(afterCreate);
      expect(poll.closedAt).toBeUndefined();

      const beforeClose = Date.now();
      poll.close();
      const afterClose = Date.now();

      expect(poll.closedAt).toBeGreaterThanOrEqual(beforeClose);
      expect(poll.closedAt).toBeLessThanOrEqual(afterClose);
    });
  });

  describe('Encrypted Vote Storage', () => {
    it('should store encrypted votes immutably', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const vote = (): EncryptedVote =>
        ballot(poll, {
        choiceIndex: 0,
        });

      poll.vote(voters[0], vote());

      const encryptedVotes = poll.getEncryptedVotes();

      // Should not be able to modify
      expect(() => {
        (encryptedVotes as unknown as Map<string, unknown>).set('key', {});
      }).toThrow();
    });

    it('should return readonly encrypted votes', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      voters.slice(0, 2).forEach((voter, i) => {
        const vote = (): EncryptedVote =>
          ballot(poll, {
          choiceIndex: i,
          });
        poll.vote(voter, vote());
      });

      const encryptedVotes = poll.getEncryptedVotes();

      expect(encryptedVotes.size).toBe(2);

      // Verify immutability
      for (const [, encrypted] of encryptedVotes) {
        expect(Object.isFrozen(encrypted)).toBe(true);
      }
    });
  });

  describe('Audit Log Integrity', () => {
    it('should record poll creation in audit log', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const auditLog = poll.auditLog;
      const entries = auditLog.getEntries();

      expect(entries.length).toBeGreaterThan(0);
      expect(entries[0].eventType).toBe('poll_created');
    });

    it('should record each vote in audit log', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      voters.slice(0, 3).forEach((voter, i) => {
        const vote = (): EncryptedVote =>
          ballot(poll, {
          choiceIndex: i % 2,
          });
        poll.vote(voter, vote());
      });

      const auditLog = poll.auditLog;
      const entries = auditLog.getEntries();

      const voteEntries = entries.filter((e) => e.eventType === 'vote_cast');
      expect(voteEntries.length).toBe(3);
    });

    it('should record poll closure in audit log', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      poll.close();

      const auditLog = poll.auditLog;
      const entries = auditLog.getEntries();

      const closeEntry = entries.find((e) => e.eventType === 'poll_closed');
      expect(closeEntry).toBeDefined();
    });

    it('should maintain immutable audit log', () => {
      const poll = new Poll(
        authority.id,
        ['Option A', 'Option B'],
        VotingMethod.Plurality,
        authority,
        pollKey,
      );

      const auditLog = poll.auditLog;
      const entries = auditLog.getEntries();

      // Should not be able to modify frozen array
      expect(() => {
        (entries as AuditEntry<Uint8Array>[]).push({ eventType: 'FAKE' } as unknown as AuditEntry<Uint8Array>);
      }).toThrow();
    });
  });

  describe('Poll Configuration Validation', () => {
    it('should require at least 2 choices', () => {
      expect(() => {
        new Poll(
          authority.id,
          ['Only One'],
          VotingMethod.Plurality,
          authority,
          pollKey,
        );
      }).toThrow('at least 2 choices');
    });

    it('should not require authority member voting keys', () => {
      const noKeyAuth = TestMember.create('NoKeys');

      expect(() => {
        new Poll(
          noKeyAuth.id,
          ['A', 'B'],
          VotingMethod.Plurality,
          noKeyAuth,
          pollKey,
        );
      }).not.toThrow();
    });

    it('should validate insecure voting methods', () => {
      expect(() => {
        new Poll(
          authority.id,
          ['A', 'B'],
          VotingMethod.Quadratic,
          authority,
          pollKey,
        );
      }).toThrow('not cryptographically secure');
    });

    it('should allow insecure methods with explicit flag', () => {
      expect(() => {
        new Poll(
          authority.id,
          ['A', 'B'],
          VotingMethod.Quadratic,
          authority,
          pollKey,
          { allowInsecure: true },
        );
      }).not.toThrow();
    });
  });
});
