/**
 * Poll Core Tests
 * Tests Poll class functionality
 */
import { sha256 } from '@noble/hashes/sha2';
import { generateRandomKeysSync as generateKeyPair } from 'paillier-bigint';
import type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
import type { IVotingAuthority } from './interfaces/platform.js';
import { IVotingIdProvider } from './interfaces/platform.js';
import { VotingMethod } from './enumerations/voting-method.js';
import { AuditEventType } from './enumerations/audit-event-type.js';
import type { EncryptedVote } from './interfaces/encrypted-vote.js';
import { Poll } from './poll-core.js';
import { VoteEncoder } from './encoder.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './suites/errors.js';
import { paillierPollKey } from './suites/paillier-suite.js';
import { ballotHash } from './suites/record-encoding.js';
// Mock Member for testing
class MockMember implements IVotingAuthority {
  public readonly name = 'Mock User';
  public readonly hasVotingPrivateKey = true;
  constructor(
    public readonly id: Uint8Array,
    public readonly publicKey: Uint8Array,
    public readonly votingPublicKey: PublicKey,
    public readonly votingPrivateKey: PrivateKey,
  ) {}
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
  sign(data: Uint8Array): Uint8Array {
    // Signature = hash of data (deterministic, sensitive to every byte)
    return sha256(data);
  }
  verify(signature: Uint8Array, data: Uint8Array): boolean {
    const expected = sha256(data);
    return (
      signature.length === expected.length &&
      signature.every((b, i) => b === expected[i])
    );
  }
}
describe('Poll', () => {
  let authority: MockMember;
  let voters: MockMember[];
  let poll: Poll<Uint8Array>;
  let keyPair: KeyPair;
  let encoder: VoteEncoder;
  let vote: EncryptedVote;
  beforeAll(() => {
    keyPair = generateKeyPair(512);
    encoder = new VoteEncoder(paillierPollKey(keyPair.publicKey));
  });
  beforeEach(() => {
    authority = new MockMember(
      new Uint8Array([0]),
      new Uint8Array([0]),
      keyPair.publicKey,
      keyPair.privateKey,
    );
    voters = Array.from(
      { length: 5 },
      (_, i) =>
        new MockMember(
          new Uint8Array([i + 1]),
          new Uint8Array([i + 1]),
          keyPair.publicKey,
          keyPair.privateKey,
        ),
    );
    poll = new Poll(
      new Uint8Array([1, 2, 3]),
      ['A', 'B', 'C'],
      VotingMethod.Plurality,
      authority,
      paillierPollKey(keyPair.publicKey),
    );
    vote = encoder.encodePlurality(0, 3);
  });
  describe('Construction', () => {
    test('should create poll with valid parameters', () => {
      expect(poll.id).toEqual(new Uint8Array([1, 2, 3]));
      expect(poll.choices).toEqual(['A', 'B', 'C']);
      expect(poll.method).toBe(VotingMethod.Plurality);
      expect(poll.isClosed).toBe(false);
      expect(poll.voterCount).toBe(0);
      expect(poll.ballotSuite).toBe(BallotSuiteId.Paillier);
    });
    test('should reject < 2 choices', () => {
      expect(() => {
        new Poll(
          new Uint8Array([1]),
          ['Only One'],
          VotingMethod.Plurality,
          authority,
          paillierPollKey(keyPair.publicKey),
        );
      }).toThrow('at least 2 choices');
    });
    test('should require a per-poll key, not authority voting keys', () => {
      expect(() => {
        new Poll(
          new Uint8Array([1]),
          ['A', 'B'],
          VotingMethod.Plurality,
          authority,
          undefined as never,
        );
      }).toThrow('per-poll key');
      // An authority without member voting keys can run a poll.
      const keyless = new MockMember(
        new Uint8Array([1]),
        new Uint8Array([1]),
        undefined as unknown as PublicKey,
        undefined as unknown as PrivateKey,
      );
      expect(
        () =>
          new Poll(
            new Uint8Array([1]),
            ['A', 'B'],
            VotingMethod.Plurality,
            keyless,
            paillierPollKey(keyPair.publicKey),
          ),
      ).not.toThrow();
    });
    test('should freeze choices array', () => {
      expect(Object.isFrozen(poll.choices)).toBe(true);
    });
  });
  describe('Voting', () => {
    test('should accept valid vote', () => {
      const receipt = poll.vote(voters[0], vote);
      expect(receipt).toBeDefined();
      expect(receipt.voterId).toEqual(voters[0].id);
      expect(receipt.pollId).toEqual(poll.id);
    });
    test('should increment voter count', () => {
      poll.vote(voters[0], vote);
      expect(poll.voterCount).toBe(1);
      poll.vote(voters[1], vote);
      expect(poll.voterCount).toBe(2);
    });
    test('should prevent double voting', () => {
      poll.vote(voters[0], vote);
      expect(() => {
        poll.vote(voters[0], vote);
      }).toThrow('Already voted');
    });
    test('should prevent voting after close', () => {
      poll.close();
      expect(() => {
        poll.vote(voters[0], vote);
      }).toThrow('Poll is closed');
    });
    test('should reject a ballot from another suite', () => {
      const foreign = { ...vote, ballotSuite: BallotSuiteId.LanternU4608 };
      try {
        poll.vote(voters[0], foreign);
        throw new Error('expected rejection');
      } catch (e) {
        expect(e).toBeInstanceOf(BallotSuiteError);
        expect((e as BallotSuiteError).type).toBe(BallotSuiteErrorType.WrongSuite);
      }
    });
    test('should reject a ballot with fewer ciphertexts than choices', () => {
      const short: EncryptedVote = {
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: vote.ciphertexts.slice(0, 2),
      };
      expect(() => poll.vote(voters[0], short)).toThrow('fewer entries');
    });
    test('should reject ciphertexts of the wrong width or type', () => {
      const wide: EncryptedVote = {
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: [new Uint8Array(3), ...vote.ciphertexts.slice(1)],
      };
      expect(() => poll.vote(voters[0], wide)).toThrow('Invalid ciphertext');
      const notBytes = {
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: [1n, 2n, 3n],
      } as unknown as EncryptedVote;
      expect(() => poll.vote(voters[1], notBytes)).toThrow('Invalid ciphertext');
      expect(poll.voterCount).toBe(0);
    });
    test('should reject a zero ciphertext', () => {
      const zero: EncryptedVote = {
        ballotSuite: BallotSuiteId.Paillier,
        ciphertexts: [
          new Uint8Array(vote.ciphertexts[0].length),
          ...vote.ciphertexts.slice(1),
        ],
      };
      expect(() => poll.vote(voters[0], zero)).toThrow('Invalid ciphertext');
    });
    test('stored ballots are copies of the cast record', () => {
      const cast = encoder.encodePlurality(1, 3);
      const copy = cast.ciphertexts[0].slice();
      poll.vote(voters[0], cast);
      (cast.ciphertexts[0] as Uint8Array).fill(0);
      const stored = Array.from(poll.getEncryptedVotes().values())[0];
      expect(stored.ciphertexts[0]).toEqual(copy);
    });
  });
  describe('Receipt Generation', () => {
    test('should generate unique receipts', () => {
      const receipt1 = poll.vote(voters[0], vote);
      const receipt2 = poll.vote(voters[1], vote);
      expect(receipt1.signature).not.toEqual(receipt2.signature);
      expect(receipt1.nonce).not.toEqual(receipt2.nonce);
    });
    test('should include timestamp in receipt', () => {
      const before = Date.now();
      const receipt = poll.vote(voters[0], vote);
      const after = Date.now();
      expect(receipt.timestamp).toBeGreaterThanOrEqual(before);
      expect(receipt.timestamp).toBeLessThanOrEqual(after);
    });
    test('should bind the ballot suite and ballot hash', () => {
      const receipt = poll.vote(voters[0], vote);
      expect(receipt.ballotSuite).toBe(BallotSuiteId.Paillier);
      expect(receipt.ballotHash).toEqual(ballotHash(vote));
    });
  });
  describe('Receipt Verification', () => {
    test('should verify valid receipt', () => {
      const receipt = poll.vote(voters[0], vote);
      const isValid = poll.verifyReceipt(voters[0], receipt);
      expect(isValid).toBe(true);
    });
    test('should reject receipt from non-voter', () => {
      const receipt = poll.vote(voters[0], vote);
      const isValid = poll.verifyReceipt(voters[1], receipt);
      expect(isValid).toBe(false);
    });
    test('should reject modified receipt', () => {
      const receipt = poll.vote(voters[0], vote);
      const modifiedReceipt = {
        ...receipt,
        timestamp: receipt.timestamp + 1000,
      };
      const isValid = poll.verifyReceipt(voters[0], modifiedReceipt);
      expect(isValid).toBe(false);
    });
    test('should reject a receipt whose ballot hash was changed', () => {
      const receipt = poll.vote(voters[0], vote);
      const other = ballotHash(encoder.encodePlurality(1, 3));
      expect(
        poll.verifyReceipt(voters[0], { ...receipt, ballotHash: other }),
      ).toBe(false);
    });
  });
  describe('Voter ID hash', () => {
    test('is a SHA-256 hash bound to the poll, not a copy of the id', () => {
      poll.vote(voters[0], vote);
      const entry = poll.auditLog
        .getEntries()
        .find((e) => e.eventType === AuditEventType.VoteCast)!;
      const label = new TextEncoder().encode(
        'express-suite-voting/voter-id-hash/v1',
      );
      const pollId = poll.id;
      const input = new Uint8Array(label.length + 4 + pollId.length + 1);
      input.set(label, 0);
      new DataView(input.buffer).setUint32(label.length, pollId.length, false);
      input.set(pollId, label.length + 4);
      input.set(voters[0].id, label.length + 4 + pollId.length);
      expect(entry.voterIdHash).toEqual(sha256(input));
      // The old "hash" was the hex id padded with zeros.
      expect(entry.voterIdHash![2]).not.toBe(0);
    });
    test('differs between polls for the same voter', () => {
      const other = new Poll(
        new Uint8Array([9, 9, 9]),
        ['A', 'B', 'C'],
        VotingMethod.Plurality,
        authority,
        paillierPollKey(keyPair.publicKey),
      );
      poll.vote(voters[0], vote);
      other.vote(voters[0], vote);
      const hashOf = (p: Poll<Uint8Array>) =>
        p.auditLog
          .getEntries()
          .find((e) => e.eventType === AuditEventType.VoteCast)!.voterIdHash;
      expect(hashOf(poll)).not.toEqual(hashOf(other));
    });
  });
  describe('Poll Lifecycle', () => {
    test('should start as open', () => {
      expect(poll.isClosed).toBe(false);
      expect(poll.closedAt).toBeUndefined();
    });
    test('should close poll', () => {
      const before = Date.now();
      poll.close();
      const after = Date.now();
      expect(poll.isClosed).toBe(true);
      expect(poll.closedAt).toBeDefined();
      expect(poll.closedAt!).toBeGreaterThanOrEqual(before);
      expect(poll.closedAt!).toBeLessThanOrEqual(after);
    });
    test('should prevent double closing', () => {
      poll.close();
      expect(() => {
        poll.close();
      }).toThrow('Already closed');
    });
    test('should track creation time', () => {
      expect(poll.createdAt).toBeDefined();
      expect(poll.createdAt).toBeLessThanOrEqual(Date.now());
    });
  });
  describe('Encrypted Votes Access', () => {
    test('should return encrypted votes', () => {
      poll.vote(voters[0], vote);
      poll.vote(voters[1], vote);
      const encryptedVotes = poll.getEncryptedVotes();
      expect(encryptedVotes.size).toBe(2);
    });
    test('should return readonly map', () => {
      const encryptedVotes = poll.getEncryptedVotes();
      expect(() => {
        (encryptedVotes as Map<string, EncryptedVote>).clear();
      }).toThrow();
    });
    test('should return readonly records', () => {
      poll.vote(voters[0], vote);
      const encryptedVotes = poll.getEncryptedVotes();
      const record = Array.from(encryptedVotes.values())[0];
      expect(() => {
        (record.ciphertexts as Uint8Array[]).push(new Uint8Array(1));
      }).toThrow();
      expect(Object.isFrozen(record)).toBe(true);
    });
    test('records carry no plaintext fields', () => {
      poll.vote(voters[0], vote);
      const record = Array.from(poll.getEncryptedVotes().values())[0];
      expect(Object.keys(record).sort()).toEqual(['ballotSuite', 'ciphertexts']);
    });
  });
  describe('Plaintext validation lives in the encoder', () => {
    test('approval, weighted and ranked plaintext errors are raised before encryption', () => {
      expect(() => encoder.encodeApproval([], 3)).toThrow('Choices required');
      expect(() => encoder.encodeApproval([0, 5], 3)).toThrow('Invalid choice');
      expect(() => encoder.encodeWeighted(0, 0n, 2)).toThrow(
        'Weight must be positive',
      );
      expect(() =>
        new VoteEncoder(paillierPollKey(keyPair.publicKey), {
          maxWeight: 100n,
        }).encodeWeighted(0, 101n, 2),
      ).toThrow('Weight exceeds maximum');
      expect(() => encoder.encodeBorda([], 3)).toThrow('Rankings required');
      expect(() => encoder.encodeBorda([0, 5], 3)).toThrow('Invalid choice');
      expect(() => encoder.encodeBorda([0, 1, 0], 3)).toThrow(
        'Duplicate ranking',
      );
    });
  });
});
