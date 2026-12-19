/**
 * Test voter pool for voting system testing.
 * Manages a pool of pre-initialized voters and authority for performance testing.
 */
import { TestMember } from './test-member.js';
import type { KeyPair } from 'paillier-bigint';
import { generatePaillierPollKeys } from '../suites/paillier-suite.js';

export class TestVoterPool {
  private static voters: TestMember[] = [];
  private static authority: TestMember | undefined = undefined;
  private static pollKeys: KeyPair | undefined = undefined;
  private static initialized = false;

  static async initialize(poolSize = 1000): Promise<void> {
    if (this.initialized) return;

    const authority = TestMember.create('Authority');
    // The authority signs receipts; polls use their own random key.
    this.pollKeys = await generatePaillierPollKeys({ bitLength: 1024 });
    this.authority = authority;

    // Voters only need an identity to cast votes
    this.voters = Array.from({ length: poolSize }, (_, i) =>
      TestMember.create(`Voter${i}`),
    );
    this.initialized = true;
  }

  static getAuthority(): TestMember {
    if (!this.authority) throw new Error('Pool not initialized');
    return this.authority;
  }

  /** Per-poll Paillier key pair shared by the pool's tests. */
  static getPollKeys(): KeyPair {
    if (!this.pollKeys) throw new Error('Pool not initialized');
    return this.pollKeys;
  }
  static getVoter(index: number): TestMember {
    if (!this.initialized) throw new Error('Pool not initialized');
    if (index < 0 || index >= this.voters.length) {
      throw new Error(
        `Voter index ${index} out of range [0, ${this.voters.length})`,
      );
    }
    return this.voters[index];
  }

  static getVoters(count: number, startIndex = 0): TestMember[] {
    if (!this.initialized) throw new Error('Pool not initialized');
    if (startIndex + count > this.voters.length) {
      throw new Error(
        `Not enough voters: requested ${count} from ${startIndex}, pool size ${this.voters.length}`,
      );
    }
    return this.voters.slice(startIndex, startIndex + count);
  }

  static getPoolSize(): number {
    return this.voters.length;
  }

  static reset(): void {
    this.voters = [];
    this.authority = undefined;
    this.pollKeys = undefined;
    this.initialized = false;
  }
}
