/**
 * Vote Encoder - builds per-choice counters and encrypts them under the
 * poll key's ballot suite. Browser compatible.
 *
 * The encoder is the only place that sees a vote's plaintext, so it checks
 * the plaintext (choice range, duplicate rankings, weight bounds) before
 * encrypting.
 */
import { VotingMethod } from './enumerations/index.js';
import type { EncryptedVote, IVoteEncoder } from './interfaces/index.js';
import type { BallotEncodingPlan, IPollKey } from './suites/ballot-suite.js';

/** Options for {@link VoteEncoder}. */
export interface VoteEncoderOptions {
  /** Largest weight one ballot may carry (Weighted, Quadratic). */
  maxWeight?: bigint;
  /**
   * The poll's encoding plan (poll.encodingPlan). Required for suites whose
   * plan depends on the contest manifest (Lantern); its choice count must
   * match each ballot.
   */
  plan?: BallotEncodingPlan;
  /**
   * Ballot context for suites that bind it (Lantern):
   * expectedBallotContext(manifestDigest, voterKey).
   */
  ballotContext?: Uint8Array;
}

export class VoteEncoder implements IVoteEncoder {
  constructor(
    private readonly pollKey: IPollKey<unknown>,
    private readonly options: VoteEncoderOptions = {},
  ) {
    if (!pollKey?.suite) {
      throw new Error(
        'VoteEncoder requires a per-poll key (see generatePaillierPollKeys)',
      );
    }
  }

  private seal(
    method: VotingMethod,
    counters: readonly bigint[],
  ): EncryptedVote {
    const given = this.options.plan;
    // The poll's plan decides the encoding; the encoder method only builds
    // counters (encodePlurality also serves YesNo and Supermajority polls).
    if (given && given.choiceCount !== counters.length) {
      throw new Error('Encoding plan does not match the ballot');
    }
    const plan =
      given ??
      this.pollKey.suite.planEncoding({
        method,
        choiceCount: counters.length,
        maxWeight: this.options.maxWeight,
      });
    return this.pollKey.suite.encrypt(
      this.pollKey.publicKey,
      plan,
      counters,
      this.options.ballotContext,
    );
  }

  private checkChoice(choiceIndex: number, choiceCount: number): void {
    if (
      !Number.isInteger(choiceIndex) ||
      choiceIndex < 0 ||
      choiceIndex >= choiceCount
    ) {
      throw new Error('Invalid choice');
    }
  }

  private checkWeight(weight: bigint): void {
    if (typeof weight !== 'bigint' || weight <= 0n) {
      throw new Error('Weight must be positive');
    }
    if (this.options.maxWeight !== undefined && weight > this.options.maxWeight) {
      throw new Error('Weight exceeds maximum');
    }
  }

  private checkRankings(rankings: number[], choiceCount: number): void {
    if (!rankings?.length) throw new Error('Rankings required');
    const seen = new Set<number>();
    for (const r of rankings) {
      this.checkChoice(r, choiceCount);
      if (seen.has(r)) throw new Error('Duplicate ranking');
      seen.add(r);
    }
  }

  private oneHot(
    choiceIndex: number,
    value: bigint,
    choiceCount: number,
  ): bigint[] {
    this.checkChoice(choiceIndex, choiceCount);
    return Array.from({ length: choiceCount }, (_, i) =>
      i === choiceIndex ? value : 0n,
    );
  }

  /**
   * Encode a plurality vote (single choice)
   */
  encodePlurality(choiceIndex: number, choiceCount: number): EncryptedVote {
    return this.seal(
      VotingMethod.Plurality,
      this.oneHot(choiceIndex, 1n, choiceCount),
    );
  }

  /**
   * Encode an approval vote (multiple choices)
   */
  encodeApproval(choices: number[], choiceCount: number): EncryptedVote {
    if (!choices?.length) throw new Error('Choices required');
    for (const c of choices) this.checkChoice(c, choiceCount);
    const choiceSet = new Set(choices);
    return this.seal(
      VotingMethod.Approval,
      Array.from({ length: choiceCount }, (_, i) =>
        choiceSet.has(i) ? 1n : 0n,
      ),
    );
  }

  /**
   * Encode a weighted vote
   */
  encodeWeighted(
    choiceIndex: number,
    weight: bigint,
    choiceCount: number,
  ): EncryptedVote {
    this.checkWeight(weight);
    return this.seal(
      VotingMethod.Weighted,
      this.oneHot(choiceIndex, weight, choiceCount),
    );
  }

  /**
   * Encode a Borda count vote (ranked with points)
   * First choice gets N points, second gets N-1, etc.
   */
  encodeBorda(rankings: number[], choiceCount: number): EncryptedVote {
    this.checkRankings(rankings, choiceCount);
    const counters = new Array<bigint>(choiceCount).fill(0n);
    const points = BigInt(rankings.length);
    rankings.forEach((choiceIndex, rank) => {
      counters[choiceIndex] = points - BigInt(rank);
    });
    return this.seal(VotingMethod.Borda, counters);
  }

  /**
   * Encode a ranked choice vote (for IRV/STV)
   * Stores rank position (1-indexed, 0 means not ranked), not points
   */
  encodeRankedChoice(rankings: number[], choiceCount: number): EncryptedVote {
    this.checkRankings(rankings, choiceCount);
    const counters = new Array<bigint>(choiceCount).fill(0n);
    rankings.forEach((choiceIndex, rank) => {
      counters[choiceIndex] = BigInt(rank + 1);
    });
    return this.seal(VotingMethod.RankedChoice, counters);
  }

  /**
   * Encode vote based on method
   */
  encode(
    method: VotingMethod,
    data: {
      choiceIndex?: number;
      choices?: number[];
      rankings?: number[];
      weight?: bigint;
    },
    choiceCount: number,
  ): EncryptedVote {
    switch (method) {
      case VotingMethod.Plurality:
        if (data.choiceIndex === undefined) throw new Error('Choice required');
        return this.encodePlurality(data.choiceIndex, choiceCount);
      case VotingMethod.Approval:
        if (!data.choices) throw new Error('Choices required');
        return this.encodeApproval(data.choices, choiceCount);
      case VotingMethod.Weighted:
        if (data.choiceIndex === undefined || data.weight === undefined) {
          throw new Error('Choice and weight required');
        }
        return this.encodeWeighted(data.choiceIndex, data.weight, choiceCount);
      case VotingMethod.Borda:
        if (!data.rankings) throw new Error('Rankings required');
        return this.encodeBorda(data.rankings, choiceCount);
      case VotingMethod.RankedChoice:
        if (!data.rankings) throw new Error('Rankings required');
        return this.encodeRankedChoice(data.rankings, choiceCount);
      case VotingMethod.Quadratic:
        if (data.choiceIndex === undefined || data.weight === undefined) {
          throw new Error('Choice and weight required');
        }
        this.checkWeight(data.weight);
        return this.seal(
          VotingMethod.Quadratic,
          this.oneHot(data.choiceIndex, data.weight, choiceCount),
        );
      case VotingMethod.Consensus:
        if (data.choiceIndex === undefined) throw new Error('Choice required');
        return this.seal(
          VotingMethod.Consensus,
          this.oneHot(data.choiceIndex, 1n, choiceCount),
        );
      case VotingMethod.ConsentBased: {
        if (data.choiceIndex === undefined) throw new Error('Choice required');
        // 1 = support, 0 = neutral, -1 = strong objection. Negative values
        // are encoded by the suite (Paillier: mod n).
        const value = data.weight || 1n;
        return this.seal(
          VotingMethod.ConsentBased,
          this.oneHot(data.choiceIndex, value, choiceCount),
        );
      }
      default:
        throw new Error('Unknown voting method');
    }
  }
}
