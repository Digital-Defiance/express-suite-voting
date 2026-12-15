/**
 * Poll Factory - Convenient poll creation
 * Browser compatible
 */
import type { PlatformID } from './interfaces/platform.js';
import type { IVotingAuthority } from './interfaces/platform.js';
import { VotingMethod } from './enumerations/index.js';
import { Poll } from './poll-core.js';

export class PollFactory {
  /**
   * Create a new poll with specified method
   */
  static create<TID extends PlatformID>(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    options?: {
      maxWeight?: bigint;
    },
  ): Poll<TID> {
    if (!authority.votingPublicKey) {
      throw new Error('Authority must have voting public key');
    }

    // Generate poll ID using the authority's idProvider for consistency
    const id = authority.idProvider.generate() as TID;

    return new Poll<TID>(
      id,
      choices,
      method,
      authority,
      authority.votingPublicKey,
      options?.maxWeight,
    );
  }

  /**
   * Create a plurality poll (simple majority)
   */
  static createPlurality<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Plurality, authority);
  }

  /**
   * Create an approval voting poll
   */
  static createApproval<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Approval, authority);
  }

  /**
   * Create a weighted voting poll
   */
  static createWeighted<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    maxWeight: bigint,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Weighted, authority, {
      maxWeight,
    });
  }

  /**
   * Create a Borda count poll
   */
  static createBorda<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Borda, authority);
  }

  /**
   * Create a ranked choice (IRV) poll
   */
  static createRankedChoice<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.RankedChoice, authority);
  }
}
