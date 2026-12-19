/**
 * Poll Factory - Convenient poll creation
 * Browser compatible
 */
import type { PlatformID } from './interfaces/platform.js';
import type { IVotingAuthority } from './interfaces/platform.js';
import { VotingMethod } from './enumerations/index.js';
import { Poll, type PollOptions } from './poll-core.js';
import type { IPollKey } from './suites/ballot-suite.js';

/** Options for {@link PollFactory}. `pollKey` is required. */
export interface PollFactoryOptions<
  TID extends PlatformID = Uint8Array,
> extends PollOptions<TID> {
  /** The poll's own key (for example paillierPollKey(generated.publicKey)). */
  pollKey: IPollKey<unknown>;
}

export class PollFactory {
  /**
   * Create a new poll with specified method
   */
  static create<TID extends PlatformID>(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    if (!options?.pollKey) {
      throw new Error(
        'PollFactory requires options.pollKey: create a per-poll key with generatePaillierPollKeys() and wrap it with paillierPollKey()',
      );
    }
    const { pollKey, ...pollOptions } = options;
    // Generate poll ID using the authority's idProvider for consistency
    const id = authority.idProvider.generate() as TID;
    return new Poll<TID>(id, choices, method, authority, pollKey, pollOptions);
  }

  /**
   * Create a plurality poll (simple majority)
   */
  static createPlurality<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Plurality, authority, options);
  }

  /**
   * Create an approval voting poll
   */
  static createApproval<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Approval, authority, options);
  }

  /**
   * Create a weighted voting poll
   */
  static createWeighted<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    maxWeight: bigint,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Weighted, authority, {
      ...options,
      maxWeight,
    });
  }

  /**
   * Create a Borda count poll
   */
  static createBorda<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.Borda, authority, options);
  }

  /**
   * Create a ranked choice (IRV) poll
   */
  static createRankedChoice<TID extends PlatformID>(
    choices: string[],
    authority: IVotingAuthority<TID>,
    options: PollFactoryOptions<TID>,
  ): Poll<TID> {
    return this.create(choices, VotingMethod.RankedChoice, authority, options);
  }
}
