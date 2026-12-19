/**
 * Threshold Poll Factory
 *
 * Creates threshold-enabled polls with Guardian validation and audit logging,
 * as well as standard single-authority polls for backward compatibility.
 *
 * @module voting/threshold
 */

import type { PublicKey } from 'paillier-bigint';
import type { IVotingAuthority, PlatformID } from '../interfaces/platform.js';
import { ImmutableAuditLog } from '../audit.js';
import { VotingMethod } from '../enumerations/index.js';
import type { IPoll } from '../interfaces/poll.js';
import { Poll } from '../poll-core.js';
import type { IPollKey } from '../suites/ballot-suite.js';
import { GuardianStatus } from './enumerations/guardian-status.js';
import type { IThresholdPoll } from './interfaces/threshold-poll.js';
import type { ThresholdPollConfig } from './interfaces/threshold-poll-config.js';
import type { IThresholdPollFactory } from './interfaces/threshold-poll-factory.js';
import { ThresholdKeyGenerator } from './threshold-key-generator.js';
import { ThresholdPoll } from './threshold-poll.js';

/**
 * Error thrown when Guardian validation fails during threshold poll creation.
 */
export class InsufficientGuardiansError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InsufficientGuardiansError';
  }
}

/**
 * Error thrown when threshold poll configuration is invalid.
 */
export class InvalidThresholdPollConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidThresholdPollConfigError';
  }
}

/**
 * Factory for creating threshold-enabled and standard polls.
 *
 * Validates Guardian availability before creating threshold polls and
 * records threshold configuration in the audit log.
 *
 * @example
 * ```typescript
 * const factory = new ThresholdPollFactory<Uint8Array>();
 *
 * // Create a threshold poll
 * const thresholdPoll = await factory.createThresholdPoll(
 *   ['Alice', 'Bob', 'Charlie'],
 *   VotingMethod.Plurality,
 *   authority,
 *   thresholdConfig,
 * );
 *
 * // Create a standard poll (backward compatible)
 * const standardPoll = factory.createStandardPoll(
 *   ['Yes', 'No'],
 *   VotingMethod.YesNo,
 *   authority,
 *   paillierPollKey(pollKeys.publicKey),
 * );
 * ```
 */
export class ThresholdPollFactory<
  TID extends PlatformID = Uint8Array,
> implements IThresholdPollFactory<TID> {
  /**
   * Create a threshold-enabled poll.
   *
   * Validates that:
   * - At least k Guardians are registered and online/registered
   * - The threshold configuration is valid
   *
   * The config must carry a pre-generated threshold key pair
   * (ThresholdKeyGenerator, a trusted dealer). The authority member keys are
   * never used as poll keys.
   *
   * Records the threshold configuration in the audit log.
   *
   * @param choices - Poll choice names (minimum 2)
   * @param method - Voting method to use
   * @param authority - The election authority (signs receipts)
   * @param thresholdConfig - Threshold configuration including Guardians and intervals
   * @returns A threshold-enabled poll
   * @throws InsufficientGuardiansError if not enough Guardians are available
   * @throws InvalidThresholdPollConfigError if configuration is invalid
   */
  createThresholdPoll(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    thresholdConfig: ThresholdPollConfig<TID>,
  ): IThresholdPoll<TID> {

    // Validate threshold configuration
    const keyGen = new ThresholdKeyGenerator();
    keyGen.validateConfig(thresholdConfig.thresholdConfig);

    // Validate Guardian availability
    const registry = thresholdConfig.guardianRegistry;
    const totalGuardians = registry.count;
    const { threshold, totalShares } = thresholdConfig.thresholdConfig;

    if (totalGuardians < threshold) {
      throw new InsufficientGuardiansError(
        `Need at least ${threshold} registered Guardians, but only ${totalGuardians} are registered`,
      );
    }

    // Check that at least k Guardians are available (online or registered)
    const allGuardians = registry.getAllGuardians();
    const availableGuardians = allGuardians.filter(
      (g) =>
        g.status === GuardianStatus.Online ||
        g.status === GuardianStatus.Registered,
    );

    if (availableGuardians.length < threshold) {
      throw new InsufficientGuardiansError(
        `Need at least ${threshold} available Guardians (online or registered), but only ${availableGuardians.length} are available`,
      );
    }

    // Validate that registry totalShares matches config
    if (totalGuardians > totalShares) {
      throw new InvalidThresholdPollConfigError(
        `Guardian registry has ${totalGuardians} Guardians but threshold config specifies ${totalShares} total shares`,
      );
    }

    // Determine the public key to use
    if (!thresholdConfig.keyPair) {
      throw new InvalidThresholdPollConfigError(
        'A pre-generated threshold key pair is required (see ThresholdKeyGenerator)',
      );
    }
    const publicKey: PublicKey = thresholdConfig.keyPair.publicKey;

    // Generate poll ID
    const id = authority.idProvider.generate() as TID;

    // Create the threshold poll
    const poll = new ThresholdPoll<TID>(
      id,
      choices,
      method,
      authority,
      publicKey,
      thresholdConfig,
    );

    // Record threshold configuration in audit log
    const auditLog = poll.auditLog as ImmutableAuditLog<TID>;
    auditLog.recordPollCreated(id, {
      thresholdEnabled: true,
      threshold,
      totalShares,
      availableGuardians: availableGuardians.length,
      intervalTriggerType: thresholdConfig.intervalConfig.triggerType,
      ceremonyTimeoutMs: thresholdConfig.intervalConfig.ceremonyTimeoutMs,
    });

    return poll;
  }

  /**
   * Create a standard single-authority poll (backward compatible).
   *
   * This creates a regular poll without threshold decryption,
   * maintaining full backward compatibility with existing code.
   *
   * @param choices - Poll choice names (minimum 2)
   * @param method - Voting method to use
   * @param authority - The election authority (signs receipts)
   * @param pollKey - The poll's own key (for example paillierPollKey(...))
   * @returns A standard poll
   */
  createStandardPoll(
    choices: string[],
    method: VotingMethod,
    authority: IVotingAuthority<TID>,
    pollKey: IPollKey<unknown>,
  ): IPoll<TID> {

    const id = authority.idProvider.generate() as TID;

    return new Poll<TID>(
      id,
      choices,
      method,
      authority,
      pollKey,
    );
  }
}
