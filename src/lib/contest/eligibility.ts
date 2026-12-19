/**
 * Credential-gated eligibility (R17).
 *
 * The host checks a voter's evidence (for example a residency credential for
 * a county or city) and tells the poll whether the voter may vote in it.
 */
import type { PlatformID } from '../interfaces/platform.js';

/** What the eligibility check learns about the poll. */
export interface EligibilityPollInfo<TID extends PlatformID = Uint8Array> {
  readonly id: TID;
  /** Digest of the poll's signed contest manifest, if it has one. */
  readonly manifestDigest?: Uint8Array;
  /** Jurisdiction references of the contest (districts, county, city). */
  readonly jurisdictionRefs?: readonly string[];
}

/** Result of an eligibility check. */
export interface EligibilityResult<TID extends PlatformID = Uint8Array> {
  readonly eligible: boolean;
  /**
   * Reserved for weighted eligibility. Not applied in 2.0.0: polls ignore
   * it, and ballot weight still comes from the encoded ballot.
   */
  readonly weight?: bigint;
  /**
   * The contests (poll ids) the voter's ballot style contains. When given,
   * a poll whose id is not in the list refuses the ballot.
   */
  readonly ballotStyle?: readonly TID[];
  /** Human-readable reason for a refusal. Never contains credential data. */
  readonly reason?: string;
}

/** Eligibility hook a poll calls before accepting a ballot. */
export interface IVoterEligibility<TID extends PlatformID = Uint8Array> {
  check(
    voterKey: Uint8Array,
    evidence: unknown,
    poll: EligibilityPollInfo<TID>,
  ): Promise<EligibilityResult<TID>>;
}
