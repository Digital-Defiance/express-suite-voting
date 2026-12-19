/**
 * Ballot styles across overlapping districts (R17).
 */

/** A contest and the districts (jurisdiction refs) it covers. */
export interface BallotStyleContest<TContestId> {
  readonly id: TContestId;
  readonly jurisdictionRefs: readonly string[];
}

/**
 * Returns the ids of the contests a voter may vote in: every contest that
 * shares at least one jurisdiction ref with the voter's districts. A voter
 * in overlapping districts (for example a city, a school district and a
 * county) gets the union of their contests, in the order given.
 */
export function ballotStyleFor<TContestId>(
  voterDistrictRefs: readonly string[],
  contests: readonly BallotStyleContest<TContestId>[],
): TContestId[] {
  const districts = new Set(voterDistrictRefs);
  return contests
    .filter((c) => c.jurisdictionRefs.some((ref) => districts.has(ref)))
    .map((c) => c.id);
}
