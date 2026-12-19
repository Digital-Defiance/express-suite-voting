/**
 * Ballot suite identifiers.
 *
 * A ballot suite is the encryption scheme a poll's ballots use. Every
 * encrypted ballot record carries its suite id, so a poll, tallier or
 * aggregator can refuse ballots from another suite.
 *
 * Ids are never reused: a retired suite keeps its number. They are a
 * separate namespace from pq-crypto's KEM suite ids (for example HQC's KEM
 * suite code 4 has nothing to do with ballot suites).
 */
export enum BallotSuiteId {
  /** Paillier (classical, not post-quantum). Supports every voting method. */
  Paillier = 1,
  /** Lantern unstructured-LWE AHE at U4608 parameters (experimental). */
  LanternU4608 = 2,
}
