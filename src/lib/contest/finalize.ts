/**
 * Cross-shard finalization (external review finding 4).
 *
 * A contest can be collected in several shards (precinct polls of one
 * contest). Before any tally, the shards are merged into one finalized
 * ballot list: every shard must carry the contest's manifest digest, the
 * revote policy is applied across shards, and the count limit is checked.
 * Trustees (or, for a single-key poll, the authority) then approve the
 * list's digests, and talliers accept only an approved list.
 */
import { sha3_256 } from '@noble/hashes/sha3';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { ballotHash, copyBallotRecord } from '../suites/record-encoding.js';
import { bytesEqual, concatBytes, toHex, u32be, u64be, utf8 } from './bytes.js';
import {
  contestManifestDigest,
  verifyContestManifest,
  type ContestManifest,
  type ManifestVerifier,
  type SignedContestManifest,
} from './manifest.js';

/** One cast ballot as a poll stores it. */
export interface CastBallot {
  /** Voter key (the voter's id bytes, for example a nullifier). */
  readonly voterKey: Uint8Array;
  readonly record: EncryptedVote;
  /** Position in the shard's cast order (0-based). */
  readonly seq: number;
  /** Cast time in milliseconds since the epoch. */
  readonly castAt: number;
}

/** Every ballot one shard collected, including replaced ones. */
export interface ShardBallots {
  readonly manifestDigest: Uint8Array;
  readonly shardId: string;
  readonly ballots: readonly CastBallot[];
}

/** A ballot selected for counting, with the shard it came from. */
export interface FinalizedBallot extends CastBallot {
  readonly shardId: string;
}

/** The ballots a contest counts, in canonical order (shardId, then seq). */
export interface FinalizedBallotList {
  readonly manifest: ContestManifest;
  readonly manifestDigest: Uint8Array;
  readonly ballots: readonly FinalizedBallot[];
  /** SHA3-256(label || u32 count || ballotHash of every ballot in order). */
  readonly listDigest: Uint8Array;
  /** SHA3-256(label || manifestDigest || listDigest || u64 count). */
  readonly aggregateDigest: Uint8Array;
}

/** One trustee's approval of a finalized list. */
export interface FinalizedListApproval {
  readonly index: number;
  readonly listDigest: Uint8Array;
  readonly aggregateDigest: Uint8Array;
  readonly signature: Uint8Array;
}

/** A trustee (or the authority) that approves finalized lists. */
export interface FinalizedListApprover {
  readonly index: number;
  sign(data: Uint8Array): Uint8Array;
}

/** Verifies one approver's signature (IVotingAuthority.verify fits). */
export type FinalizedListVerifier = (
  signature: Uint8Array,
  data: Uint8Array,
) => boolean;

const LIST_LABEL = utf8('express-suite-voting/finalized-list/v1');
const AGGREGATE_LABEL = utf8('express-suite-voting/finalized-aggregate/v1');
const APPROVAL_LABEL = utf8('express-suite-voting/finalized-approval/v1');

function fail(type: BallotSuiteErrorType, message: string): never {
  throw new BallotSuiteError(type, message);
}

/** Total order used for revote selection: castAt, then shardId, then seq. */
function compareCast(a: FinalizedBallot, b: FinalizedBallot): number {
  if (a.castAt !== b.castAt) return a.castAt < b.castAt ? -1 : 1;
  if (a.shardId !== b.shardId) return a.shardId < b.shardId ? -1 : 1;
  return a.seq - b.seq;
}

/** Canonical list order: shardId, then seq. */
function compareCanonical(a: FinalizedBallot, b: FinalizedBallot): number {
  if (a.shardId !== b.shardId) return a.shardId < b.shardId ? -1 : 1;
  return a.seq - b.seq;
}

/** Recomputes the list and aggregate digests of a ballot list. */
export function computeFinalizedDigests(
  manifestDigest: Uint8Array,
  ballots: readonly CastBallot[],
): { listDigest: Uint8Array; aggregateDigest: Uint8Array } {
  const listDigest = sha3_256(
    concatBytes([
      LIST_LABEL,
      u32be(ballots.length),
      ...ballots.map((b) => ballotHash(b.record)),
    ]),
  );
  const aggregateDigest = sha3_256(
    concatBytes([
      AGGREGATE_LABEL,
      manifestDigest,
      listDigest,
      u64be(ballots.length),
    ]),
  );
  return { listDigest, aggregateDigest };
}

/**
 * Merges shards into the contest's finalized ballot list.
 *
 * - The manifest signature must verify under `authority`
 *   (ManifestSignatureInvalid).
 * - Every shard must carry the manifest's digest (ManifestMismatch); shard
 *   ids must be distinct.
 * - The revote policy is applied across shards per voter key: `reject`
 *   keeps the earliest ballot, `replace-latest` the latest (by castAt, ties
 *   broken by shardId, then seq).
 * - The number of selected ballots must not exceed maxCountedBallots
 *   (CountLimitExceeded).
 */
export function finalizeContestBallots(
  signedManifest: SignedContestManifest,
  shards: readonly ShardBallots[],
  authority: ManifestVerifier,
): FinalizedBallotList {
  if (!verifyContestManifest(authority, signedManifest)) {
    fail(
      BallotSuiteErrorType.ManifestSignatureInvalid,
      'contest manifest signature does not verify',
    );
  }
  const manifest = signedManifest.manifest;
  const manifestDigest = contestManifestDigest(manifest);
  const seenShards = new Set<string>();
  const selected = new Map<string, FinalizedBallot>();
  for (const shard of shards) {
    if (
      !(shard?.manifestDigest instanceof Uint8Array) ||
      !bytesEqual(shard.manifestDigest, manifestDigest)
    ) {
      fail(
        BallotSuiteErrorType.ManifestMismatch,
        `shard ${String(shard?.shardId)} belongs to another contest manifest`,
      );
    }
    if (typeof shard.shardId !== 'string' || seenShards.has(shard.shardId)) {
      fail(BallotSuiteErrorType.ManifestMismatch, 'shard ids must be distinct strings');
    }
    seenShards.add(shard.shardId);
    for (const b of shard.ballots) {
      if (
        !(b.voterKey instanceof Uint8Array) ||
        !Number.isSafeInteger(b.seq) ||
        !Number.isFinite(b.castAt)
      ) {
        fail(BallotSuiteErrorType.MalformedBallot, 'malformed cast ballot entry');
      }
      const candidate: FinalizedBallot = Object.freeze({
        voterKey: new Uint8Array(b.voterKey),
        record: copyBallotRecord(b.record),
        seq: b.seq,
        castAt: b.castAt,
        shardId: shard.shardId,
      });
      const key = toHex(candidate.voterKey);
      const current = selected.get(key);
      const order = current === undefined ? 0 : compareCast(candidate, current);
      if (
        current === undefined ||
        (manifest.revotePolicy === 'reject' ? order < 0 : order > 0)
      ) {
        selected.set(key, candidate);
      }
    }
  }
  if (selected.size > manifest.maxCountedBallots) {
    fail(
      BallotSuiteErrorType.CountLimitExceeded,
      `${selected.size} ballots exceed the contest limit of ${manifest.maxCountedBallots}`,
    );
  }
  const ballots = Object.freeze(
    Array.from(selected.values()).sort(compareCanonical),
  );
  return Object.freeze({
    manifest,
    manifestDigest,
    ballots,
    ...computeFinalizedDigests(manifestDigest, ballots),
  });
}

function approvalData(listDigest: Uint8Array, aggregateDigest: Uint8Array): Uint8Array {
  return concatBytes([APPROVAL_LABEL, listDigest, aggregateDigest]);
}

/** Signs label || listDigest || aggregateDigest. */
export function approveFinalizedList(
  list: FinalizedBallotList,
  approver: FinalizedListApprover,
): FinalizedListApproval {
  if (!Number.isSafeInteger(approver.index) || approver.index < 0) {
    throw new RangeError('approver index must be a non-negative integer');
  }
  const signature = approver.sign(approvalData(list.listDigest, list.aggregateDigest));
  return Object.freeze({
    index: approver.index,
    listDigest: new Uint8Array(list.listDigest),
    aggregateDigest: new Uint8Array(list.aggregateDigest),
    signature: new Uint8Array(signature),
  });
}

/**
 * Checks that a finalized list is internally consistent (manifest digest,
 * list and aggregate digests recomputed from the ballots, one ballot per
 * voter key, count limit) and carries at least `threshold` valid approvals
 * from distinct approvers known to `verifiers`. Returns the indices of the
 * valid approvals. Throws BallotSuiteError(NotFinalized) otherwise.
 */
export function verifyFinalizedApprovals(
  list: FinalizedBallotList,
  approvals: readonly FinalizedListApproval[],
  verifiers: ReadonlyMap<number, FinalizedListVerifier>,
  threshold: number,
): number[] {
  if (!Number.isSafeInteger(threshold) || threshold < 1) {
    throw new RangeError('threshold must be a positive integer');
  }
  const notFinalized = (message: string): never =>
    fail(BallotSuiteErrorType.NotFinalized, message);
  let manifestDigest: Uint8Array;
  let digests: { listDigest: Uint8Array; aggregateDigest: Uint8Array };
  try {
    manifestDigest = contestManifestDigest(list.manifest);
    digests = computeFinalizedDigests(manifestDigest, list.ballots);
  } catch {
    return notFinalized('finalized list is malformed');
  }
  if (
    !bytesEqual(manifestDigest, list.manifestDigest) ||
    !bytesEqual(digests.listDigest, list.listDigest) ||
    !bytesEqual(digests.aggregateDigest, list.aggregateDigest)
  ) {
    notFinalized('finalized list digests do not match its ballots');
  }
  const voterKeys = new Set(list.ballots.map((b) => toHex(b.voterKey)));
  if (voterKeys.size !== list.ballots.length) {
    notFinalized('finalized list has more than one ballot per voter');
  }
  if (list.ballots.length > list.manifest.maxCountedBallots) {
    notFinalized('finalized list exceeds the contest count limit');
  }
  const data = approvalData(digests.listDigest, digests.aggregateDigest);
  const valid = new Set<number>();
  for (const a of approvals) {
    const verify = verifiers.get(a?.index);
    if (!verify || valid.has(a.index)) continue;
    if (
      !(a.signature instanceof Uint8Array) ||
      !(a.listDigest instanceof Uint8Array) ||
      !(a.aggregateDigest instanceof Uint8Array) ||
      !bytesEqual(a.listDigest, digests.listDigest) ||
      !bytesEqual(a.aggregateDigest, digests.aggregateDigest)
    ) {
      continue;
    }
    let ok = false;
    try {
      ok = verify(a.signature, data) === true;
    } catch {
      ok = false;
    }
    if (ok) valid.add(a.index);
  }
  if (valid.size < threshold) {
    notFinalized(
      `finalized list has ${valid.size} valid approvals, ${threshold} required`,
    );
  }
  return Array.from(valid).sort((x, y) => x - y);
}
