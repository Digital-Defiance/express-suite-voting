/**
 * Signed contest manifest (external review finding 4).
 *
 * The manifest fixes everything a ballot and a tally depend on: the
 * contest, the order of its choices, the ballot rule, the count limit, the
 * poll key, the revote policy and the eligibility policy. The authority
 * signs its canonical encoding; the manifest digest then goes into
 * receipts, bulletin-board entries, shard lists and ballot contexts.
 */
import { sha3_256 } from '@noble/hashes/sha3';
import { VotingMethod } from '../enumerations/voting-method.js';
import type { IPollKey } from '../suites/ballot-suite.js';
import type { BallotSuiteId } from '../suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import {
  concatBytes,
  lengthPrefixed,
  optionalBytes,
  signedBigint,
  u32be,
  u64be,
  utf8,
} from './bytes.js';
import {
  checkContestCountLimit,
  contestRuleFor,
  type ContestRule,
} from './count-limit.js';

/** What happens when a voter casts a second ballot. */
export type RevotePolicy = 'reject' | 'replace-latest';
/** Kind of contest. Absent means an ordinary candidate contest. */
export type ContestKind = 'measure' | 'recall';

export const REVOTE_POLICIES: readonly RevotePolicy[] = Object.freeze([
  'reject',
  'replace-latest',
]);
const CONTEST_KINDS: readonly ContestKind[] = ['measure', 'recall'];

/** Version 1 contest manifest. */
export interface ContestManifest {
  readonly version: 1;
  readonly electionId: Uint8Array;
  /** Contest id: the poll id bytes. */
  readonly contestId: Uint8Array;
  /** Choice names. Their order is binding (it is the counter order). */
  readonly choices: readonly string[];
  readonly method: VotingMethod;
  readonly rule: ContestRule;
  /** Largest number of ballots the contest may count. */
  readonly maxCountedBallots: number;
  readonly ballotSuite: BallotSuiteId;
  /** The ballot suite's fingerprint of the poll public key. */
  readonly publicKeyFingerprint: Uint8Array;
  readonly revotePolicy: RevotePolicy;
  readonly contestKind?: ContestKind;
  readonly jurisdictionRefs: readonly string[];
  /** Digest of the eligibility policy the host applies. */
  readonly eligibilityPolicyDigest?: Uint8Array;
  /** Checkpoint (for example a registry root) eligibility is checked against. */
  readonly eligibilityCheckpoint?: Uint8Array;
}

/** A manifest with the authority's signature over its canonical encoding. */
export interface SignedContestManifest {
  readonly manifest: ContestManifest;
  readonly signature: Uint8Array;
}

/** Anything that signs bytes (an IVotingAuthority does). */
export interface ManifestSigner {
  sign(data: Uint8Array): Uint8Array;
}

/** Anything that verifies signatures (an IVotingAuthority does). */
export interface ManifestVerifier {
  verify(signature: Uint8Array, data: Uint8Array): boolean;
}

const MANIFEST_LABEL = utf8('express-suite-voting/contest-manifest/v1');
const BALLOT_CONTEXT_LABEL = utf8('express-suite-voting/ballot-context/v1');

function malformed(message: string): BallotSuiteError {
  return new BallotSuiteError(
    BallotSuiteErrorType.ManifestMismatch,
    `malformed contest manifest: ${message}`,
  );
}

function assertBytes(name: string, v: unknown, optional = false): void {
  if (optional && v === undefined) return;
  if (!(v instanceof Uint8Array)) throw malformed(`${name} must be a Uint8Array`);
}

function assertManifestShape(m: ContestManifest): void {
  if (m === null || typeof m !== 'object') throw malformed('not an object');
  if (m.version !== 1) throw malformed('version must be 1');
  assertBytes('electionId', m.electionId);
  assertBytes('contestId', m.contestId);
  assertBytes('publicKeyFingerprint', m.publicKeyFingerprint);
  assertBytes('eligibilityPolicyDigest', m.eligibilityPolicyDigest, true);
  assertBytes('eligibilityCheckpoint', m.eligibilityCheckpoint, true);
  if (
    !Array.isArray(m.choices) ||
    m.choices.length < 2 ||
    !m.choices.every((c) => typeof c === 'string')
  ) {
    throw malformed('choices must be at least two strings');
  }
  if (!(Object.values(VotingMethod) as string[]).includes(m.method)) {
    throw malformed('unknown voting method');
  }
  const r = m.rule;
  if (
    r === null ||
    typeof r !== 'object' ||
    typeof r.perCounterCap !== 'bigint' ||
    typeof r.minSum !== 'bigint' ||
    typeof r.maxSum !== 'bigint'
  ) {
    throw malformed('rule must carry bigint perCounterCap, minSum and maxSum');
  }
  if (!Number.isSafeInteger(m.maxCountedBallots) || m.maxCountedBallots < 1) {
    throw malformed('maxCountedBallots must be a positive safe integer');
  }
  if (!Number.isInteger(m.ballotSuite) || m.ballotSuite < 0) {
    throw malformed('ballotSuite must be a suite id');
  }
  if (!REVOTE_POLICIES.includes(m.revotePolicy)) {
    throw malformed('revotePolicy must be reject or replace-latest');
  }
  if (m.contestKind !== undefined && !CONTEST_KINDS.includes(m.contestKind)) {
    throw malformed('contestKind must be measure or recall');
  }
  if (
    !Array.isArray(m.jurisdictionRefs) ||
    !m.jurisdictionRefs.every((j) => typeof j === 'string')
  ) {
    throw malformed('jurisdictionRefs must be strings');
  }
}

/**
 * Canonical encoding (all integers big-endian, every variable field
 * length-prefixed with a u32, optional fields as 0x00 or 0x01 || value):
 * label || u32 version || electionId || contestId || u32 choiceCount ||
 * choices || method || rule (sign byte || magnitude, three times) ||
 * u64 maxCountedBallots || u32 ballotSuite || publicKeyFingerprint ||
 * revotePolicy || contestKind? || u32 refCount || refs ||
 * eligibilityPolicyDigest? || eligibilityCheckpoint?
 */
export function encodeContestManifest(m: ContestManifest): Uint8Array {
  assertManifestShape(m);
  const parts: Uint8Array[] = [
    lengthPrefixed(MANIFEST_LABEL),
    u32be(m.version),
    lengthPrefixed(m.electionId),
    lengthPrefixed(m.contestId),
    u32be(m.choices.length),
    ...m.choices.map((c) => lengthPrefixed(utf8(c))),
    lengthPrefixed(utf8(m.method)),
    signedBigint(m.rule.perCounterCap),
    signedBigint(m.rule.minSum),
    signedBigint(m.rule.maxSum),
    u64be(m.maxCountedBallots),
    u32be(m.ballotSuite),
    lengthPrefixed(m.publicKeyFingerprint),
    lengthPrefixed(utf8(m.revotePolicy)),
    optionalBytes(m.contestKind === undefined ? undefined : utf8(m.contestKind)),
    u32be(m.jurisdictionRefs.length),
    ...m.jurisdictionRefs.map((j) => lengthPrefixed(utf8(j))),
    optionalBytes(m.eligibilityPolicyDigest),
    optionalBytes(m.eligibilityCheckpoint),
  ];
  return concatBytes(parts);
}

/** SHA3-256 of the canonical encoding. */
export function contestManifestDigest(m: ContestManifest): Uint8Array {
  return sha3_256(encodeContestManifest(m));
}

/** Signs the canonical encoding of the manifest. */
export function signContestManifest(
  authority: ManifestSigner,
  manifest: ContestManifest,
): SignedContestManifest {
  const signature = authority.sign(encodeContestManifest(manifest));
  return Object.freeze({ manifest, signature: new Uint8Array(signature) });
}

/** True when the signature over the canonical encoding verifies. */
export function verifyContestManifest(
  authority: ManifestVerifier,
  signed: SignedContestManifest,
): boolean {
  try {
    if (!(signed?.signature instanceof Uint8Array)) return false;
    return authority.verify(signed.signature, encodeContestManifest(signed.manifest));
  } catch {
    return false;
  }
}

/** Inputs to {@link createContest}. */
export interface CreateContestInput {
  readonly electionId: Uint8Array;
  /** The poll id bytes. */
  readonly contestId: Uint8Array;
  readonly choices: readonly string[];
  readonly method: VotingMethod;
  readonly maxCountedBallots: number;
  /** The poll key; its suite supplies the ballot suite and key fingerprint. */
  readonly pollKey: IPollKey<unknown>;
  /**
   * Plaintext modulus and optional suite ballot bound for the count limit
   * (Paillier: { modulus: publicKey.n }; Lantern: COUNTER_MODULUS or
   * SLOT_MODULUS and params.maxWeight).
   */
  readonly countLimit: { readonly modulus: bigint; readonly maxWeight?: bigint };
  /** Defaults to contestRuleFor(method, choices.length, { maxScore, maxWeight }). */
  readonly rule?: ContestRule;
  /** Highest score (Score, STAR). Default 10. */
  readonly maxScore?: bigint;
  /** Largest ballot weight (Weighted, Quadratic). */
  readonly maxWeight?: bigint;
  /** Default 'reject'. */
  readonly revotePolicy?: RevotePolicy;
  readonly contestKind?: ContestKind;
  /** Default []. */
  readonly jurisdictionRefs?: readonly string[];
  readonly eligibilityPolicyDigest?: Uint8Array;
  readonly eligibilityCheckpoint?: Uint8Array;
}

/**
 * Builds a version 1 manifest and checks the count limit
 * (BallotSuiteError CountLimitExceeded). The result is frozen and holds
 * copies of every byte field.
 */
export function createContest(input: CreateContestInput): ContestManifest {
  const rule =
    input.rule ??
    contestRuleFor(input.method, input.choices.length, {
      maxScore: input.maxScore,
      maxWeight: input.maxWeight,
    });
  checkContestCountLimit({
    maxCountedBallots: input.maxCountedBallots,
    perCounterCap: rule.perCounterCap,
    maxSum: rule.maxSum,
    modulus: input.countLimit.modulus,
    maxWeight: input.countLimit.maxWeight,
  });
  const { suite, publicKey } = input.pollKey;
  const copy = (b: Uint8Array | undefined) =>
    b === undefined ? undefined : new Uint8Array(b);
  const manifest: ContestManifest = {
    version: 1,
    electionId: new Uint8Array(input.electionId),
    contestId: new Uint8Array(input.contestId),
    choices: Object.freeze([...input.choices]),
    method: input.method,
    rule: Object.freeze({ ...rule }),
    maxCountedBallots: input.maxCountedBallots,
    ballotSuite: suite.id,
    publicKeyFingerprint: suite.publicKeyFingerprint(publicKey),
    revotePolicy: input.revotePolicy ?? 'reject',
    ...(input.contestKind === undefined ? {} : { contestKind: input.contestKind }),
    jurisdictionRefs: Object.freeze([...(input.jurisdictionRefs ?? [])]),
    ...(input.eligibilityPolicyDigest === undefined
      ? {}
      : { eligibilityPolicyDigest: copy(input.eligibilityPolicyDigest) }),
    ...(input.eligibilityCheckpoint === undefined
      ? {}
      : { eligibilityCheckpoint: copy(input.eligibilityCheckpoint) }),
  };
  assertManifestShape(manifest);
  return Object.freeze(manifest);
}

/**
 * The ballot context a proven ballot must be bound to:
 * SHA3-256(label || manifestDigest || nullifier). Both inputs come from the
 * authenticated manifest and the verified eligibility result; context bytes
 * supplied by the voter are never used.
 */
export function expectedBallotContext(
  manifestDigest: Uint8Array,
  nullifier: Uint8Array,
): Uint8Array {
  if (!(manifestDigest instanceof Uint8Array) || manifestDigest.length !== 32) {
    throw new TypeError('expectedBallotContext: manifestDigest must be 32 bytes');
  }
  if (!(nullifier instanceof Uint8Array) || nullifier.length === 0) {
    throw new TypeError('expectedBallotContext: nullifier must be non-empty bytes');
  }
  return sha3_256(concatBytes([BALLOT_CONTEXT_LABEL, manifestDigest, nullifier]));
}
