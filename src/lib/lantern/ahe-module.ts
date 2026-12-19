/**
 * The injected Lantern module (pq-crypto `./ahe`, 0.6.0 API).
 *
 * Voting declares no dependency on pq-crypto. The host passes the module it
 * loaded (the `./ahe` subpath of @digitaldefiance/express-suite-pq-crypto,
 * 0.6.x) to createLanternBallotSuite. This file mirrors only the functions
 * and shapes voting calls; the real objects carry more fields, which voting
 * treats as opaque.
 *
 * Functions are declared with method syntax on purpose: parameter types are
 * then checked bivariantly, so the real module, whose parameter types are
 * supersets of these, is assignable to LanternAheModule.
 *
 * pq-crypto 0.6.0 behavior voting relies on:
 * - only tallies built by aheTallyProvenBallots decrypt (raw tallies throw
 *   PROOF before any ledger charge), so every Lantern ballot carries a
 *   validity proof and is one ciphertext of two-slot counters;
 * - validateBallotRule(params, rule, maxBallots) rejects a contest whose
 *   largest counter could wrap (PLAINTEXT_RANGE) or whose ballot count is
 *   outside 1..params.maxWeight (WEIGHT_EXCEEDED);
 * - proven tallies carry their rule and contest, and aheCombineTallies
 *   refuses parts of another rule or contest (CONTEST_MISMATCH), repeated
 *   ballots or contexts (DUPLICATE_BALLOT), more than maxWeight ballots
 *   (WEIGHT_EXCEEDED) and counter bounds that sum past the modulus
 *   (PLAINTEXT_RANGE);
 * - the library does not check the contest identifier against ballot
 *   contexts: voting derives both from the signed manifest;
 * - every parser copies its input, so Node Buffers (also at an offset) are
 *   safe inputs.
 */

/** Parameter set (pq-crypto AheParams, the fields voting reads). */
export interface LanternParams {
  /** One-byte identifier written into every wire record. */
  readonly id: number;
  readonly name: string;
  /** LWE dimension. */
  readonly n: number;
  /** Plaintext slots per ciphertext (two per counter). */
  readonly slots: number;
  readonly slotModuli: readonly bigint[];
  /** Largest tally weight (number of ballots) that may be decrypted: W. */
  readonly maxWeight: number;
  /** Largest number of key contributors (trustees). */
  readonly maxParties: number;
  /** Full-weight decryptions one key may perform: Q. */
  readonly maxDecryptions: number;
  /** True only for toy parameters used by tests. */
  readonly insecureTestOnly: boolean;
}

/** Public key (pq-crypto AhePublicKey). */
export interface LanternPublicKey {
  readonly params: LanternParams;
  /** Domain-separated hash of the key; ciphertexts are bound to it. */
  readonly fingerprint: Uint8Array;
  /** Number of key contributors (1 for a single-party key). */
  readonly parties: number;
}

/** Secret key (pq-crypto AheSecretKey). Seed-only. */
export interface LanternSecretKey {
  readonly params: LanternParams;
  readonly seed: Uint8Array;
  readonly publicKeyFingerprint: Uint8Array;
}

/** Key pair returned by generateAheKeyPair. */
export interface LanternKeyPair {
  readonly publicKey: LanternPublicKey;
  readonly secretKey: LanternSecretKey;
}

/** Ciphertext (pq-crypto AheCiphertext). */
export interface LanternCiphertext {
  readonly params: LanternParams;
  readonly keyFingerprint: Uint8Array;
  readonly weight: number;
  /** n 64-bit words as 2n little-endian 32-bit limbs. */
  readonly u: Uint32Array;
  readonly v: Uint32Array;
}

/** Ballot validity rule (pq-crypto AheBallotRule). */
export interface LanternBallotRule {
  /** Counters on the ballot (at most slots / 2). */
  readonly counters: number;
  /** Each counter lies in [0, maxPerCounter]; at most 65534. */
  readonly maxPerCounter: number;
  readonly minSum: number;
  readonly maxSum: number;
}

/** A ballot with its validity proof (aheEncryptBallot). */
export interface LanternBallot {
  readonly ciphertext: LanternCiphertext;
  readonly proof: Uint8Array;
}

/** One entry of aheTallyProvenBallots. */
export interface LanternProvenBallotEntry {
  readonly ciphertext: LanternCiphertext;
  readonly proof: Uint8Array;
  /** The context the proof was made for. */
  readonly context: Uint8Array;
}

/**
 * Encrypted tally (pq-crypto AheTally). The real object is branded inside
 * pq-crypto, so it is process-local: it cannot be serialized and restored.
 */
export interface LanternTally {
  readonly publicKeyFingerprint: Uint8Array;
  readonly ciphertext: LanternCiphertext;
  /** Number of distinct ballots: the tally's weight, recomputed by pq-crypto. */
  readonly ballots: number;
  readonly proven: boolean;
  readonly rule?: LanternBallotRule;
  readonly contest?: Uint8Array;
}

/** One reservation on a decryption ledger (pq-crypto AheLedgerReservation). */
export interface LanternLedgerReservation {
  readonly keyId: Uint8Array;
  readonly units: number;
  readonly limit: number;
  readonly ciphertextDigest: Uint8Array;
}

/**
 * Durable decryption ledger (pq-crypto AheDecryptionLedger). reserve()
 * resolves true and records the charge iff it fits, durably and atomically;
 * resolves false only when the budget is spent; throws on storage failure.
 */
export interface LanternLedger {
  reserve(reservation: LanternLedgerReservation): Promise<boolean>;
}

/** A trustee's key share from the dealerless ceremony (pq-crypto AheKeyShare). */
export interface LanternKeyShare {
  readonly params: LanternParams;
  readonly parties: number;
  readonly threshold: number;
  readonly index: number;
  readonly publicKeyFingerprint: Uint8Array;
}

/** Combined share verification keys (pq-crypto AheVerificationKeys). */
export interface LanternVerificationKeys {
  readonly params: LanternParams;
  readonly parties: number;
  readonly threshold: number;
  readonly publicKeyFingerprint: Uint8Array;
}

/** A partial decryption (pq-crypto AhePartialDecryption). */
export interface LanternPartialDecryption {
  /** Trustee index, 1..parties. */
  readonly index: number;
  /** Bitmask of the participant set. */
  readonly participants: number;
  readonly ciphertextDigest: Uint8Array;
  readonly d: Uint32Array;
}

/** A partial decryption with its proof (pq-crypto AheVerifiablePartial). */
export interface LanternVerifiablePartial {
  readonly partial: LanternPartialDecryption;
  readonly proof: Uint8Array;
}

/** Result of combineVerifiedAhePartialDecryptions. */
export interface LanternVerifiedCombination {
  readonly slots?: bigint[];
  /** Trustees whose partial is missing or fails its proof. */
  readonly culprits: number[];
}

/** Options for parsers that accept insecure test parameters. */
export interface LanternParseOptions {
  readonly allowInsecureTestParams?: boolean;
}

/** The subset of pq-crypto `./ahe` voting calls. */
export interface LanternAheModule {
  generateAheKeyPair(
    params: LanternParams,
    opts?: { seed?: Uint8Array; allowInsecureTestParams?: boolean },
  ): LanternKeyPair;
  serializeAhePublicKey(pk: LanternPublicKey): Uint8Array;
  parseAhePublicKey(
    bytes: Uint8Array,
    opts?: LanternParseOptions,
  ): LanternPublicKey;
  validateBallotRule(
    params: LanternParams,
    rule: LanternBallotRule,
    maxBallots?: number,
  ): void;
  aheEncryptBallot(
    pk: LanternPublicKey,
    counters: readonly (bigint | number)[],
    rule: LanternBallotRule,
    context: Uint8Array,
  ): LanternBallot;
  aheVerifyBallot(
    pk: LanternPublicKey,
    ct: LanternCiphertext,
    proof: Uint8Array,
    rule: LanternBallotRule,
    context: Uint8Array,
  ): boolean;
  serializeAheCiphertext(ct: LanternCiphertext): Uint8Array;
  /** Parses a submitted ballot as a fresh weight-1 encryption. */
  parseAheBallot(
    bytes: Uint8Array,
    opts?: LanternParseOptions,
  ): LanternCiphertext;
  aheTallyProvenBallots(
    pk: LanternPublicKey,
    entries: readonly LanternProvenBallotEntry[],
    rule: LanternBallotRule,
    opts?: { contest?: Uint8Array },
  ): LanternTally;
  aheCombineTallies(
    pk: LanternPublicKey,
    tallies: readonly LanternTally[],
  ): LanternTally;
  aheDecryptTally(
    sk: LanternSecretKey,
    tally: LanternTally,
    ledger: LanternLedger,
  ): Promise<bigint[]>;
  decodeCounters(
    params: LanternParams,
    slots: readonly bigint[],
    count?: number,
  ): bigint[];
  ahePartialDecryptVerifiableTally(
    share: LanternKeyShare,
    tally: LanternTally,
    participants: readonly number[],
    vks: LanternVerificationKeys,
    ledger: LanternLedger,
  ): Promise<LanternVerifiablePartial>;
  combineVerifiedAhePartialDecryptions(
    pk: LanternPublicKey,
    vks: LanternVerificationKeys,
    ct: LanternCiphertext,
    participants: readonly number[],
    items: readonly LanternVerifiablePartial[],
  ): LanternVerifiedCombination;
  aheTallyCost(
    params: LanternParams,
    tally: { readonly ballots: number; readonly proven: boolean },
  ): number;
  aheKeyLedgerLimit(params: LanternParams): number;
  aheShareLedgerLimit(
    params: LanternParams,
    parties: number,
    threshold: number,
  ): number;
}

/** Every function name in LanternAheModule (for conformance checks). */
export const LANTERN_AHE_FUNCTIONS: readonly (keyof LanternAheModule)[] =
  Object.freeze([
    'generateAheKeyPair',
    'serializeAhePublicKey',
    'parseAhePublicKey',
    'validateBallotRule',
    'aheEncryptBallot',
    'aheVerifyBallot',
    'serializeAheCiphertext',
    'parseAheBallot',
    'aheTallyProvenBallots',
    'aheCombineTallies',
    'aheDecryptTally',
    'decodeCounters',
    'ahePartialDecryptVerifiableTally',
    'combineVerifiedAhePartialDecryptions',
    'aheTallyCost',
    'aheKeyLedgerLimit',
    'aheShareLedgerLimit',
  ]);

/**
 * Throws TypeError unless every function voting calls is present on the
 * injected module.
 */
export function assertLanternAheModule(
  ahe: unknown,
): asserts ahe is LanternAheModule {
  if (ahe === null || (typeof ahe !== 'object' && typeof ahe !== 'function')) {
    throw new TypeError('the Lantern module must be an object');
  }
  const missing = LANTERN_AHE_FUNCTIONS.filter(
    (name) => typeof (ahe as Record<string, unknown>)[name] !== 'function',
  );
  if (missing.length > 0) {
    throw new TypeError(
      `the Lantern module lacks ${missing.join(', ')} (pq-crypto ./ahe 0.6 expected)`,
    );
  }
}
