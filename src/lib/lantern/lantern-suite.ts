/**
 * Lantern ballot suite (suite 2, experimental).
 *
 * Lantern is pq-crypto's unstructured-LWE additively homomorphic
 * encryption. It reaches voting by injection: the host passes the module
 * it loaded from pq-crypto's `./ahe` subpath; voting itself never imports
 * pq-crypto.
 *
 * Lantern is post-quantum only for the encryption. It is experimental and
 * not independently reviewed, so the suite refuses every poll marked as a
 * real election (SuiteRefusesRealElection). Receipts, manifest signatures
 * and approvals use whatever the host's authority signs with.
 *
 * Every ballot is one ciphertext with a validity proof bound to
 * expectedBallotContext(manifestDigest, voterKey), so a Lantern poll needs
 * a signed contest manifest (which also carries the count limit), and the
 * poll verifies the proof when the ballot is cast.
 */
import { sha3_256 } from '@noble/hashes/sha3';
import type { VotingMethod } from '../enumerations/voting-method.js';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import type {
  BallotEncodingPlan,
  IBallotSuite,
  IPollKey,
  PollSuiteCheck,
  TallyBinding,
} from '../suites/ballot-suite.js';
import { BallotSuiteId } from '../suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import { bytesEqual, toHex } from '../contest/bytes.js';
import { COUNTER_MODULUS } from '../contest/count-limit.js';
import { expectedBallotContext } from '../contest/manifest.js';
import {
  assertLanternAheModule,
  type LanternAheModule,
  type LanternCiphertext,
  type LanternParams,
  type LanternPublicKey,
  type LanternSecretKey,
  type LanternTally,
} from './ahe-module.js';
import {
  asLanternPlan,
  lanternSupportsMethod,
  planLanternEncoding,
  type LanternEncodingPlan,
} from './encoding-plan.js';
import { withAheErrors } from './lantern-errors.js';

/** Options for {@link createLanternBallotSuite}. */
export interface LanternSuiteOptions {
  /**
   * The parameter set: the module's own constant (AHE_PARAMS_U4608, or
   * AHE_PARAMS_TOY from `./ahe/testing` in tests). Ballots are matched to
   * it by identity, so pass the module's object, not a copy.
   */
  readonly params: LanternParams;
  /** Required for toy parameters. Never set it outside tests. */
  readonly allowInsecureTestParams?: boolean;
}

/** The Lantern ballot suite. */
export interface LanternBallotSuite
  extends IBallotSuite<LanternPublicKey, LanternCiphertext, LanternTally> {
  readonly id: BallotSuiteId.LanternU4608;
  readonly experimental: true;
  readonly bindsBallotContext: true;
  /** The injected pq-crypto `./ahe` module. */
  readonly ahe: LanternAheModule;
  readonly params: LanternParams;
  readonly allowInsecureTestParams: boolean;
  planEncoding(check: PollSuiteCheck): LanternEncodingPlan;
  ballotDigests(
    publicKey: LanternPublicKey,
    plan: BallotEncodingPlan,
    record: EncryptedVote,
  ): readonly string[];
  aggregate(
    publicKey: LanternPublicKey,
    plan: BallotEncodingPlan,
    ballots: readonly EncryptedVote[],
    binding?: TallyBinding,
  ): LanternTally;
  combineTallies(
    publicKey: LanternPublicKey,
    tallies: readonly LanternTally[],
  ): LanternTally;
}

/** Per-poll Lantern key pair: the poll key and the secret the tallier keeps. */
export interface LanternPollKeys {
  readonly pollKey: IPollKey<LanternPublicKey>;
  readonly publicKey: LanternPublicKey;
  readonly secretKey: LanternSecretKey;
}

function malformed(message: string): BallotSuiteError {
  return new BallotSuiteError(BallotSuiteErrorType.MalformedBallot, message);
}

const AS_MALFORMED = Object.freeze({
  PLAINTEXT_RANGE: BallotSuiteErrorType.MalformedBallot,
  BAD_PARAMS: BallotSuiteErrorType.MalformedBallot,
});

const AS_COUNT_LIMIT = Object.freeze({
  PLAINTEXT_RANGE: BallotSuiteErrorType.CountLimitExceeded,
  WEIGHT_EXCEEDED: BallotSuiteErrorType.CountLimitExceeded,
  BAD_PARAMS: BallotSuiteErrorType.CountLimitExceeded,
});

/** Little-endian bytes of 32-bit limbs (pq-crypto's wire order). */
function limbBytes(limbs: Uint32Array): Uint8Array {
  const out = new Uint8Array(limbs.length * 4);
  const view = new DataView(out.buffer);
  for (let i = 0; i < limbs.length; i++) view.setUint32(i * 4, limbs[i], true);
  return out;
}

/**
 * Creates the Lantern ballot suite over an injected pq-crypto `./ahe`
 * module. Throws TypeError when the module lacks a function voting calls,
 * and Error for toy parameters without allowInsecureTestParams or for a
 * production parameter set other than Lantern-U4608.
 */
export function createLanternBallotSuite(
  ahe: LanternAheModule,
  options: LanternSuiteOptions,
): LanternBallotSuite {
  assertLanternAheModule(ahe);
  const params = options?.params;
  if (!params || typeof params.slots !== 'number') {
    throw new TypeError('createLanternBallotSuite needs a Lantern parameter set');
  }
  const allowInsecure = options.allowInsecureTestParams === true;
  if (params.insecureTestOnly && !allowInsecure) {
    throw new Error(
      `${params.name} is for tests only; pass allowInsecureTestParams to use it`,
    );
  }
  if (!params.insecureTestOnly && params.id !== 0x01) {
    throw new Error(
      `ballot suite ${BallotSuiteId.LanternU4608} is Lantern-U4608; got ${params.name}`,
    );
  }
  const parseOpts = Object.freeze({ allowInsecureTestParams: allowInsecure });

  function checkKey(publicKey: LanternPublicKey): void {
    if (publicKey?.params !== params) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'the public key uses another Lantern parameter set',
      );
    }
  }

  function plan(check: PollSuiteCheck): LanternEncodingPlan {
    if (check.rule === undefined || check.maxCountedBallots === undefined) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.ManifestMismatch,
        'Lantern polls need a signed contest manifest (ballot rule and count limit)',
      );
    }
    return planLanternEncoding(params, {
      method: check.method,
      choiceCount: check.choiceCount,
      rule: check.rule,
      maxCountedBallots: check.maxCountedBallots,
    });
  }

  function parseRecord(
    publicKey: LanternPublicKey,
    p: LanternEncodingPlan,
    record: EncryptedVote,
  ): { ciphertext: LanternCiphertext; proof: Uint8Array } {
    checkKey(publicKey);
    if (record === null || typeof record !== 'object') {
      throw malformed('ballot record must be an object');
    }
    if (record.ballotSuite !== BallotSuiteId.LanternU4608) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.WrongSuite,
        `expected ballot suite ${BallotSuiteId.LanternU4608}, got ${String(record.ballotSuite)}`,
      );
    }
    const cts = record.ciphertexts;
    if (!Array.isArray(cts) || cts.length !== p.ciphertextsPerBallot) {
      throw malformed(`a Lantern ballot has exactly ${p.ciphertextsPerBallot} ciphertext`);
    }
    const bytes: unknown = cts[0];
    if (!(bytes instanceof Uint8Array)) throw malformed('ciphertext must be bytes');
    const proof: unknown = record.proof;
    if (!(proof instanceof Uint8Array) || proof.length === 0) {
      throw malformed('a Lantern ballot needs its validity proof');
    }
    const ciphertext = withAheErrors(
      () => ahe.parseAheBallot(bytes, parseOpts),
      { KEY_MISMATCH: BallotSuiteErrorType.MalformedBallot },
    );
    if (ciphertext.params !== params) {
      throw malformed('ballot uses another Lantern parameter set');
    }
    if (!bytesEqual(ciphertext.keyFingerprint, publicKey.fingerprint)) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.KeyMismatch,
        'ballot is encrypted under another poll key',
      );
    }
    return { ciphertext, proof: new Uint8Array(proof) };
  }

  const suite: LanternBallotSuite = {
    id: BallotSuiteId.LanternU4608,
    name: params.name,
    experimental: true,
    bindsBallotContext: true,
    ahe,
    params,
    allowInsecureTestParams: allowInsecure,
    supportsMethod: (method: VotingMethod) => lanternSupportsMethod(method),
    publicKeyFingerprint(publicKey: LanternPublicKey): Uint8Array {
      checkKey(publicKey);
      return new Uint8Array(publicKey.fingerprint);
    },
    assertPollAllowed(check: PollSuiteCheck): void {
      // First, before any other rule: Lantern is not for binding elections.
      if (check.realElection === true) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.SuiteRefusesRealElection,
          'Lantern is experimental and not reviewed; it refuses polls marked as real elections',
        );
      }
      if (!lanternSupportsMethod(check.method)) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.MethodNotSupported,
          `Lantern does not tally ${String(check.method)}; use the Paillier suite`,
        );
      }
      const p = plan(check);
      // pq-crypto's own contest check, in addition to voting's.
      withAheErrors(
        () => ahe.validateBallotRule(params, p.rule, p.maxCountedBallots),
        AS_COUNT_LIMIT,
      );
    },
    planEncoding: plan,
    encrypt(
      publicKey: LanternPublicKey,
      p: BallotEncodingPlan,
      counters: readonly bigint[],
      context?: Uint8Array,
    ): EncryptedVote {
      checkKey(publicKey);
      const lp = asLanternPlan(p);
      if (!(context instanceof Uint8Array) || context.length === 0) {
        throw malformed(
          'a Lantern ballot needs its context: expectedBallotContext(manifestDigest, voterKey)',
        );
      }
      if (!Array.isArray(counters) || counters.length !== lp.choiceCount) {
        throw malformed('one counter per choice is required');
      }
      const ballot = withAheErrors(
        () => ahe.aheEncryptBallot(publicKey, counters, lp.rule, context),
        AS_MALFORMED,
      );
      return {
        ballotSuite: BallotSuiteId.LanternU4608,
        ciphertexts: [ahe.serializeAheCiphertext(ballot.ciphertext)],
        proof: new Uint8Array(ballot.proof),
      };
    },
    parseBallot(
      publicKey: LanternPublicKey,
      p: BallotEncodingPlan,
      record: EncryptedVote,
    ): LanternCiphertext[] {
      return [parseRecord(publicKey, asLanternPlan(p), record).ciphertext];
    },
    verifyBallot(
      publicKey: LanternPublicKey,
      p: BallotEncodingPlan,
      record: EncryptedVote,
      context?: Uint8Array,
    ): boolean {
      try {
        if (!(context instanceof Uint8Array)) return false;
        const lp = asLanternPlan(p);
        const { ciphertext, proof } = parseRecord(publicKey, lp, record);
        return ahe.aheVerifyBallot(publicKey, ciphertext, proof, lp.rule, context) === true;
      } catch {
        return false;
      }
    },
    ballotDigests(
      publicKey: LanternPublicKey,
      p: BallotEncodingPlan,
      record: EncryptedVote,
    ): readonly string[] {
      // Same identity pq-crypto's tallies use: the ciphertext's u component,
      // so a copy with a relabelled weight or v is still a repeat.
      const { ciphertext } = parseRecord(publicKey, asLanternPlan(p), record);
      return [toHex(sha3_256(limbBytes(ciphertext.u)))];
    },
    aggregate(
      publicKey: LanternPublicKey,
      p: BallotEncodingPlan,
      ballots: readonly EncryptedVote[],
      binding?: TallyBinding,
    ): LanternTally {
      const lp = asLanternPlan(p);
      if (
        !(binding?.manifestDigest instanceof Uint8Array) ||
        !Array.isArray(binding.voterKeys) ||
        binding.voterKeys.length !== ballots.length
      ) {
        throw new BallotSuiteError(
          BallotSuiteErrorType.ManifestMismatch,
          'a Lantern tally needs the manifest digest and one voter key per ballot',
        );
      }
      if (ballots.length === 0) throw malformed('a Lantern tally needs at least one ballot');
      const contest = new Uint8Array(binding.manifestDigest);
      const entries = ballots.map((record, i) => {
        const { ciphertext, proof } = parseRecord(publicKey, lp, record);
        return {
          ciphertext,
          proof,
          context: expectedBallotContext(contest, binding.voterKeys[i]),
        };
      });
      return withAheErrors(() =>
        ahe.aheTallyProvenBallots(publicKey, entries, lp.rule, { contest }),
      );
    },
    combineTallies(
      publicKey: LanternPublicKey,
      tallies: readonly LanternTally[],
    ): LanternTally {
      checkKey(publicKey);
      if (!Array.isArray(tallies) || tallies.length === 0) {
        throw malformed('no tallies to combine');
      }
      return withAheErrors(() => ahe.aheCombineTallies(publicKey, tallies));
    },
  };
  return Object.freeze(suite);
}

/**
 * The count-limit input of createContest for a Lantern contest: counters
 * modulo 2^32 - 1 and at most params.maxWeight ballots.
 */
export function lanternCountLimit(suite: LanternBallotSuite): {
  readonly modulus: bigint;
  readonly maxWeight: bigint;
} {
  return Object.freeze({
    modulus: COUNTER_MODULUS,
    maxWeight: BigInt(suite.params.maxWeight),
  });
}

/**
 * Generates a random single-party Lantern key for one poll (never derived
 * from a recovery phrase or a member key). The poll and its voters get
 * `pollKey`; only the tallier keeps `secretKey`, and its dispose() zeroes
 * the secret seed. Threshold keys come from the trustees' dealerless
 * pq-crypto ceremony instead (see LanternThresholdTally).
 */
export function generateLanternPollKeys(suite: LanternBallotSuite): LanternPollKeys {
  const { publicKey, secretKey } = withAheErrors(() =>
    suite.ahe.generateAheKeyPair(suite.params, {
      allowInsecureTestParams: suite.allowInsecureTestParams,
    }),
  );
  return Object.freeze({
    pollKey: Object.freeze({ suite, publicKey }),
    publicKey,
    secretKey,
  });
}

/** Wraps a Lantern public key (for example a threshold key) as a poll key. */
export function lanternPollKey(
  suite: LanternBallotSuite,
  publicKey: LanternPublicKey,
): IPollKey<LanternPublicKey> {
  if (publicKey?.params !== suite.params) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.KeyMismatch,
      'the public key uses another Lantern parameter set',
    );
  }
  return Object.freeze({ suite, publicKey });
}
