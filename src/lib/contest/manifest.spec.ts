import { generateRandomKeysSync } from 'paillier-bigint';
import { VotingMethod } from '../enumerations/voting-method.js';
import { BallotSuiteId } from '../suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from '../suites/errors.js';
import {
  paillierKeyFingerprint,
  paillierPollKey,
} from '../suites/paillier-suite.js';
import { TestMember } from '../testing/test-member.js';
import {
  contestManifestDigest,
  createContest,
  encodeContestManifest,
  expectedBallotContext,
  signContestManifest,
  verifyContestManifest,
  type ContestManifest,
} from './manifest.js';

const hex = (b: Uint8Array) =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

describe('contest manifest', () => {
  const keys = generateRandomKeysSync(256);
  const otherKeys = generateRandomKeysSync(256);
  const authority = new TestMember('Authority');
  const other = new TestMember('Other');
  let manifest: ContestManifest;

  beforeEach(() => {
    manifest = createContest({
      electionId: new TextEncoder().encode('general-2026'),
      contestId: Uint8Array.of(9, 9, 9),
      choices: ['Yes', 'No'],
      method: VotingMethod.YesNo,
      maxCountedBallots: 10_000,
      pollKey: paillierPollKey(keys.publicKey),
      countLimit: { modulus: keys.publicKey.n },
      revotePolicy: 'replace-latest',
      contestKind: 'measure',
      jurisdictionRefs: ['county:king', 'city:seattle'],
      eligibilityPolicyDigest: new Uint8Array(32).fill(7),
      eligibilityCheckpoint: Uint8Array.of(1, 2, 3),
    });
  });

  it('fills the suite, key fingerprint, rule and version', () => {
    expect(manifest.version).toBe(1);
    expect(manifest.ballotSuite).toBe(BallotSuiteId.Paillier);
    expect(hex(manifest.publicKeyFingerprint)).toBe(
      hex(paillierKeyFingerprint(keys.publicKey)),
    );
    expect(manifest.rule).toEqual({ perCounterCap: 1n, minSum: 1n, maxSum: 1n });
    expect(Object.isFrozen(manifest)).toBe(true);
  });

  it('defaults revotePolicy to reject and refs to none', () => {
    const m = createContest({
      electionId: Uint8Array.of(1),
      contestId: Uint8Array.of(2),
      choices: ['A', 'B'],
      method: VotingMethod.Plurality,
      maxCountedBallots: 5,
      pollKey: paillierPollKey(keys.publicKey),
      countLimit: { modulus: keys.publicKey.n },
    });
    expect(m.revotePolicy).toBe('reject');
    expect(m.jurisdictionRefs).toEqual([]);
    expect(m.contestKind).toBeUndefined();
  });

  it('encodes canonically and deterministically', () => {
    const copy: ContestManifest = { ...manifest, choices: [...manifest.choices] };
    expect(hex(encodeContestManifest(copy))).toBe(
      hex(encodeContestManifest(manifest)),
    );
    expect(contestManifestDigest(manifest)).toHaveLength(32);
  });

  it('has a different digest when any bound field changes', () => {
    const base = hex(contestManifestDigest(manifest));
    const variants: Partial<ContestManifest>[] = [
      { electionId: Uint8Array.of(0) },
      { contestId: Uint8Array.of(9, 9, 8) },
      { choices: ['No', 'Yes'] },
      { method: VotingMethod.Plurality },
      { rule: { perCounterCap: 1n, minSum: 0n, maxSum: 1n } },
      { maxCountedBallots: 10_001 },
      { ballotSuite: BallotSuiteId.LanternU4608 },
      { publicKeyFingerprint: paillierKeyFingerprint(otherKeys.publicKey) },
      { revotePolicy: 'reject' },
      { contestKind: 'recall' },
      { contestKind: undefined },
      { jurisdictionRefs: ['county:king'] },
      { eligibilityPolicyDigest: undefined },
      { eligibilityCheckpoint: Uint8Array.of(1, 2, 4) },
    ];
    const digests = variants.map((v) =>
      hex(contestManifestDigest({ ...manifest, ...v })),
    );
    for (const d of digests) expect(d).not.toBe(base);
    expect(new Set(digests).size).toBe(digests.length);
  });

  it('does not confuse adjacent choice strings', () => {
    const a = { ...manifest, choices: ['ab', 'c'] };
    const b = { ...manifest, choices: ['a', 'bc'] };
    expect(hex(contestManifestDigest(a))).not.toBe(hex(contestManifestDigest(b)));
  });

  it('signs and verifies under the authority', () => {
    const signed = signContestManifest(authority, manifest);
    expect(verifyContestManifest(authority, signed)).toBe(true);
    expect(verifyContestManifest(other, signed)).toBe(false);
  });

  it('fails verification after tampering', () => {
    const signed = signContestManifest(authority, manifest);
    expect(
      verifyContestManifest(authority, {
        ...signed,
        manifest: { ...manifest, choices: ['No', 'Yes'] },
      }),
    ).toBe(false);
    expect(
      verifyContestManifest(authority, {
        ...signed,
        manifest: { ...manifest, maxCountedBallots: 20_000 },
      }),
    ).toBe(false);
    const sig = new Uint8Array(signed.signature);
    sig[0] ^= 1;
    expect(verifyContestManifest(authority, { ...signed, signature: sig })).toBe(
      false,
    );
    expect(
      verifyContestManifest(authority, {
        ...signed,
        manifest: { ...manifest, version: 2 } as unknown as ContestManifest,
      }),
    ).toBe(false);
  });

  it('rejects a malformed manifest when encoding', () => {
    expect(() =>
      encodeContestManifest({
        ...manifest,
        revotePolicy: 'sometimes',
      } as unknown as ContestManifest),
    ).toThrow(BallotSuiteError);
    try {
      encodeContestManifest({ ...manifest, choices: ['only'] });
    } catch (e) {
      expect((e as BallotSuiteError).type).toBe(
        BallotSuiteErrorType.ManifestMismatch,
      );
    }
  });

  it('derives the ballot context from the manifest digest and nullifier', () => {
    const digest = contestManifestDigest(manifest);
    const n1 = new Uint8Array(32).fill(1);
    const n2 = new Uint8Array(32).fill(2);
    const c1 = expectedBallotContext(digest, n1);
    expect(c1).toHaveLength(32);
    expect(hex(expectedBallotContext(digest, n1))).toBe(hex(c1));
    expect(hex(expectedBallotContext(digest, n2))).not.toBe(hex(c1));
    expect(() => expectedBallotContext(Uint8Array.of(1), n1)).toThrow(TypeError);
    expect(() => expectedBallotContext(digest, new Uint8Array(0))).toThrow(
      TypeError,
    );
  });
});
