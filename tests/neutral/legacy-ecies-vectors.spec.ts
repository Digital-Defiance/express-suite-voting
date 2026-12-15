/**
 * Verifies the ECIES adapter against reference vectors produced by the
 * ORIGINAL pre-extraction code (ecies-lib v5.2.3 browser/async and
 * node-ecies-lib node/sync), stage by stage, for the sync and async wrappers,
 * including invalid-input rejection. Runs in Node and in the jsdom browser
 * project. The fixture comes from scripts/generate-legacy-ecies-vectors.ts and
 * must never be regenerated to make a test pass.
 */
import { describe, expect, it, beforeAll } from '@jest/globals';
import { sha256 } from '@noble/hashes/sha2';
import fixture from '../fixtures/legacy-ecies-vectors.json';
import {
  computeEcdhSharedPoint,
  deriveVotingKeysFromECDH,
  deriveVotingKeysFromECDHAsync,
  deriveVotingKeysFromEcies,
  deriveVotingKeysFromEciesAsync,
  hkdfSha512,
  hkdfSha512Async,
} from '../../src/ecies.js';
import {
  SecureDeterministicDRBG,
  generateDeterministicPrime,
} from '../../src/lib/paillier-keygen.js';
import { VotingService } from '../../src/lib/voting.service.js';
import { bitLength, bytesToHex, hexToBytes, hexOf } from './helpers.js';

type PubForm = 'uncompressed' | 'compressed' | 'raw64';
interface ValidVector {
  id: string;
  privateKey: string;
  privateKeyLength: number;
  publicKey: Record<PubForm, string>;
  inputForm: PubForm;
  sharedSecret: string;
  seed: string;
  p: string;
  pBitLength: number;
  q: string;
  qBitLength: number;
  n: string;
  nBitLength: number;
  lambda: string;
  mu: string;
  keyId: string;
  publicKeyBufferSha256: string;
  privateKeyBufferSha256: string;
  oldNodeNByPublicKeyForm: Record<PubForm, string>;
}
interface HkdfVector {
  id: string;
  ikm: string;
  salt: string | null;
  info: string;
  length: number;
  okm: string;
}
interface Outcome {
  threw: boolean;
  errorName?: string;
  message?: string;
  nHex?: string;
}
interface InvalidVector {
  id: string;
  kind: 'privateKey' | 'publicKey';
  privateKey: string;
  publicKey: string;
  oldNode: Outcome;
  oldBrowser: Outcome;
  note?: string;
}

const provenance = fixture.provenance;
const valid = fixture.valid as unknown as ValidVector[];
const hkdfVectors = fixture.hkdf as unknown as HkdfVector[];
const invalid = fixture.invalid as unknown as InvalidVector[];
const FORMS: PubForm[] = ['uncompressed', 'compressed', 'raw64'];

function outcomeOf(fn: () => { publicKey: { n: bigint } }): Outcome {
  try {
    return { threw: false, nHex: hexOf(fn().publicKey.n) };
  } catch (error) {
    const e = error as Error;
    return { threw: true, errorName: e.name, message: e.message };
  }
}
async function outcomeOfAsync(fn: () => Promise<{ publicKey: { n: bigint } }>): Promise<Outcome> {
  try {
    return { threw: false, nHex: hexOf((await fn()).publicKey.n) };
  } catch (error) {
    const e = error as Error;
    return { threw: true, errorName: e.name, message: e.message };
  }
}
/** Error matching rule: threw and errorName always; message only when old node and old browser agree on it. */
function expectMatches(actual: Outcome, old: Outcome, compareMessage: boolean): void {
  expect(actual.threw).toBe(old.threw);
  if (!old.threw) {
    expect(actual.nHex).toBe(old.nHex);
    return;
  }
  expect(actual.errorName).toBe(old.errorName);
  if (compareMessage) expect(actual.message).toBe(old.message);
}

describe('legacy ECIES vectors (original v5.2.3 code)', () => {
  it('pins the source commits, tag and generator', () => {
    expect(provenance.eciesLib.commit).toBe('4a264c1cf4dca858593d12c5e38b3b4ab7ac7562');
    expect(provenance.eciesLib.tag).toBe('v5.2.3');
    expect(provenance.nodeEciesLib.commit).toBe('30c25c9ff71d7ba2d7a6edb0f93cca46bff8b5ab');
    expect(provenance.generator).toBe(
      'packages/digitaldefiance-express-suite-voting/scripts/generate-legacy-ecies-vectors.ts',
    );
    expect(provenance.frozen).toBe('never regenerate to make a test pass');
  });

  it('contains exactly the frozen vector ids', () => {
    expect(valid.map((v) => v.id)).toEqual([
      'self-1', 'self-2', 'self-3', 'self-4', 'self-5', 'self-6', 'priv31-1', 'priv31-2', 'cross-1',
    ]);
    const hkdfIds: string[] = [];
    for (const salt of ['null', 'empty', 'zero-64', 'pattern-16', 'pattern-64', 'pattern-100']) {
      for (const info of ['PaillierPrimeGen', 'custom-info']) {
        for (const length of [32, 64, 100]) hkdfIds.push(`hkdf-${salt}-${info}-${length}`);
      }
    }
    expect(hkdfVectors.map((v) => v.id)).toEqual(hkdfIds);
    const invalidIds: string[] = [];
    for (const priv of ['empty', 'len-30', 'len-33', 'zero-32', 'curve-order', 'curve-order-plus-1', 'ff-32', 'zero-31']) {
      for (const form of ['uncompressed', 'compressed']) invalidIds.push(`priv-${priv}/pub-${form}`);
    }
    for (const pub of [
      'empty', 'len-32', 'len-34', 'len-63', 'len-66', 'prefix-05-65',
      'not-on-curve-65', 'not-on-curve-raw64', 'compressed-no-sqrt', 'prefix-05-33',
    ]) {
      invalidIds.push(`pub-${pub}`);
    }
    expect(invalid.map((v) => v.id)).toEqual(invalidIds);
  });

  it('covers 3071- and 3072-bit moduli, 31-byte private keys and every public-key input form', () => {
    // A 3071-bit n is the accepted ECIES behavior (owner decision): each such vector derives identically below.
    expect(valid.some((v) => v.nBitLength === 3071)).toBe(true);
    expect(valid.some((v) => v.nBitLength === 3072)).toBe(true);
    expect(valid.filter((v) => v.privateKeyLength === 31).map((v) => v.inputForm).sort()).toEqual([
      'compressed',
      'uncompressed',
    ]);
    expect(new Set(valid.map((v) => v.inputForm))).toEqual(new Set(FORMS));
  });

  describe.each(valid.map((v) => [v.id, v] as const))('%s', (_id, v) => {
    const priv = hexToBytes(v.privateKey);
    const pub = hexToBytes(v.publicKey[v.inputForm]);
    let syncKeys: ReturnType<typeof deriveVotingKeysFromECDH>;
    let asyncKeys: Awaited<ReturnType<typeof deriveVotingKeysFromECDHAsync>>;
    beforeAll(async () => {
      syncKeys = deriveVotingKeysFromECDH(priv, pub);
      asyncKeys = await deriveVotingKeysFromECDHAsync(priv, pub);
    });

    it('records the private key as passed and one n for every public-key form', () => {
      expect(priv).toHaveLength(v.privateKeyLength);
      for (const form of FORMS) expect(v.oldNodeNByPublicKeyForm[form]).toBe(v.n);
    });

    it.each(FORMS)('ECDH shared point from the %s public key', (form) => {
      const shared = computeEcdhSharedPoint(priv, hexToBytes(v.publicKey[form]));
      expect(bytesToHex(shared)).toBe(v.sharedSecret);
    });

    it('HKDF-SHA512 seed, sync and async', async () => {
      const shared = hexToBytes(v.sharedSecret);
      expect(bytesToHex(hkdfSha512(shared, null, 'PaillierPrimeGen', 64))).toBe(v.seed);
      expect(bytesToHex(await hkdfSha512Async(shared, null, 'PaillierPrimeGen', 64))).toBe(v.seed);
    });

    it('DRBG primes p then q', () => {
      const drbg = new SecureDeterministicDRBG(hexToBytes(v.seed));
      const p = generateDeterministicPrime(drbg, 1536, 256);
      const q = generateDeterministicPrime(drbg, 1536, 256);
      expect(hexOf(p)).toBe(v.p);
      expect(hexOf(q)).toBe(v.q);
      expect(bitLength(p)).toBe(v.pBitLength);
      expect(bitLength(q)).toBe(v.qBitLength);
    });

    it.each([
      ['sync', () => syncKeys],
      ['async', () => asyncKeys],
    ] as const)('%s derivation gives n, lambda, mu, g and the key ID', (_label, get) => {
      const { publicKey, privateKey } = get();
      expect(hexOf(publicKey.n)).toBe(v.n);
      expect(bitLength(publicKey.n)).toBe(v.nBitLength);
      expect(publicKey.g).toBe(publicKey.n + 1n);
      expect(hexOf(privateKey.lambda)).toBe(v.lambda);
      expect(hexOf(privateKey.mu)).toBe(v.mu);
      const padded = publicKey.n.toString(16).padStart(768, '0');
      expect(bytesToHex(sha256(new TextEncoder().encode(padded)))).toBe(v.keyId);
    });

    it('BCVK public and private buffers hash to the old serialization', async () => {
      const service = VotingService.getInstance();
      const pubBuf = await service.votingPublicKeyToBuffer(syncKeys.publicKey);
      const privBuf = await service.votingPrivateKeyToBuffer(syncKeys.privateKey);
      expect(bytesToHex(sha256(pubBuf))).toBe(v.publicKeyBufferSha256);
      expect(bytesToHex(sha256(privBuf))).toBe(v.privateKeyBufferSha256);
    });

    it('deriveVotingKeysFromEcies[Async] with a { value } holder give the same n', async () => {
      const fromHolder = deriveVotingKeysFromEcies({ privateKey: { value: priv }, publicKey: pub });
      const fromHolderAsync = await deriveVotingKeysFromEciesAsync({ privateKey: { value: priv }, publicKey: pub });
      expect(hexOf(fromHolder.publicKey.n)).toBe(v.n);
      expect(hexOf(fromHolderAsync.publicKey.n)).toBe(v.n);
    });
  });

  describe('HKDF vectors (old standalone hkdf, null/empty/explicit salts)', () => {
    it.each(hkdfVectors.map((v) => [v.id, v] as const))('%s', async (_id, v) => {
      const ikm = hexToBytes(v.ikm);
      const salt = v.salt === null ? null : hexToBytes(v.salt);
      expect(bytesToHex(hkdfSha512(ikm, salt, v.info, v.length))).toBe(v.okm);
      expect(bytesToHex(await hkdfSha512Async(ikm, salt, v.info, v.length))).toBe(v.okm);
    });
  });

  describe('invalid inputs', () => {
    it.each(invalid.map((v) => [v.id, v] as const))('%s', async (_id, v) => {
      const priv = hexToBytes(v.privateKey);
      const pub = hexToBytes(v.publicKey);
      const compareMessage = v.oldNode.message === v.oldBrowser.message;
      expect(compareMessage).toBe(v.note === undefined);
      expectMatches(outcomeOf(() => deriveVotingKeysFromECDH(priv, pub)), v.oldNode, compareMessage);
      expectMatches(await outcomeOfAsync(() => deriveVotingKeysFromECDHAsync(priv, pub)), v.oldBrowser, compareMessage);
    });
  });
});
