/**
 * Frozen post-quantum derivation vectors (tests/fixtures/pq-vectors.json).
 * The fixture was generated once and must never be regenerated to make a test
 * pass. Intermediate values are cross-checked with node:crypto.
 */
import { describe, expect, it } from '@jest/globals';
import { createHash, createHmac, hkdfSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { deriveVotingKeysFromPq, encodePqContext, PQ_VOTING_LABEL } from '../../src/pq.js';
import { SecureDeterministicDRBG, generateDeterministicPrime } from '../../src/lib/paillier-keygen.js';
import { bigFromHex, bitLength, bytesToHex, hexToBytes, hexOf, refGcd } from '../neutral/helpers.js';
import { makeTestWallet } from '../neutral/pq-test-wallet.js';

interface PqVector {
  name: string;
  context: { network: string; accountIndex: number; credentialId: string; generation: number };
  encodedContextHex: string;
  secretHex: string;
  prkHex: string;
  okmHex: string;
  pHex: string;
  qHex: string;
  nHex: string;
  lambdaHex: string;
  muHex: string;
  keyIdHex: string;
}

const fixture = JSON.parse(
  readFileSync(join(__dirname, '..', 'fixtures', 'pq-vectors.json'), 'utf8'),
) as { label: string; walletSeedHex: string; vectors: PqVector[] };

describe('pq-vectors.json', () => {
  it('uses the v1 label', () => {
    expect(fixture.label).toBe(PQ_VOTING_LABEL);
    expect(fixture.vectors.map((v) => v.name)).toEqual(['base', 'other-account']);
  });

  describe.each(fixture.vectors.map((v) => [v.name, v] as const))('%s', (_name, v) => {
    const wallet = makeTestWallet(fixture.walletSeedHex);

    it('encodes the context and derives secret, PRK and OKM as recorded', async () => {
      const enc = encodePqContext(v.context);
      expect(bytesToHex(enc)).toBe(v.encodedContextHex);
      const secret = await wallet.deriveSecret(PQ_VOTING_LABEL, enc, 32);
      expect(bytesToHex(secret)).toBe(v.secretHex);
      const label = Buffer.from(PQ_VOTING_LABEL);
      const salt = createHash('sha512').update(label).digest();
      expect(createHmac('sha512', salt).update(secret).digest('hex')).toBe(v.prkHex);
      const okm = Buffer.from(hkdfSync('sha512', secret, salt, Buffer.concat([label, enc]), 64));
      expect(okm.toString('hex')).toBe(v.okmHex);
    });

    it('draws p then q from the OKM and rejects pairs without a full 3072-bit modulus', () => {
      const drbg = new SecureDeterministicDRBG(hexToBytes(v.okmHex));
      let p = 0n;
      let q = 0n;
      for (;;) {
        p = generateDeterministicPrime(drbg, 1536, 256);
        q = generateDeterministicPrime(drbg, 1536, 256);
        if ((p * q) >> 3071n === 1n) break;
      }
      expect(hexOf(p)).toBe(v.pHex);
      expect(hexOf(q)).toBe(v.qHex);
      expect(bitLength(p)).toBe(1536);
      expect(bitLength(q)).toBe(1536);
    });

    it('derives exactly the recorded keys', async () => {
      const keys = await deriveVotingKeysFromPq(wallet, v.context);
      const p = bigFromHex(v.pHex);
      const q = bigFromHex(v.qHex);
      expect(hexOf(keys.publicKey.n)).toBe(v.nHex);
      expect(keys.publicKey.n).toBe(p * q);
      expect(bitLength(keys.publicKey.n)).toBe(3072);
      expect(hexOf(keys.privateKey.lambda)).toBe(v.lambdaHex);
      expect(keys.privateKey.lambda).toBe(((p - 1n) * (q - 1n)) / refGcd(p - 1n, q - 1n));
      expect(hexOf(keys.privateKey.mu)).toBe(v.muHex);
      const keyId = createHash('sha256').update(v.nHex.padStart(768, '0')).digest('hex');
      expect(keyId).toBe(v.keyIdHex);
      expect(keys.privateKey.decrypt(keys.publicKey.encrypt(42n))).toBe(42n);
    });
  });

  it('records different moduli with no shared prime', () => {
    const [a, b] = fixture.vectors;
    expect(a.nHex).not.toBe(b.nHex);
    expect(refGcd(bigFromHex(a.nHex), bigFromHex(b.nHex))).toBe(1n);
  });
});
