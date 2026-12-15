/** The security documentation must keep stating what is and is not post-quantum. */
import { describe, expect, it } from '@jest/globals';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(__dirname, '..', '..');
const read = (rel: string) => readFileSync(join(root, rel), 'utf8');

describe('derivation and security documentation', () => {
  const doc = read('docs/DERIVATION_AND_SECURITY.md');

  it('states that Paillier, threshold decryption, receipts and proofs are classical, not post-quantum', () => {
    expect(doc).toMatch(/classical, not post-quantum/i);
    for (const topic of ['Paillier', 'threshold decryption', 'receipts', 'proofs']) {
      expect(doc.toLowerCase()).toContain(topic.toLowerCase());
    }
  });

  it('documents the exact ECIES and PQ formulas and parameters', () => {
    for (const fragment of [
      'PaillierPrimeGen',
      'HKDF-SHA512',
      '64 zero bytes',
      'express-suite-voting/pq-paillier/v1',
      'HKDF-Extract',
      'HKDF-Expand',
      'SHA-512(label)',
      'u32',
      '1536',
      '3072',
      '256 bits',
    ]) {
      expect(doc).toContain(fragment);
    }
  });

  it('README points at the derivation document and repeats the classical statement', () => {
    const readme = read('README.md');
    expect(readme).toContain('DERIVATION_AND_SECURITY.md');
    expect(readme).toMatch(/classical, not post-quantum/i);
  });
});
