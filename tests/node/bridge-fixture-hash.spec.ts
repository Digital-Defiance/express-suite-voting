/**
 * tests/fixtures/bridge-vectors.json is the source of truth for the frozen
 * bridge vectors. ecies-lib and node-ecies-lib each keep a byte-identical copy
 * (tests/fixtures/voting-bridge-vectors.json) pinned to this same SHA-256, so
 * any edit to this file or to a copy fails a test.
 */
import { describe, expect, it } from '@jest/globals';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
const BRIDGE_VECTORS_SHA256 =
  'a40044b26ba295ca998bb3d9ce318e90e294e00b0a4cc9e30ec265d146f57347';
describe('bridge-vectors.json', () => {
  it('matches the SHA-256 pinned by the ecies-lib and node-ecies-lib copies', () => {
    const bytes = readFileSync(join(__dirname, '..', 'fixtures', 'bridge-vectors.json'));
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(BRIDGE_VECTORS_SHA256);
  });
});
