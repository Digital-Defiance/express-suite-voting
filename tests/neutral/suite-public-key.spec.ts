/** `encodePaillierSuitePublicKey` from `/ecies` and `/pq` reuses the VotingService key format. */
import { describe, expect, it } from '@jest/globals';
import { PublicKey } from 'paillier-bigint';
import { encodePaillierSuitePublicKey as fromEcies } from '../../src/ecies.js';
import { encodePaillierSuitePublicKey as fromPq } from '../../src/pq.js';
import { VotingService } from '../../src/lib/voting.service.js';

// A fixed odd modulus is enough: the encoding only reads n.
const n = (1n << 255n) + 297n;
const publicKey = new PublicKey(n, n + 1n);

describe('encodePaillierSuitePublicKey', () => {
  it('is the same function from /ecies and /pq', () => {
    expect(fromPq).toBe(fromEcies);
  });

  it('matches VotingService.votingPublicKeyToBuffer byte for byte', async () => {
    const expected = await VotingService.getInstance().votingPublicKeyToBuffer(publicKey);
    const actual = await fromEcies(publicKey);
    expect(actual).toBeInstanceOf(Uint8Array);
    expect(Array.from(actual)).toEqual(Array.from(expected));
  });

  it('round-trips through bufferToVotingPublicKey', async () => {
    const bytes = await fromPq(publicKey);
    const restored = await VotingService.getInstance().bufferToVotingPublicKey(bytes);
    expect(restored.n).toBe(n);
  });
});
