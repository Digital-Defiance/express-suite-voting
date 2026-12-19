import { computeVoteNullifier, nullifierVoter } from './nullifier.js';

const hex = (b: Uint8Array) =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const range = (n: number) => Uint8Array.from({ length: n }, (_, i) => i);

describe('computeVoteNullifier', () => {
  // Frozen vectors: SHA3-256("bc/vote-nullifier/v1" || u32be(len) || pollId || secret),
  // computed once with Python hashlib.sha3_256.
  it.each([
    [
      'pollId 00..0b, secret 00..1f',
      range(12),
      range(32),
      '95ac5ad76504e775cc3d24069afbfe24e0f1a43a060165a26cf831c0b9008214',
    ],
    [
      'utf8 pollId, secret ff * 32',
      new TextEncoder().encode('poll-2026-county-measure-A'),
      new Uint8Array(32).fill(0xff),
      '20b23f131aa726166ca3c33b5b3b6debc2c2e27c6f25b40264147e80f40b21be',
    ],
    [
      'empty pollId, zero secret',
      new Uint8Array(0),
      new Uint8Array(32),
      'e6f4de7749dbac5f0b7ed5a9133ab699a5d745df692da4e728638d70abf77964',
    ],
  ])('matches the frozen vector: %s', (_name, pollId, secret, expected) => {
    expect(hex(computeVoteNullifier(pollId, secret))).toBe(expected);
  });

  it('accepts a Node Buffer at an offset', () => {
    const backing = Buffer.alloc(64);
    backing.set(range(32), 7);
    const secret = backing.subarray(7, 39);
    expect(hex(computeVoteNullifier(range(12), secret))).toBe(
      '95ac5ad76504e775cc3d24069afbfe24e0f1a43a060165a26cf831c0b9008214',
    );
  });

  it('differs per poll for the same secret', () => {
    const secret = range(32);
    expect(hex(computeVoteNullifier(Uint8Array.of(1), secret))).not.toBe(
      hex(computeVoteNullifier(Uint8Array.of(2), secret)),
    );
  });

  it.each([0, 16, 31, 33, 64])('rejects a %i-byte token secret', (len) => {
    expect(() => computeVoteNullifier(range(12), new Uint8Array(len))).toThrow(
      RangeError,
    );
  });

  it('rejects non-byte arguments', () => {
    expect(() =>
      computeVoteNullifier('poll' as unknown as Uint8Array, range(32)),
    ).toThrow(TypeError);
    expect(() =>
      computeVoteNullifier(range(12), 'secret' as unknown as Uint8Array),
    ).toThrow(TypeError);
  });
});

describe('nullifierVoter', () => {
  it('uses the nullifier as id and idBytes (a copy)', () => {
    const n = computeVoteNullifier(range(12), range(32));
    const voter = nullifierVoter(n);
    expect(voter.id).toBe(voter.idBytes);
    expect(hex(voter.idBytes)).toBe(hex(n));
    n[0] ^= 1;
    expect(hex(voter.idBytes)).not.toBe(hex(n));
  });

  it('rejects an empty or non-byte nullifier', () => {
    expect(() => nullifierVoter(new Uint8Array(0))).toThrow(TypeError);
    expect(() => nullifierVoter([1, 2] as unknown as Uint8Array)).toThrow(
      TypeError,
    );
  });
});
