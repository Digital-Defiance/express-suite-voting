/**
 * Properties of the post-quantum derivation and the authority wrapper.
 * Runtime neutral: runs in Node and in the jsdom browser project.
 */
import { beforeAll, describe, expect, it, jest } from '@jest/globals';
import { randomBytes } from '@noble/hashes/utils';
import {
  deriveVotingKeysFromPq,
  PQ_VOTING_LABEL,
  PqVotingAuthority,
  type IPqSecretDeriver,
} from '../../src/pq.js';
import { PollFactory } from '../../src/lib/factory.js';
import { VoteEncoder } from '../../src/lib/encoder.js';
import { paillierPollKey } from '../../src/lib/suites/paillier-suite.js';
import { gcd, lcm } from '../../src/lib/paillier-keygen.js';
import {
  bitLength,
  bytesToHex,
  refGcd,
  refIsProbablePrime,
  refModPow,
} from './helpers.js';
import { BASE_CONTEXT, makeTestWallet } from './pq-test-wallet.js';

type Keys = Awaited<ReturnType<typeof deriveVotingKeysFromPq>>;

function isqrt(n: bigint): bigint {
  if (n < 2n) return n;
  let x = 1n << BigInt((n.toString(2).length + 1) >> 1);
  for (;;) {
    const y = (x + n / x) >> 1n;
    if (y >= x) return x;
    x = y;
  }
}

/** Recovers (p, q) from (n, lambda): lambda = phi / gcd(p-1, q-1), and the gcd is small and even. */
function recoverPrimes(n: bigint, lambda: bigint): [bigint, bigint] {
  for (let g = 2n; g < 100000n; g += 2n) {
    const sum = n + 1n - lambda * g; // p + q when g = gcd(p-1, q-1)
    const disc = sum * sum - 4n * n;
    if (disc < 0n) continue;
    const root = isqrt(disc);
    if (root * root === disc && (sum + root) % 2n === 0n) {
      const p = (sum + root) / 2n;
      const q = (sum - root) / 2n;
      if (p * q === n) return p > q ? [p, q] : [q, p];
    }
  }
  throw new Error('could not recover primes');
}

function encryptRef(n: bigint, m: bigint, r: bigint): bigint {
  const n2 = n * n;
  return (refModPow(n + 1n, m, n2) * refModPow(r, n, n2)) % n2;
}

describe('deriveVotingKeysFromPq', () => {
  const wallet = makeTestWallet();
  const variants: Record<string, typeof BASE_CONTEXT | Record<string, unknown>> = {
    account: { ...BASE_CONTEXT, accountIndex: 1 },
    network: { ...BASE_CONTEXT, network: 'brightchain-mainnet' },
    credential: { ...BASE_CONTEXT, credentialId: 'credential-beta' },
    generation: { ...BASE_CONTEXT, generation: 2 },
  };
  let base: Keys;
  let again: Keys;
  let otherWallet: Keys;
  const derived: Record<string, Keys> = {};

  beforeAll(async () => {
    base = await deriveVotingKeysFromPq(wallet, BASE_CONTEXT);
    again = await deriveVotingKeysFromPq(wallet, { ...BASE_CONTEXT });
    otherWallet = await deriveVotingKeysFromPq(
      makeTestWallet('c0ffee00' + '11'.repeat(28)),
      BASE_CONTEXT,
    );
    for (const [name, ctx] of Object.entries(variants)) {
      derived[name] = await deriveVotingKeysFromPq(wallet, ctx as typeof BASE_CONTEXT);
    }
  });

  it('is deterministic and asks the wallet for 32 bytes under the v1 label', () => {
    expect(again.publicKey.n).toBe(base.publicKey.n);
    expect(again.privateKey.lambda).toBe(base.privateKey.lambda);
    expect(again.privateKey.mu).toBe(base.privateKey.mu);
    expect(PQ_VOTING_LABEL).toBe('express-suite-voting/pq-paillier/v1');
    expect(wallet.calls.every((c) => c.label === PQ_VOTING_LABEL && c.length === 32)).toBe(true);
  });

  it('gives independent keys for a different network, account, credential or generation', () => {
    for (const name of Object.keys(variants)) {
      const other = derived[name];
      expect(other.publicKey.n).not.toBe(base.publicKey.n);
      expect(gcd(other.publicKey.n, base.publicKey.n)).toBe(1n); // no shared prime
    }
    const moduli = Object.values(derived).map((k) => k.publicKey.n);
    for (let i = 0; i < moduli.length; i++) {
      for (let j = i + 1; j < moduli.length; j++) {
        expect(gcd(moduli[i], moduli[j])).toBe(1n);
      }
    }
  });

  it('gives independent keys for a different wallet secret', () => {
    expect(otherWallet.publicKey.n).not.toBe(base.publicKey.n);
    expect(gcd(otherWallet.publicKey.n, base.publicKey.n)).toBe(1n);
  });

  it('produces a sound 3072-bit modulus from two 1536-bit primes', () => {
    const { n, g } = base.publicKey;
    const { lambda, mu } = base.privateKey;
    expect(bitLength(n)).toBe(3072);
    expect(g).toBe(n + 1n);
    const [p, q] = recoverPrimes(n, lambda);
    expect(bitLength(p)).toBe(1536);
    expect(bitLength(q)).toBe(1536);
    expect(p).not.toBe(q);
    expect(p * q).toBe(n);
    expect(refIsProbablePrime(p)).toBe(true);
    expect(refIsProbablePrime(q)).toBe(true);
    const diff = p > q ? p - q : q - p;
    expect(bitLength(diff)).toBeGreaterThan(768);
    expect(refGcd(n, (p - 1n) * (q - 1n))).toBe(1n);
    expect(refGcd(n, lambda)).toBe(1n);
    expect(gcd(n, lambda)).toBe(1n);
    // independent recomputation of lambda and mu
    expect(lambda).toBe(((p - 1n) * (q - 1n)) / refGcd(p - 1n, q - 1n));
    expect(lambda).toBe(lcm(p - 1n, q - 1n));
    // g = n + 1 gives L(g^lambda mod n^2) = lambda, so mu = lambda^-1 mod n
    expect((refModPow(n + 1n, lambda, n * n) - 1n) / n).toBe(lambda % n);
    expect((lambda * mu) % n).toBe(1n);
  });

  it('round-trips plaintexts through an independent encryption and the library decryption', () => {
    const { n } = base.publicKey;
    for (const m of [0n, 1n, 42n, 123456789n]) {
      const r = 2n + BigInt('0x' + bytesToHex(randomBytes(64)));
      expect(base.privateKey.decrypt(encryptRef(n, m, r))).toBe(m);
    }
    expect(base.privateKey.decrypt(base.publicKey.encrypt(42n))).toBe(42n);
    const a = base.publicKey.encrypt(20n);
    const b = base.publicKey.encrypt(22n);
    expect(base.privateKey.decrypt(base.publicKey.addition(a, b))).toBe(42n);
  });

  describe('input validation', () => {
    const withSecret = (secret: unknown): IPqSecretDeriver => ({
      deriveSecret: () => secret as Uint8Array,
    });

    it.each([
      ['empty secret', new Uint8Array(0)],
      ['31-byte secret', randomBytes(31)],
      ['33-byte secret', randomBytes(33)],
      ['64-byte secret', randomBytes(64)],
      ['all-zero secret', new Uint8Array(32)],
      ['constant secret', new Uint8Array(32).fill(0x5a)],
      ['string secret', 'ab'.repeat(16)],
      ['plain array secret', Array.from(randomBytes(32))],
      ['undefined secret', undefined],
      ['null secret', null],
    ])('rejects a %s', async (_name, secret) => {
      await expect(deriveVotingKeysFromPq(withSecret(secret), BASE_CONTEXT)).rejects.toThrow();
    });

    it('rejects a missing wallet or a wallet without deriveSecret', async () => {
      await expect(deriveVotingKeysFromPq(undefined as never, BASE_CONTEXT)).rejects.toThrow('deriveSecret');
      await expect(deriveVotingKeysFromPq({} as never, BASE_CONTEXT)).rejects.toThrow('deriveSecret');
    });

    it('rejects a malformed context before asking the wallet for a secret', async () => {
      const spy = jest.fn(() => randomBytes(32));
      const probe: IPqSecretDeriver = { deriveSecret: spy };
      await expect(deriveVotingKeysFromPq(probe, { ...BASE_CONTEXT, network: '' })).rejects.toThrow('network');
      await expect(deriveVotingKeysFromPq(probe, { ...BASE_CONTEXT, accountIndex: -1 })).rejects.toThrow('accountIndex');
      await expect(deriveVotingKeysFromPq(probe, undefined as never)).rejects.toThrow();
      expect(spy).not.toHaveBeenCalled();
    });
  });

  describe('secret hygiene', () => {
    const MARKER = new Uint8Array(32).map((_, i) => 0xa0 + (i % 7));
    const markerHex = bytesToHex(MARKER);

    it('zeroes the wallet secret after a successful derivation', async () => {
      const secret = new Uint8Array(randomBytes(32));
      const keys = await deriveVotingKeysFromPq({ deriveSecret: () => secret }, BASE_CONTEXT);
      expect(secret.every((b) => b === 0)).toBe(true);
      expect(keys.publicKey.n).toBeGreaterThan(0n);
    });

    it('zeroes a rejected wallet secret', async () => {
      const constant = new Uint8Array(32).fill(9);
      await expect(deriveVotingKeysFromPq({ deriveSecret: () => constant }, BASE_CONTEXT)).rejects.toThrow();
      expect(constant.every((b) => b === 0)).toBe(true);
    });

    it('does not leak secrets through thrown errors', async () => {
      const failures: Error[] = [];
      const attempts: IPqSecretDeriver[] = [
        { deriveSecret: () => MARKER.slice(0, 31) },
        { deriveSecret: () => new Uint8Array(32).fill(MARKER[0]) },
        {
          deriveSecret: () => {
            throw new Error(`wallet exploded with ${markerHex}`);
          },
        },
        { deriveSecret: () => Promise.reject(new Error(markerHex)) },
      ];
      for (const wallet of attempts) {
        try {
          await deriveVotingKeysFromPq(wallet, BASE_CONTEXT);
          failures.push(new Error('expected a failure'));
        } catch (error) {
          failures.push(error as Error);
        }
      }
      for (const error of failures) {
        const text = `${error.message}\n${error.stack ?? ''}\n${JSON.stringify(error)}`;
        expect(error.message).not.toBe('expected a failure');
        expect(text).not.toContain(markerHex);
        expect(text).not.toContain(MARKER.join(','));
        expect(text).not.toMatch(/a0a1a2a3/);
      }
    });

    it('writes nothing to the console', async () => {
      const methods = ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const;
      const spies = methods.map((m) => jest.spyOn(console, m).mockImplementation(() => undefined));
      try {
        await deriveVotingKeysFromPq(makeTestWallet(), { ...BASE_CONTEXT, generation: 9 });
        await deriveVotingKeysFromPq({ deriveSecret: () => new Uint8Array(32) }, BASE_CONTEXT).catch(() => undefined);
        for (const spy of spies) expect(spy).not.toHaveBeenCalled();
      } finally {
        spies.forEach((s) => s.mockRestore());
      }
    });
  });

  describe('PqVotingAuthority', () => {
    const idProvider = {
      byteLength: 12,
      generate: () => randomBytes(12),
      toBytes: (id: Uint8Array) => id,
    };
    let authority: PqVotingAuthority;

    beforeAll(async () => {
      authority = new PqVotingAuthority(makeTestWallet(), randomBytes(12), idProvider);
      await authority.deriveVotingKeys(BASE_CONTEXT);
    });

    it('loads the derived keys and can unload the private key', async () => {
      expect(authority.votingPublicKey?.n).toBe(base.publicKey.n);
      expect(authority.votingPrivateKey?.lambda).toBe(base.privateKey.lambda);
      const other = new PqVotingAuthority(makeTestWallet(), randomBytes(12), idProvider);
      expect(other.votingPublicKey).toBeUndefined();
      other['_votingPublicKey'] = base.publicKey;
      other['_votingPrivateKey'] = base.privateKey;
      other.unloadVotingPrivateKey();
      expect(other.votingPrivateKey).toBeUndefined();
      expect(other.votingPublicKey).toBeDefined();
    });

    it('exposes idBytes from the id provider', () => {
      expect(authority.idBytes).toEqual(authority.id);
    });

    it('signs and verifies, rejecting a changed message or signature', () => {
      const data = randomBytes(40);
      const sig = authority.sign(data);
      expect(authority.verify(sig, data)).toBe(true);
      const changed = new Uint8Array(data);
      changed[0] ^= 1;
      expect(authority.verify(sig, changed)).toBe(false);
      const badSig = new Uint8Array(sig);
      badSig[0] ^= 1;
      expect(authority.verify(badSig, data)).toBe(false);
      expect(authority.verify(new Uint8Array(3), data)).toBe(false);
    });

    it('issues vote receipts that verify and fail when tampered with', () => {
      const pollKey = paillierPollKey(base.publicKey);
      const poll = PollFactory.createPlurality(['Alice', 'Bob'], authority, { pollKey });
      const encoder = new VoteEncoder(pollKey);
      const voterId = randomBytes(12);
      const voter = { id: voterId, idBytes: voterId };
      const receipt = poll.vote(voter, encoder.encodePlurality(0, 2));
      expect(poll.verifyReceipt(voter, receipt)).toBe(true);
      const forged = { ...receipt, signature: new Uint8Array(receipt.signature) };
      forged.signature[1] ^= 0x80;
      expect(poll.verifyReceipt(voter, forged)).toBe(false);
      const otherId = randomBytes(12);
      expect(poll.verifyReceipt({ id: otherId, idBytes: otherId }, receipt)).toBe(false);
    });
  });
});
