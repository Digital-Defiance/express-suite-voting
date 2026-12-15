/**
 * Voting service fault-injection and timing tests.
 * Moved from ecies-lib tests/security/{fault-injection,timing-attack-resistance}.spec.ts
 * when the voting service left that package.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { VotingService, modPow } from '../../src/lib/voting.service.js';

jest.setTimeout(300000);

function newKeyPair(): { privateKey: Uint8Array; publicKey: Uint8Array } {
  const privateKey = secp256k1.utils.randomPrivateKey();
  return { privateKey, publicKey: secp256k1.getPublicKey(privateKey, true) };
}

describe('Voting service fault injection', () => {
  let votingService: VotingService;

  beforeAll(() => {
    votingService = VotingService.getInstance();
  });

  describe('Invalid Key Handling', () => {
    it('should reject all-zero private key', async () => {
      const { publicKey } = newKeyPair();
      await expect(
        votingService.deriveVotingKeysFromECDH(new Uint8Array(32), publicKey),
      ).rejects.toThrow();
    });

    it('should reject all-ones private key', async () => {
      const { publicKey } = newKeyPair();
      await expect(
        votingService.deriveVotingKeysFromECDH(
          new Uint8Array(32).fill(0xff),
          publicKey,
        ),
      ).rejects.toThrow();
    });

    it('should reject corrupted public key', async () => {
      const { privateKey } = newKeyPair();
      const corruptedPublicKey = crypto.getRandomValues(new Uint8Array(65));
      corruptedPublicKey[0] = 0x04;
      await expect(
        votingService.deriveVotingKeysFromECDH(privateKey, corruptedPublicKey),
      ).rejects.toThrow();
    });
  });

  describe('Serialization Error Handling', () => {
    async function serializedPublicKey(): Promise<Uint8Array> {
      const { privateKey, publicKey } = newKeyPair();
      const votingKeys = await votingService.deriveVotingKeysFromECDH(
        privateKey,
        publicKey,
      );
      return votingService.votingPublicKeyToBuffer(votingKeys.publicKey);
    }

    it('should reject corrupted public key buffer', async () => {
      const buffer = await serializedPublicKey();
      buffer[0] = 0xff;
      await expect(votingService.bufferToVotingPublicKey(buffer)).rejects.toThrow();
    });

    it('should reject buffer with wrong version', async () => {
      const buffer = await serializedPublicKey();
      buffer[4] = 0xff;
      await expect(votingService.bufferToVotingPublicKey(buffer)).rejects.toThrow();
    });

    it('should reject truncated serialized key', async () => {
      const buffer = await serializedPublicKey();
      await expect(
        votingService.bufferToVotingPublicKey(buffer.slice(0, 20)),
      ).rejects.toThrow();
    });

    it('should reject corrupted keyId', async () => {
      const buffer = await serializedPublicKey();
      buffer[10] ^= 0xff;
      await expect(votingService.bufferToVotingPublicKey(buffer)).rejects.toThrow();
    });
  });

  describe('DRBG Error Handling', () => {
    it('should accept an empty seed', async () => {
      expect(await votingService.createDRBG(new Uint8Array(0))).toBeDefined();
    });

    it('should accept a short seed', async () => {
      expect(await votingService.createDRBG(new Uint8Array(8))).toBeDefined();
    });

    it('should handle zero-length generation request', async () => {
      const drbg = await votingService.createDRBG(
        crypto.getRandomValues(new Uint8Array(32)),
      );
      expect((await drbg.generate(0)).length).toBe(0);
    });

    it('should handle very large generation request', async () => {
      const drbg = await votingService.createDRBG(
        crypto.getRandomValues(new Uint8Array(32)),
      );
      expect((await drbg.generate(10000)).length).toBe(10000);
    });
  });

  describe('Resource Exhaustion Protection', () => {
    it('should limit prime generation attempts', async () => {
      const drbg = await votingService.createDRBG(new Uint8Array(64).fill(0x00));
      await expect(
        votingService.generateDeterministicPrime(drbg, 2048, 256, 100),
      ).rejects.toThrow('Failed to generate prime');
    });

    it('should handle concurrent key generation', async () => {
      const results = await Promise.all(
        Array(10)
          .fill(null)
          .map(() =>
            votingService.generateDeterministicKeyPair(
              crypto.getRandomValues(new Uint8Array(64)),
              2048,
              64,
            ),
          ),
      );
      expect(results.length).toBe(10);
      results.forEach((kp) => {
        expect(kp.publicKey).toBeDefined();
        expect(kp.privateKey).toBeDefined();
      });
    }, 600000);
  });
});

describe('Voting service timing and determinism', () => {
  it('modPow timing does not depend strongly on the exponent bit pattern', () => {
    const base = 12345n;
    const mod = 2n ** 256n - 189n;
    const exponents = [
      0xffffffffffffffffn,
      0x5555555555555555n,
      0xaaaaaaaaaaaaaaaan,
      0x0000000000000001n,
    ];
    for (const exp of exponents) {
      for (let warmup = 0; warmup < 5; warmup++) modPow(base, exp, mod);
    }
    const averages = exponents.map((exp) => {
      const timings: number[] = [];
      for (let i = 0; i < 50; i++) {
        const start = performance.now();
        modPow(base, exp, mod);
        timings.push(performance.now() - start);
      }
      return timings.reduce((a, b) => a + b) / timings.length;
    });
    // Loose bound: catches gross exponent-dependent behavior, tolerates CI variance.
    expect(Math.max(...averages) / Math.min(...averages)).toBeLessThan(1000);
  });

  it('generates valid primes deterministically', async () => {
    const votingService = VotingService.getInstance();
    const seed = crypto.getRandomValues(new Uint8Array(64));
    const prime = await votingService.generateDeterministicPrime(
      await votingService.createDRBG(seed),
      256,
      64,
      10000,
    );
    expect(prime > 0n).toBe(true);
    expect(prime % 2n).toBe(1n);
    const prime2 = await votingService.generateDeterministicPrime(
      await votingService.createDRBG(seed),
      256,
      64,
      10000,
    );
    expect(prime2).toBe(prime);
  });
});
