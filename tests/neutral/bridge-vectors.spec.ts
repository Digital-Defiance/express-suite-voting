/**
 * Verifies the ECIES derivation against the frozen bridge vectors, stage by
 * stage, for the sync wrapper and the async (WebCrypto) wrapper. Runs in Node
 * and in the jsdom browser project. The fixture must never be regenerated.
 */
import { describe, expect, it, beforeAll } from '@jest/globals';
import { sha256 } from '@noble/hashes/sha2';
import vectors from '../fixtures/bridge-vectors.json';
import {
  computeEcdhSharedPoint,
  deriveVotingKeysFromECDH,
  deriveVotingKeysFromECDHAsync,
  deriveVotingKeysFromEcies,
  deriveVotingKeysFromEciesAsync,
  deriveVotingKeysFromSharedSecret,
  deriveVotingKeysFromSharedSecretAsync,
  hkdfSha512,
  hkdfSha512Async,
} from '../../src/ecies.js';
import {
  SecureDeterministicDRBG,
  generateDeterministicPrime,
  gcd,
  lcm,
} from '../../src/lib/paillier-keygen.js';
import { VotingService } from '../../src/lib/voting.service.js';
import { bigFromHex, bytesToHex, hexToBytes, hexOf } from './helpers.js';

interface Vector {
  id: string;
  stage1_ecdh: { privateKey: string; publicKey_uncompressed: string; sharedSecret: string };
  stage2_hkdf: { ikm: string; salt: string; info: string; info_hex: string; length: number; algorithm: string; seed: string };
  stage3_drbg: { initial_K: string; initial_V: string };
  stage3_primes: { p_hex: string; p_bitLength: number; q_hex: string; q_bitLength: number };
  stage4_paillier: { n_hex: string; n_bitLength: number; g_equals_n_plus_1: boolean; lambda_hex: string; mu_hex: string };
  keyId: { nHex_padded_length: number; keyId_hex: string };
}

const all = vectors as unknown as Vector[];

describe('bridge vectors', () => {
  it('contains the two frozen vectors', () => {
    expect(all.map((v) => v.id)).toEqual(['vector-1', 'vector-2']);
  });

  describe.each(all.map((v) => [v.id, v] as const))('%s', (_id, v) => {
    const priv = hexToBytes(v.stage1_ecdh.privateKey);
    const pub = hexToBytes(v.stage1_ecdh.publicKey_uncompressed);
    const salt = hexToBytes(v.stage2_hkdf.salt);
    let syncKeys: ReturnType<typeof deriveVotingKeysFromECDH>;
    let asyncKeys: Awaited<ReturnType<typeof deriveVotingKeysFromECDHAsync>>;

    beforeAll(async () => {
      syncKeys = deriveVotingKeysFromECDH(priv, pub);
      asyncKeys = await deriveVotingKeysFromECDHAsync(priv, pub);
    });

    it('stage 1: ECDH shared point is the full 65-byte uncompressed point', () => {
      const shared = computeEcdhSharedPoint(priv, pub);
      expect(shared).toHaveLength(65);
      expect(shared[0]).toBe(0x04);
      expect(bytesToHex(shared)).toBe(v.stage1_ecdh.sharedSecret);
      expect(v.stage2_hkdf.ikm).toBe(v.stage1_ecdh.sharedSecret);
    });

    it('stage 2: HKDF-SHA512 seed (zero salt, info PaillierPrimeGen), sync and async', async () => {
      expect(salt).toHaveLength(64);
      expect(salt.every((b) => b === 0)).toBe(true);
      expect(v.stage2_hkdf.info).toBe('PaillierPrimeGen');
      expect(v.stage2_hkdf.length).toBe(64);
      const shared = hexToBytes(v.stage1_ecdh.sharedSecret);
      const syncSeed = hkdfSha512(shared, null, 'PaillierPrimeGen', 64);
      const emptySaltSeed = hkdfSha512(shared, new Uint8Array(0), 'PaillierPrimeGen', 64);
      const explicitSeed = hkdfSha512(shared, salt, 'PaillierPrimeGen', 64);
      const asyncSeed = await hkdfSha512Async(shared, null, 'PaillierPrimeGen', 64);
      expect(bytesToHex(syncSeed)).toBe(v.stage2_hkdf.seed);
      expect(bytesToHex(emptySaltSeed)).toBe(v.stage2_hkdf.seed);
      expect(bytesToHex(explicitSeed)).toBe(v.stage2_hkdf.seed);
      expect(bytesToHex(asyncSeed)).toBe(v.stage2_hkdf.seed);
    });

    it('stage 3: DRBG initial state and primes p then q', () => {
      expect(v.stage3_drbg.initial_K).toBe('00'.repeat(64));
      expect(v.stage3_drbg.initial_V).toBe('01'.repeat(64));
      const drbg = new SecureDeterministicDRBG(hexToBytes(v.stage2_hkdf.seed));
      const p = generateDeterministicPrime(drbg, 1536, 256);
      const q = generateDeterministicPrime(drbg, 1536, 256);
      expect(hexOf(p)).toBe(v.stage3_primes.p_hex);
      expect(hexOf(q)).toBe(v.stage3_primes.q_hex);
      expect(p.toString(2)).toHaveLength(v.stage3_primes.p_bitLength);
      expect(q.toString(2)).toHaveLength(v.stage3_primes.q_bitLength);
    });

    it('stage 4: n, lambda, mu, g from the frozen primes', () => {
      const p = bigFromHex(v.stage3_primes.p_hex);
      const q = bigFromHex(v.stage3_primes.q_hex);
      const n = p * q;
      expect(hexOf(n)).toBe(v.stage4_paillier.n_hex);
      expect(n.toString(2)).toHaveLength(v.stage4_paillier.n_bitLength);
      expect(hexOf(lcm(p - 1n, q - 1n))).toBe(v.stage4_paillier.lambda_hex);
      expect(gcd(n, lcm(p - 1n, q - 1n))).toBe(1n);
    });

    it.each([
      ['sync', () => syncKeys],
      ['async', () => asyncKeys],
    ] as const)('stage 4 (%s): derived keys equal n, lambda, mu, g', (_label, get) => {
      const { publicKey, privateKey } = get();
      expect(hexOf(publicKey.n)).toBe(v.stage4_paillier.n_hex);
      expect(publicKey.g).toBe(publicKey.n + 1n);
      expect(hexOf(privateKey.lambda)).toBe(v.stage4_paillier.lambda_hex);
      expect(hexOf(privateKey.mu)).toBe(v.stage4_paillier.mu_hex);
      expect(privateKey.decrypt(publicKey.encrypt(42n))).toBe(42n);
    });

    it('sync and async outputs are equal', () => {
      expect(asyncKeys.publicKey.n).toBe(syncKeys.publicKey.n);
      expect(asyncKeys.privateKey.lambda).toBe(syncKeys.privateKey.lambda);
      expect(asyncKeys.privateKey.mu).toBe(syncKeys.privateKey.mu);
    });

    it('key ID is SHA-256 of the UTF-8 hex of n, padded to 768 chars', () => {
      const padded = syncKeys.publicKey.n.toString(16).padStart(v.keyId.nHex_padded_length, '0');
      expect(padded).toHaveLength(768);
      expect(bytesToHex(sha256(new TextEncoder().encode(padded)))).toBe(v.keyId.keyId_hex);
    });

    it('BCVK v2 public key serialization carries the vector key ID and a SHA-256 checksum', async () => {
      const service = VotingService.getInstance();
      const buf = await service.votingPublicKeyToBuffer(syncKeys.publicKey);
      expect(new TextDecoder().decode(buf.subarray(0, 4))).toBe('BCVK');
      expect(buf[4]).toBe(2);
      expect(bytesToHex(buf.subarray(5, 37))).toBe(v.keyId.keyId_hex);
      const nLength = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(37);
      expect(nLength).toBe(768);
      expect(new TextDecoder().decode(buf.subarray(41, 41 + nLength))).toBe(
        v.stage4_paillier.n_hex.padStart(768, '0'),
      );
      const payloadLength = 41 + nLength;
      expect(buf).toHaveLength(payloadLength + 32);
      expect(bytesToHex(buf.subarray(payloadLength))).toBe(bytesToHex(sha256(buf.subarray(0, payloadLength))));
      const restored = await service.bufferToVotingPublicKey(buf);
      expect(restored.n).toBe(syncKeys.publicKey.n);
    });

    it('BCVK v2 private key serialization round-trips with a SHA-256 checksum', async () => {
      const service = VotingService.getInstance();
      const buf = await service.votingPrivateKeyToBuffer(syncKeys.privateKey);
      expect(new TextDecoder().decode(buf.subarray(0, 4))).toBe('BCVK');
      expect(buf[4]).toBe(2);
      const payloadLength = buf.length - 32;
      expect(bytesToHex(buf.subarray(payloadLength))).toBe(bytesToHex(sha256(buf.subarray(0, payloadLength))));
      const restored = await service.bufferToVotingPrivateKey(buf, syncKeys.publicKey);
      expect(restored.lambda).toBe(syncKeys.privateKey.lambda);
      expect(restored.mu).toBe(syncKeys.privateKey.mu);
      const tampered = new Uint8Array(buf);
      tampered[20] ^= 0x01;
      await expect(service.bufferToVotingPrivateKey(tampered, syncKeys.publicKey)).rejects.toThrow();
    });

    it('derives the same keys from the shared point and from an IEciesVotingBackend', async () => {
      const shared = hexToBytes(v.stage1_ecdh.sharedSecret);
      const fromShared = deriveVotingKeysFromSharedSecret(shared);
      const fromSharedAsync = await deriveVotingKeysFromSharedSecretAsync(shared);
      const fromBackend = deriveVotingKeysFromEcies({ privateKey: { value: priv }, publicKey: pub });
      const fromBackendAsync = await deriveVotingKeysFromEciesAsync({ privateKey: priv, publicKey: pub });
      for (const keys of [fromShared, fromSharedAsync, fromBackend, fromBackendAsync]) {
        expect(hexOf(keys.publicKey.n)).toBe(v.stage4_paillier.n_hex);
        expect(hexOf(keys.privateKey.mu)).toBe(v.stage4_paillier.mu_hex);
      }
    });
  });
});
