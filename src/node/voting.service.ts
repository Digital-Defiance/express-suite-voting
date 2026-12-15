/**
 * Voting Service for Node.js environments
 * Provides ECIES-to-Paillier key bridge for homomorphic encryption voting systems.
 *
 * SECURITY ARCHITECTURE:
 * This service implements a novel but cryptographically sound bridge between
 * ECDSA/ECDH keys and Paillier homomorphic encryption keys. The construction
 * uses only proven cryptographic primitives:
 *
 * - ECDH (secp256k1): Shared secret computation
 * - HKDF (RFC 5869): Cryptographically secure key derivation
 * - HMAC-DRBG (NIST SP 800-90A): Deterministic random generation
 * - Miller-Rabin (256 rounds): Primality testing (error < 2^-512)
 * - Paillier (3072-bit): Homomorphic encryption
 *
 * SECURITY GUARANTEES:
 * - 128-bit security level (equivalent to 3072-bit RSA)
 * - One-way: Cannot recover ECDH keys from Paillier keys
 * - Deterministic: Enables key recovery from same ECDH source
 * - Collision-resistant: Birthday bound ~2^128 operations
 * - Domain-separated: Cryptographic binding via HKDF info string
 *
 * THREAT MODEL:
 * Protected against: factorization attacks, weak primes, small prime attacks
 * Timing attacks: Mitigated via constant-time operations where possible
 * Side-channels: Dependent on underlying crypto library implementation
 * Quantum: Vulnerable to Shor's algorithm (like all RSA-type systems)
 *
 * For detailed security analysis, see:
 * docs/SECURITY_ANALYSIS_ECIES_PAILLIER_BRIDGE.md
 */

import { createHash, createHmac } from 'crypto';
import type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
import {
  deriveVotingKeysFromECDH as deriveFromEcdhSync,
  type DeriveVotingKeysOptions,
} from '../ecies.js';
import { VotingErrorType } from '../lib/enumerations/voting-error-type.js';
import { VotingError } from '../lib/errors/voting.js';
import type { IVotingService } from '../lib/interfaces/voting-service.js';
import { VOTING } from '../lib/interfaces/voting-consts.js';
import type { IsolatedPrivateKey as SharedIsolatedPrivateKey } from '../lib/isolated-private.js';
import type { IsolatedPublicKey as SharedIsolatedPublicKey } from '../lib/isolated-public.js';
import {
  SecureDeterministicDRBG,
  generateDeterministicPrime,
  generatePaillierKeyPairFromSeed,
  gcd,
  lcm,
  millerRabinTest,
  modInverse,
  modPow,
} from '../lib/paillier-keygen.js';
import { IsolatedPrivateKey } from './isolated-private.js';
import { IsolatedPublicKey } from './isolated-public.js';

export type { DeriveVotingKeysOptions };
export {
  SecureDeterministicDRBG,
  generateDeterministicPrime,
  gcd,
  lcm,
  millerRabinTest,
  modInverse,
  modPow,
};

/**
 * HKDF implementation following RFC 5869 using Node.js crypto
 *
 * SECURITY: This is a cryptographically secure key derivation function.
 * - Provides pseudorandomness indistinguishable from random
 * - One-way: computationally infeasible to recover IKM from OKM
 * - Domain separation via 'info' parameter
 *
 * @param secret - The input key material (IKM)
 * @param salt - Optional salt value (non-secret random value)
 * @param info - Context string for domain separation
 * @param length - Length of output keying material in bytes
 * @param hmacAlgorithm - HMAC algorithm to use (default: 'sha512')
 * @returns Derived key material (OKM)
 */
export function hkdf(
  secret: Uint8Array,
  salt: Uint8Array | null,
  info: string,
  length: number,
  hmacAlgorithm: string = 'sha512',
): Uint8Array {
  // Step 1: Extract - HKDF-Extract(salt, IKM) -> PRK
  // Per RFC 5869: if salt is not provided, use a string of HashLen zeros
  // Treat empty salt the same as null for consistency with Web Crypto API
  const actualSalt =
    salt && salt.length > 0
      ? salt
      : Buffer.alloc(createHash(hmacAlgorithm).digest().length);
  const prk = createHmac(hmacAlgorithm, actualSalt).update(secret).digest();

  // Step 2: Expand - HKDF-Expand(PRK, info, L) -> OKM
  const hashLength = prk.length;
  const n = Math.ceil(length / hashLength);
  const okm = Buffer.alloc(length);
  let t = Buffer.alloc(0);
  let offset = 0;

  for (let i = 1; i <= n; i++) {
    const hmac = createHmac(hmacAlgorithm, prk);
    hmac.update(t);
    hmac.update(info);
    hmac.update(Buffer.from([i]));
    t = hmac.digest();

    const copyLength = Math.min(t.length, length - offset);
    t.copy(okm, offset, 0, copyLength);
    offset += copyLength;
  }

  return new Uint8Array(okm);
}

/**
 * Generate a deterministic Paillier key pair from a seed.
 * Thin wrapper over the shared generator in ../lib/paillier-keygen.ts.
 */
export function generateDeterministicKeyPair(
  seed: Uint8Array,
  bits: number = 3072,
  primeTestIterations: number = 256,
): KeyPair {
  return generatePaillierKeyPairFromSeed(seed, { bits, primeTestIterations });
}

/**
 * Derive Paillier voting keys from an ECDH key pair (synchronous).
 * See ../ecies.ts for the exact derivation.
 */
export function deriveVotingKeysFromECDH(
  ecdhPrivKey: Uint8Array,
  ecdhPubKey: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): KeyPair {
  return deriveFromEcdhSync(ecdhPrivKey, ecdhPubKey, options);
}

/**
 * Voting service for deriving and managing Paillier voting keys from ECDH keys.
 */
export class VotingService implements IVotingService {
  private static instance?: VotingService;

  /**
   * Get singleton instance of VotingService
   */
  public static getInstance(): VotingService {
    if (!VotingService.instance) {
      VotingService.instance = new VotingService();
    }
    return VotingService.instance;
  }

  /**
   * Derive Paillier voting keys from ECDH key pair.
   *
   * @param ecdhPrivKey - ECDH private key (32 bytes for secp256k1)
   * @param ecdhPubKey - ECDH public key (64 or 65 bytes)
   * @param options - Configuration options
   * @returns Paillier key pair for voting operations
   */
  public async deriveVotingKeysFromECDH(
    ecdhPrivKey: Uint8Array,
    ecdhPubKey: Uint8Array,
    options?: DeriveVotingKeysOptions,
  ): Promise<KeyPair> {
    return deriveVotingKeysFromECDH(ecdhPrivKey, ecdhPubKey, options);
  }

  /**
   * HKDF key derivation function (RFC 5869)
   */
  public hkdf(
    secret: Uint8Array,
    salt: Uint8Array | null,
    info: string,
    length: number,
    hmacAlgorithm?: string,
  ): Uint8Array {
    return hkdf(secret, salt, info, length, hmacAlgorithm);
  }

  /**
   * Miller-Rabin primality test
   */
  public millerRabinTest(n: bigint, k: number): boolean {
    return millerRabinTest(n, k);
  }

  /**
   * Modular exponentiation
   */
  public modPow(base: bigint, exp: bigint, mod: bigint): bigint {
    return modPow(base, exp, mod);
  }

  /**
   * Modular multiplicative inverse
   */
  public modInverse(a: bigint, m: bigint): bigint {
    return modInverse(a, m);
  }

  /**
   * Greatest common divisor
   */
  public gcd(a: bigint, b: bigint): bigint {
    return gcd(a, b);
  }

  /**
   * Least common multiple
   */
  public lcm(a: bigint, b: bigint): bigint {
    return lcm(a, b);
  }

  /**
   * Generate a deterministic prime using DRBG
   */
  public generateDeterministicPrime(
    drbg: SecureDeterministicDRBG,
    numBits: number,
    primeTestIterations?: number,
    maxAttempts?: number,
  ): bigint {
    return generateDeterministicPrime(
      drbg,
      numBits,
      primeTestIterations,
      maxAttempts,
    );
  }

  /**
   * Generate a deterministic Paillier key pair from seed
   */
  public async generateDeterministicKeyPair(
    seed: Uint8Array,
    bits?: number,
    primeTestIterations?: number,
  ): Promise<KeyPair> {
    return generateDeterministicKeyPair(seed, bits, primeTestIterations);
  }

  /**
   * Create a secure deterministic random bit generator
   */
  public createDRBG(seed: Uint8Array): SecureDeterministicDRBG {
    return new SecureDeterministicDRBG(seed);
  }

  /**
   * Serialize a Paillier public key to buffer
   * Format: [magic:4][version:1][keyId:32][n_length:4][n:variable]
   *
   * SECURITY: Public keys are safe to share. This serialization
   * format is deterministic and preserves all key information.
   */
  public votingPublicKeyToBuffer(publicKey: PublicKey): Buffer {
    // Generate keyId from n
    // IMPORTANT: keyId is SHA-256 of the hex string encoded as UTF-8 bytes,
    // NOT the hex string parsed as raw hex digits. This matches verifyKeyId()
    // and IsolatedPublicKey's keyId computation.
    const nHex = publicKey.n
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const nBytesForKeyId = Buffer.from(nHex, 'utf8');
    const keyId = this.sha256(nBytesForKeyId);

    // Prepare n buffer
    const nHexBytes = Buffer.from(nHex, 'utf-8');

    // Create buffer: magic(4) + version(1) + keyId(32) + n_length(4) + n + checksum(32)
    const payloadLength = 4 + 1 + 32 + 4 + nHexBytes.length;
    const result = Buffer.alloc(payloadLength + VOTING.CHECKSUM_LENGTH);

    // Write magic
    const magicBytes = Buffer.from(VOTING.KEY_MAGIC, 'utf-8');
    magicBytes.copy(result, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write keyId
    keyId.copy(result, 5);

    // Write n_length and n
    result.writeUInt32BE(nHexBytes.length, 37);
    nHexBytes.copy(result, 41);

    // Append SHA-256 checksum of the payload
    const checksum = this.sha256(result.subarray(0, payloadLength));
    checksum.copy(result, payloadLength);

    return result;
  }

  /**
   * Deserialize a Paillier public key from buffer
   * Format: [magic:4][version:1][keyId:32][n_length:4][n:variable][checksum:32]
   */
  public async bufferToVotingPublicKey(buffer: Buffer): Promise<PublicKey> {
    // Load PublicKey class
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { PublicKey } = require('paillier-bigint');

    // Minimum buffer length check (header + at least 1 byte n + checksum)
    if (buffer.length < 41 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferTooShort);
    }

    // Verify magic
    const magic = buffer.subarray(0, 4).toString('utf-8');
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPublicKeyVersion);
    }

    // Read keyId
    const keyId = buffer.subarray(5, 37);

    // Read n
    const nLength = buffer.readUInt32BE(37);
    const nHex = buffer.subarray(41, 41 + nLength).toString('utf-8');
    const n = BigInt('0x' + nHex);

    // Verify checksum
    const payloadLength = 41 + nLength;
    const storedChecksum = buffer.subarray(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = this.sha256(buffer.subarray(0, payloadLength));
    if (!storedChecksum.equals(computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyChecksum);
    }

    // Verify keyId — encode hex string as UTF-8 bytes (matching verifyKeyId)
    const nBytesForKeyId = Buffer.from(nHex, 'utf8');
    const computedKeyId = this.sha256(nBytesForKeyId);
    if (!keyId.equals(computedKeyId)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyIdMismatch);
    }

    // g = n + 1 for simplified Paillier
    return new PublicKey(n, n + 1n);
  }

  /**
   * Serialize a Paillier private key to buffer
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable]
   *
   * SECURITY WARNING: Private keys must be kept secret!
   * - Only serialize for secure storage or transmission
   * - Encrypt serialized keys before storing or transmitting
   * - Clear sensitive memory after use
   * - Consider using hardware security modules (HSM) for production
   */
  public votingPrivateKeyToBuffer(privateKey: PrivateKey): Buffer {
    // Serialize lambda and mu values with padding
    const lambdaHex = privateKey.lambda
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const muHex = privateKey.mu
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');

    const magicBytes = Buffer.from(VOTING.KEY_MAGIC, 'utf-8');
    const lambdaBytes = Buffer.from(lambdaHex, 'utf-8');
    const muBytes = Buffer.from(muHex, 'utf-8');

    // magic(4) + version(1) + lambda_length(4) + lambda + mu_length(4) + mu + checksum(32)
    const payloadLength = 4 + 1 + 4 + lambdaBytes.length + 4 + muBytes.length;
    const result = Buffer.alloc(payloadLength + VOTING.CHECKSUM_LENGTH);

    // Write magic
    magicBytes.copy(result, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write lambda_length and lambda
    result.writeUInt32BE(lambdaBytes.length, 5);
    lambdaBytes.copy(result, 9);

    // Write mu_length and mu
    result.writeUInt32BE(muBytes.length, 9 + lambdaBytes.length);
    muBytes.copy(result, 13 + lambdaBytes.length);

    // Append SHA-256 checksum of the payload
    const checksum = this.sha256(result.subarray(0, payloadLength));
    checksum.copy(result, payloadLength);

    return result;
  }

  /**
   * Deserialize a Paillier private key from buffer
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   */
  public async bufferToVotingPrivateKey(
    buffer: Buffer,
    publicKey: PublicKey,
  ): Promise<PrivateKey> {
    // Load PrivateKey class
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const { PrivateKey } = require('paillier-bigint');

    // Minimum buffer length check (header + at least 1 byte each + checksum)
    if (buffer.length < 13 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferTooShort);
    }

    // Verify magic
    const magic = buffer.subarray(0, 4).toString('utf-8');
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPrivateKeyVersion);
    }

    // Read lambda
    const lambdaLength = buffer.readUInt32BE(5);
    const lambdaHex = buffer.subarray(9, 9 + lambdaLength).toString('utf-8');
    const lambda = BigInt('0x' + lambdaHex);

    // Read mu
    const muLength = buffer.readUInt32BE(9 + lambdaLength);
    const muHex = buffer
      .subarray(13 + lambdaLength, 13 + lambdaLength + muLength)
      .toString('utf-8');
    const mu = BigInt('0x' + muHex);

    // Verify checksum
    const payloadLength = 13 + lambdaLength + muLength;
    const storedChecksum = buffer.subarray(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = this.sha256(buffer.subarray(0, payloadLength));
    if (!storedChecksum.equals(computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyChecksum);
    }

    return new PrivateKey(lambda, mu, publicKey);
  }

  /**
   * Serialize an IsolatedPublicKey to Buffer
   * Format: [magic:4][version:1][keyId:32][instanceId:32][n_length:4][n:variable][checksum:32]
   */
  public isolatedPublicKeyToBuffer(publicKey: SharedIsolatedPublicKey): Buffer {
    const key = publicKey as unknown as IsolatedPublicKey;
    if (!IsolatedPublicKey.isIsolatedPublicKey(key)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyNotIsolated);
    }

    const nHex = key.n
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const keyId = key.getKeyId();
    const instanceId = key.getInstanceId();

    const magicBytes = Buffer.from(VOTING.KEY_MAGIC, 'utf-8');
    const nHexBytes = Buffer.from(nHex, 'utf-8');

    // magic(4) + version(1) + keyId(32) + instanceId(32) + n_length(4) + n + checksum(32)
    const payloadLength = 4 + 1 + 32 + 32 + 4 + nHexBytes.length;
    const result = Buffer.alloc(payloadLength + VOTING.CHECKSUM_LENGTH);

    // Write magic
    magicBytes.copy(result, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write keyId
    Buffer.from(keyId).copy(result, 5);

    // Write instanceId
    Buffer.from(instanceId).copy(result, 37);

    // Write n_length and n
    result.writeUInt32BE(nHexBytes.length, 69);
    nHexBytes.copy(result, 73);

    // Append SHA-256 checksum of the payload
    const checksum = this.sha256(result.subarray(0, payloadLength));
    checksum.copy(result, payloadLength);

    return result;
  }

  /**
   * Deserialize an IsolatedPublicKey from Buffer
   * Format: [magic:4][version:1][keyId:32][instanceId:32][n_length:4][n:variable][checksum:32]
   */
  public async bufferToIsolatedPublicKey(
    buffer: Buffer,
  ): Promise<SharedIsolatedPublicKey> {
    // Minimum buffer length check
    if (buffer.length < 73 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferTooShort);
    }

    // Verify magic
    const magic = buffer.subarray(0, 4).toString('utf-8');
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPublicKeyVersion);
    }

    // Read keyId
    const keyId = buffer.subarray(5, 37);

    // Read instanceId
    const instanceId = buffer.subarray(37, 69);

    // Read n
    const nLength = buffer.readUInt32BE(69);
    const nHex = buffer.subarray(73, 73 + nLength).toString('utf-8');
    const n = BigInt('0x' + nHex);

    // Verify checksum
    const payloadLength = 73 + nLength;
    const storedChecksum = buffer.subarray(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = this.sha256(buffer.subarray(0, payloadLength));
    if (!storedChecksum.equals(computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyChecksum);
    }

    // g = n + 1 for simplified Paillier
    const g = n + 1n;

    // Create IsolatedPublicKey using fromBuffer factory method
    // The keyId and instanceId from the buffer are trusted
    return IsolatedPublicKey.fromBuffer(
      n,
      g,
      keyId,
      instanceId,
    ) as unknown as SharedIsolatedPublicKey;
  }

  /**
   * Serialize an IsolatedPrivateKey to Buffer
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable]
   */
  public isolatedPrivateKeyToBuffer(
    privateKey: SharedIsolatedPrivateKey,
  ): Buffer {
    const key = privateKey as unknown as IsolatedPrivateKey;
    // IsolatedPrivateKey uses same format as base PrivateKey
    // Instance validation happens during decryption, not serialization
    return this.votingPrivateKeyToBuffer(key);
  }

  /**
   * Deserialize an IsolatedPrivateKey from Buffer
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   */
  public async bufferToIsolatedPrivateKey(
    buffer: Buffer,
    publicKey: SharedIsolatedPublicKey,
  ): Promise<SharedIsolatedPrivateKey> {
    const key = publicKey as unknown as IsolatedPublicKey;
    if (!IsolatedPublicKey.isIsolatedPublicKey(key)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyNotIsolated);
    }

    // Minimum buffer length check
    if (buffer.length < 13 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferTooShort);
    }

    // Verify magic
    const magic = buffer.subarray(0, 4).toString('utf-8');
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPrivateKeyVersion);
    }

    // Read lambda
    const lambdaLength = buffer.readUInt32BE(5);
    const lambdaHex = buffer.subarray(9, 9 + lambdaLength).toString('utf-8');
    const lambda = BigInt('0x' + lambdaHex);

    // Read mu
    const muLength = buffer.readUInt32BE(9 + lambdaLength);
    const muHex = buffer
      .subarray(13 + lambdaLength, 13 + lambdaLength + muLength)
      .toString('utf-8');
    const mu = BigInt('0x' + muHex);

    // Verify checksum
    const payloadLength = 13 + lambdaLength + muLength;
    const storedChecksum = buffer.subarray(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = this.sha256(buffer.subarray(0, payloadLength));
    if (!storedChecksum.equals(computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyChecksum);
    }

    return new IsolatedPrivateKey(
      lambda,
      mu,
      key,
    ) as unknown as SharedIsolatedPrivateKey;
  }

  // Helper methods for serialization
  private hexToBuffer(hex: string): Buffer {
    if (hex.length % 2 !== 0) {
      hex = '0' + hex;
    }
    return Buffer.from(hex, 'hex');
  }

  private sha256(data: Buffer): Buffer {
    return createHash('sha256').update(data).digest();
  }

  // Aliases for cross-platform compatibility tests
  public serializePublicKey(publicKey: PublicKey): Buffer {
    return this.votingPublicKeyToBuffer(publicKey);
  }

  public async deserializePublicKey(
    buffer: Buffer | Uint8Array,
  ): Promise<PublicKey> {
    return await this.bufferToVotingPublicKey(Buffer.from(buffer));
  }

  public serializePrivateKey(privateKey: PrivateKey): Buffer {
    return this.votingPrivateKeyToBuffer(privateKey);
  }

  public async deserializePrivateKey(
    buffer: Buffer | Uint8Array,
    publicKey: PublicKey,
  ): Promise<PrivateKey> {
    return await this.bufferToVotingPrivateKey(Buffer.from(buffer), publicKey);
  }
}
