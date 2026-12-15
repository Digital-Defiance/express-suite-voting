/**
 * Voting Service for browser/web environments
 * Provides ECIES-to-Paillier key bridge for homomorphic encryption voting systems.
 *
 * Key generation lives in ./paillier-keygen.ts and the ECDH/HKDF derivation in
 * ../ecies.ts; this module keeps the async, WebCrypto-backed service surface.
 */

import type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
import {
  deriveVotingKeysFromECDHAsync,
  type DeriveVotingKeysOptions,
} from '../ecies.js';
import { VOTING } from './interfaces/voting-consts.js';
import { VotingErrorType } from './enumerations/voting-error-type.js';
import { VotingError } from './errors/voting.js';
import type { IVotingService } from './interfaces/voting-service.js';
import { IsolatedPrivateKey } from './isolated-private.js';
import { IsolatedPublicKey } from './isolated-public.js';
import {
  SecureDeterministicDRBG,
  generateDeterministicPrime as generatePrimeSync,
  generatePaillierKeyPairFromSeed,
  gcd,
  lcm,
  millerRabinTest,
  modInverse,
  modPow,
} from './paillier-keygen.js';

export type { DeriveVotingKeysOptions };
export {
  SecureDeterministicDRBG,
  gcd,
  lcm,
  millerRabinTest,
  modInverse,
  modPow,
};

/**
 * HKDF implementation using Web Crypto API
 *
 * SECURITY: This is a cryptographically secure key derivation function.
 * - Uses Web Crypto API for browser compatibility
 * - Provides pseudorandomness indistinguishable from random
 * - One-way: computationally infeasible to recover IKM from OKM
 * - Domain separation via 'info' parameter
 *
 * NOTE: Per RFC 5869, if salt is not provided, it should be set to a string
 * of HashLen zeros. We explicitly create this zero-filled salt to ensure
 * consistency with the Node.js implementation which does the same.
 *
 * @param secret - The input key material (IKM)
 * @param salt - Optional salt value (non-secret random value)
 * @param info - Context string for domain separation
 * @param length - Length of output keying material in bytes
 * @param hmacAlgorithm - HMAC algorithm to use (default: 'SHA-512')
 * @returns Derived key material (OKM)
 */
export async function hkdf(
  secret: Uint8Array,
  salt: Uint8Array | null,
  info: string,
  length: number,
  hmacAlgorithm: string = 'SHA-512',
): Promise<Uint8Array> {
  // Per RFC 5869: if salt is not provided, use a string of HashLen zeros
  // SHA-512 = 64 bytes, SHA-256 = 32 bytes
  // This must match the Node.js implementation exactly
  const hashLength = hmacAlgorithm === 'SHA-512' ? 64 : 32;
  const actualSalt =
    salt && salt.length > 0 ? salt : new Uint8Array(hashLength);

  // Import key material
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    secret as BufferSource,
    { name: 'HKDF' },
    false,
    ['deriveBits'],
  );

  // Derive bits using HKDF
  const derived = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: hmacAlgorithm,
      salt: actualSalt as BufferSource,
      info: new TextEncoder().encode(info),
    },
    keyMaterial,
    length * 8, // length in bits
  );

  return new Uint8Array(derived);
}

/**
 * Generate a deterministic prime number using DRBG (async wrapper over the
 * shared synchronous implementation).
 */
export async function generateDeterministicPrime(
  drbg: SecureDeterministicDRBG,
  numBits: number,
  primeTestIterations: number = 256,
  maxAttempts: number = 10000,
): Promise<bigint> {
  return generatePrimeSync(drbg, numBits, primeTestIterations, maxAttempts);
}

/**
 * Generate a deterministic Paillier key pair from a seed (async wrapper over
 * the shared synchronous key generator).
 */
export async function generateDeterministicKeyPair(
  seed: Uint8Array,
  bits: number = 3072,
  primeTestIterations: number = 256,
): Promise<KeyPair> {
  return generatePaillierKeyPairFromSeed(seed, { bits, primeTestIterations });
}

/**
 * Derive Paillier voting keys from an ECDH key pair (WebCrypto HKDF).
 * See ../ecies.ts for the exact derivation.
 */
export async function deriveVotingKeysFromECDH(
  ecdhPrivKey: Uint8Array,
  ecdhPubKey: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): Promise<KeyPair> {
  return deriveVotingKeysFromECDHAsync(ecdhPrivKey, ecdhPubKey, options);
}

/**
 * Voting service for deriving and managing Paillier voting keys from ECDH keys.
 * Web/Browser version using @noble/secp256k1.
 *
 * SECURITY ARCHITECTURE:
 * This service implements a novel but cryptographically sound bridge between
 * ECDSA/ECDH keys and Paillier homomorphic encryption keys. The construction
 * uses only proven cryptographic primitives:
 *
 * - ECDH (secp256k1): Shared secret computation via @noble/secp256k1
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
 * Side-channels: Dependent on @noble/secp256k1 implementation
 * Quantum: Vulnerable to Shor's algorithm (like all RSA-type systems)
 *
 * WEB-SPECIFIC CONSIDERATIONS:
 * - All cryptographic operations are async
 * - Uses secp256k1 curve (same as Node.js for cross-platform compatibility)
 * - Uses @noble/secp256k1 library (already used for ECIES operations)
 * - DRBG uses proper async factory pattern for HMAC initialization
 *
 * For detailed security analysis, see:
 * docs/SECURITY_ANALYSIS_ECIES_PAILLIER_BRIDGE.md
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
   * @param ecdhPubKey - ECDH public key (33/64/65 bytes, compressed or uncompressed)
   * @param options - Configuration options
   * @returns Paillier key pair for voting operations
   */
  public async deriveVotingKeysFromECDH(
    ecdhPrivKey: Uint8Array,
    ecdhPubKey: Uint8Array,
    options?: DeriveVotingKeysOptions,
  ): Promise<KeyPair> {
    return await deriveVotingKeysFromECDH(ecdhPrivKey, ecdhPubKey, options);
  }

  /**
   * HKDF key derivation function (RFC 5869)
   */
  public async hkdf(
    secret: Uint8Array,
    salt: Uint8Array | null,
    info: string,
    length: number,
    hmacAlgorithm?: string,
  ): Promise<Uint8Array> {
    return await hkdf(secret, salt, info, length, hmacAlgorithm);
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
  public async generateDeterministicPrime(
    drbg: SecureDeterministicDRBG,
    numBits: number,
    primeTestIterations?: number,
    maxAttempts?: number,
  ): Promise<bigint> {
    return await generateDeterministicPrime(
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
    return await generateDeterministicKeyPair(seed, bits, primeTestIterations);
  }

  /**
   * Create a secure deterministic random bit generator
   */
  public async createDRBG(seed: Uint8Array): Promise<SecureDeterministicDRBG> {
    return await SecureDeterministicDRBG.create(seed);
  }

  /**
   * Serialize a Paillier public key to Uint8Array
   * Format: [magic:4][version:1][keyId:32][n_length:4][n:variable]
   *
   * SECURITY: Public keys are safe to share. This serialization
   * format is deterministic and preserves all key information.
   */
  public async votingPublicKeyToBuffer(
    publicKey: PublicKey,
  ): Promise<Uint8Array> {
    // Generate keyId from n
    // IMPORTANT: keyId is SHA-256 of the hex string encoded as UTF-8 bytes,
    // NOT the hex string parsed as raw hex digits. This matches verifyKeyId()
    // and IsolatedPublicKey's keyId computation.
    const nHex = publicKey.n
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const encoder = new TextEncoder();
    const nBytesForKeyId = encoder.encode(nHex);
    const keyId = await this.sha256(nBytesForKeyId);

    // Prepare n buffer
    const nHexBytes = encoder.encode(nHex);

    // Create buffer: magic(4) + version(1) + keyId(32) + n_length(4) + n + checksum(32)
    const payloadLength = 4 + 1 + 32 + 4 + nHexBytes.length;
    const result = new Uint8Array(payloadLength + VOTING.CHECKSUM_LENGTH);
    const view = new DataView(result.buffer);

    // Write magic
    const magicBytes = encoder.encode(VOTING.KEY_MAGIC);
    result.set(magicBytes, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write keyId
    result.set(keyId, 5);

    // Write n_length and n
    view.setUint32(37, nHexBytes.length);
    result.set(nHexBytes, 41);

    // Append SHA-256 checksum of the payload
    const checksum = await this.sha256(result.subarray(0, payloadLength));
    result.set(checksum, payloadLength);

    return result;
  }

  /**
   * Deserialize a Paillier public key from Uint8Array
   * Format: [magic:4][version:1][keyId:32][n_length:4][n:variable][checksum:32]
   */
  public async bufferToVotingPublicKey(buffer: Uint8Array): Promise<PublicKey> {
    // Load PublicKey class
    const { PublicKey } = await import('paillier-bigint');

    // Minimum buffer length check
    if (buffer.length < 41 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferTooShort);
    }

    const decoder = new TextDecoder();
    const view = new DataView(
      buffer.buffer,
      buffer.byteOffset,
      buffer.byteLength,
    );

    // Verify magic
    const magic = decoder.decode(buffer.slice(0, 4));
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPublicKeyVersion);
    }

    // Read keyId
    const keyId = buffer.slice(5, 37);

    // Read n
    const nLength = view.getUint32(37);
    const nHex = decoder.decode(buffer.slice(41, 41 + nLength));
    const n = BigInt('0x' + nHex);

    // Verify checksum
    const payloadLength = 41 + nLength;
    const storedChecksum = buffer.slice(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = await this.sha256(buffer.slice(0, payloadLength));
    if (!this.uint8ArrayEquals(storedChecksum, computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyChecksum);
    }

    // Verify keyId — encode hex string as UTF-8 bytes (matching verifyKeyId)
    const nBytesForKeyId = new TextEncoder().encode(nHex);
    const computedKeyId = await this.sha256(nBytesForKeyId);
    if (!this.uint8ArrayEquals(keyId, computedKeyId)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyIdMismatch);
    }

    // g = n + 1 for simplified Paillier
    return new PublicKey(n, n + 1n);
  }

  /**
   * Serialize a Paillier private key to Uint8Array
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   *
   * SECURITY WARNING: Private keys must be kept secret!
   * - Only serialize for secure storage or transmission
   * - Encrypt serialized keys before storing or transmitting
   * - Consider using browser's IndexedDB with encryption
   * - Never log or expose private keys in client-side code
   */
  public async votingPrivateKeyToBuffer(
    privateKey: PrivateKey,
  ): Promise<Uint8Array> {
    // Serialize lambda and mu values with padding
    const lambdaHex = privateKey.lambda
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const muHex = privateKey.mu
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');

    const encoder = new TextEncoder();
    const magicBytes = encoder.encode(VOTING.KEY_MAGIC);
    const lambdaBytes = encoder.encode(lambdaHex);
    const muBytes = encoder.encode(muHex);

    // magic(4) + version(1) + lambda_length(4) + lambda + mu_length(4) + mu + checksum(32)
    const payloadLength = 4 + 1 + 4 + lambdaBytes.length + 4 + muBytes.length;
    const result = new Uint8Array(payloadLength + VOTING.CHECKSUM_LENGTH);
    const view = new DataView(result.buffer);

    // Write magic
    result.set(magicBytes, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write lambda_length and lambda
    view.setUint32(5, lambdaBytes.length);
    result.set(lambdaBytes, 9);

    // Write mu_length and mu
    view.setUint32(9 + lambdaBytes.length, muBytes.length);
    result.set(muBytes, 13 + lambdaBytes.length);

    // Append SHA-256 checksum of the payload
    const checksum = await this.sha256(result.subarray(0, payloadLength));
    result.set(checksum, payloadLength);

    return result;
  }

  /**
   * Deserialize a Paillier private key from Uint8Array
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   */
  public async bufferToVotingPrivateKey(
    buffer: Uint8Array,
    publicKey: PublicKey,
  ): Promise<PrivateKey> {
    // Load PrivateKey class
    const { PrivateKey } = await import('paillier-bigint');

    // Minimum buffer length check
    if (buffer.length < 13 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferTooShort);
    }

    const decoder = new TextDecoder();
    const view = new DataView(
      buffer.buffer,
      buffer.byteOffset,
      buffer.byteLength,
    );

    // Verify magic
    const magic = decoder.decode(buffer.slice(0, 4));
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPrivateKeyVersion);
    }

    // Read lambda
    const lambdaLength = view.getUint32(5);
    const lambdaHex = decoder.decode(buffer.slice(9, 9 + lambdaLength));
    const lambda = BigInt('0x' + lambdaHex);

    // Read mu
    const muLength = view.getUint32(9 + lambdaLength);
    const muHex = decoder.decode(
      buffer.slice(13 + lambdaLength, 13 + lambdaLength + muLength),
    );
    const mu = BigInt('0x' + muHex);

    // Verify checksum
    const payloadLength = 13 + lambdaLength + muLength;
    const storedChecksum = buffer.slice(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = await this.sha256(buffer.slice(0, payloadLength));
    if (!this.uint8ArrayEquals(storedChecksum, computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyChecksum);
    }

    return new PrivateKey(lambda, mu, publicKey);
  }

  /**
   * Serialize an IsolatedPublicKey to Uint8Array
   * Format: [magic:4][version:1][keyId:32][instanceId:32][n_length:4][n:variable][checksum:32]
   */
  public async isolatedPublicKeyToBuffer(
    publicKey: IsolatedPublicKey,
  ): Promise<Uint8Array> {
    if (!IsolatedPublicKey.isIsolatedPublicKey(publicKey)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyNotIsolated);
    }

    const nHex = publicKey.n
      .toString(VOTING.KEY_RADIX)
      .padStart(VOTING.PUB_KEY_OFFSET, '0');
    const keyId = publicKey.getKeyId();
    const instanceId = publicKey.getInstanceId();

    const encoder = new TextEncoder();
    const magicBytes = encoder.encode(VOTING.KEY_MAGIC);
    const nHexBytes = encoder.encode(nHex);

    // magic(4) + version(1) + keyId(32) + instanceId(32) + n_length(4) + n + checksum(32)
    const payloadLength = 4 + 1 + 32 + 32 + 4 + nHexBytes.length;
    const result = new Uint8Array(payloadLength + VOTING.CHECKSUM_LENGTH);
    const view = new DataView(result.buffer);

    // Write magic
    result.set(magicBytes, 0);

    // Write version
    result[4] = VOTING.KEY_VERSION;

    // Write keyId
    result.set(keyId, 5);

    // Write instanceId
    result.set(instanceId, 37);

    // Write n_length and n
    view.setUint32(69, nHexBytes.length);
    result.set(nHexBytes, 73);

    // Append SHA-256 checksum of the payload
    const checksum = await this.sha256(result.subarray(0, payloadLength));
    result.set(checksum, payloadLength);

    return result;
  }

  /**
   * Deserialize an IsolatedPublicKey from Uint8Array
   * Format: [magic:4][version:1][keyId:32][instanceId:32][n_length:4][n:variable][checksum:32]
   */
  public async bufferToIsolatedPublicKey(
    buffer: Uint8Array,
  ): Promise<IsolatedPublicKey> {
    // Minimum buffer length check
    if (buffer.length < 73 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferTooShort);
    }

    const decoder = new TextDecoder();
    const view = new DataView(
      buffer.buffer,
      buffer.byteOffset,
      buffer.byteLength,
    );

    // Verify magic
    const magic = decoder.decode(buffer.slice(0, 4));
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPublicKeyVersion);
    }

    // Read keyId
    const keyId = buffer.slice(5, 37);

    // Read instanceId
    const instanceId = buffer.slice(37, 69);

    // Read n
    const nLength = view.getUint32(69);
    const nHex = decoder.decode(buffer.slice(73, 73 + nLength));
    const n = BigInt('0x' + nHex);

    // Verify checksum
    const payloadLength = 73 + nLength;
    const storedChecksum = buffer.slice(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = await this.sha256(buffer.slice(0, payloadLength));
    if (!this.uint8ArrayEquals(storedChecksum, computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyChecksum);
    }

    // g = n + 1 for simplified Paillier
    const g = n + 1n;

    // Create IsolatedPublicKey using fromBuffer factory method
    // The keyId and instanceId from the buffer are trusted
    return IsolatedPublicKey.fromBuffer(n, g, keyId, instanceId);
  }

  /**
   * Serialize an IsolatedPrivateKey to Uint8Array
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   */
  public async isolatedPrivateKeyToBuffer(
    privateKey: IsolatedPrivateKey,
  ): Promise<Uint8Array> {
    // IsolatedPrivateKey uses same format as base PrivateKey
    // Instance validation happens during decryption, not serialization
    return this.votingPrivateKeyToBuffer(privateKey);
  }

  /**
   * Deserialize an IsolatedPrivateKey from Uint8Array
   * Format: [magic:4][version:1][lambda_length:4][lambda:variable][mu_length:4][mu:variable][checksum:32]
   */
  public async bufferToIsolatedPrivateKey(
    buffer: Uint8Array,
    publicKey: IsolatedPublicKey,
  ): Promise<IsolatedPrivateKey> {
    if (!IsolatedPublicKey.isIsolatedPublicKey(publicKey)) {
      throw new VotingError(VotingErrorType.InvalidPublicKeyNotIsolated);
    }

    // Minimum buffer length check
    if (buffer.length < 13 + VOTING.CHECKSUM_LENGTH) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferTooShort);
    }

    const decoder = new TextDecoder();
    const view = new DataView(
      buffer.buffer,
      buffer.byteOffset,
      buffer.byteLength,
    );

    // Verify magic
    const magic = decoder.decode(buffer.slice(0, 4));
    if (magic !== VOTING.KEY_MAGIC) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyBufferWrongMagic);
    }

    // Read version
    const version = buffer[4];
    if (version !== VOTING.KEY_VERSION) {
      throw new VotingError(VotingErrorType.UnsupportedPrivateKeyVersion);
    }

    // Read lambda
    const lambdaLength = view.getUint32(5);
    const lambdaHex = decoder.decode(buffer.slice(9, 9 + lambdaLength));
    const lambda = BigInt('0x' + lambdaHex);

    // Read mu
    const muLength = view.getUint32(9 + lambdaLength);
    const muHex = decoder.decode(
      buffer.slice(13 + lambdaLength, 13 + lambdaLength + muLength),
    );
    const mu = BigInt('0x' + muHex);

    // Verify checksum
    const payloadLength = 13 + lambdaLength + muLength;
    const storedChecksum = buffer.slice(
      payloadLength,
      payloadLength + VOTING.CHECKSUM_LENGTH,
    );
    const computedChecksum = await this.sha256(buffer.slice(0, payloadLength));
    if (!this.uint8ArrayEquals(storedChecksum, computedChecksum)) {
      throw new VotingError(VotingErrorType.InvalidPrivateKeyChecksum);
    }

    return new IsolatedPrivateKey(lambda, mu, publicKey);
  }

  // Helper methods for serialization
  private hexToUint8Array(hex: string): Uint8Array {
    if (hex.length % 2 !== 0) {
      hex = '0' + hex;
    }
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
      bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes;
  }

  private async sha256(data: Uint8Array): Promise<Uint8Array> {
    const hashBuffer = await crypto.subtle.digest(
      'SHA-256',
      data as BufferSource,
    );
    return new Uint8Array(hashBuffer);
  }

  private uint8ArrayEquals(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  // Aliases for cross-platform compatibility tests
  public async serializePublicKey(publicKey: PublicKey): Promise<Uint8Array> {
    return await this.votingPublicKeyToBuffer(publicKey);
  }

  public async deserializePublicKey(buffer: Uint8Array): Promise<PublicKey> {
    return this.bufferToVotingPublicKey(buffer);
  }

  public async serializePrivateKey(
    privateKey: PrivateKey,
  ): Promise<Uint8Array> {
    return this.votingPrivateKeyToBuffer(privateKey);
  }

  public async deserializePrivateKey(
    buffer: Uint8Array,
    publicKey: PublicKey,
  ): Promise<PrivateKey> {
    return this.bufferToVotingPrivateKey(buffer, publicKey);
  }
}
