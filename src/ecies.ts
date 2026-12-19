/**
 * ECIES adapter (`@digitaldefiance/express-suite-voting/ecies`).
 *
 * Derives Paillier voting keys from a secp256k1 key pair, bit-for-bit
 * compatible with the frozen bridge vectors:
 *
 *   shared = ECDH(priv, pub), full 65-byte uncompressed point (0x04 || X || Y)
 *   seed   = HKDF-SHA512(ikm = shared, salt = 64 zero bytes, info = "PaillierPrimeGen", L = 64)
 *   keys   = generatePaillierKeyPairFromSeed(seed)
 *
 * The sync functions use @noble/hashes HKDF (Node and browsers). The `Async`
 * functions use WebCrypto HKDF-SHA512. Both feed the same key generator and
 * return identical keys. The library never imports an ECIES package: callers
 * pass bytes, or any object with the structural {@link IEciesVotingBackend}
 * shape.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf';
import { sha512 } from '@noble/hashes/sha2';
import type { KeyPair } from 'paillier-bigint';
import { VOTING } from './lib/interfaces/voting-consts.js';
import {
  generatePaillierKeyPairFromSeed,
  PAILLIER_KEYGEN_DEFAULTS,
} from './lib/paillier-keygen.js';

/** Paillier key types, re-exported so ECIES `Member` can name them without a paillier-bigint dependency. */
export type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
/** Suite 1 public key bytes, for suite-generic key accessors (same format as VotingService.votingPublicKeyToBuffer). */
export { encodePaillierSuitePublicKey } from './lib/suites/paillier-public-key.js';

const HKDF_HASH_LENGTH = 64;
const SECP256K1_PRIVATE_KEY_LENGTH = 32;
const SECP256K1_RAW_PUBLIC_KEY_LENGTH = 64;
const SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH = 33;
const SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH = 65;
const UNCOMPRESSED_MAGIC = 0x04;

/** Options for the ECIES-to-Paillier derivation. Defaults match the frozen vectors. */
export interface DeriveVotingKeysOptions {
  /** HKDF info string (default: 'PaillierPrimeGen'). */
  hkdfInfo?: string;
  /** HKDF output length in bytes (default: 64). */
  hkdfLength?: number;
  /** HKDF salt (default: 64 zero bytes, also used when empty). */
  salt?: Uint8Array | null;
  /** Paillier modulus bit length (default: 3072). */
  keypairBitLength?: number;
  /** Miller-Rabin rounds (default: 256). */
  primeTestIterations?: number;
}

/**
 * Structural view of an ECIES identity. `ecies-lib`'s `Member` satisfies it
 * (its `privateKey` is a `SecureBuffer` exposing `value`); so does a plain
 * `{ privateKey: Uint8Array, publicKey: Uint8Array }`.
 */
export interface IEciesVotingBackend {
  /** secp256k1 public key: 33, 64 or 65 bytes. */
  readonly publicKey: Uint8Array;
  /** secp256k1 private key (31 or 32 bytes), or a holder exposing it as `value`. */
  readonly privateKey?: Uint8Array | { readonly value: Uint8Array } | undefined;
}

function resolveOptions(options: DeriveVotingKeysOptions) {
  return {
    hkdfInfo: options.hkdfInfo ?? VOTING.PRIME_GEN_INFO,
    hkdfLength: options.hkdfLength ?? VOTING.HKDF_LENGTH,
    salt:
      options.salt && options.salt.length > 0
        ? options.salt
        : new Uint8Array(HKDF_HASH_LENGTH),
    keypairBitLength:
      options.keypairBitLength ?? PAILLIER_KEYGEN_DEFAULTS.bits,
    primeTestIterations:
      options.primeTestIterations ?? PAILLIER_KEYGEN_DEFAULTS.primeTestIterations,
  };
}

/** Left-pads a 31-byte private key (leading zero byte dropped by some APIs) to 32 bytes. */
function normalizePrivateKey(privateKey: Uint8Array): Uint8Array {
  if (!privateKey || privateKey.length === 0) {
    throw new Error('ECDH private key is required');
  }
  if (privateKey.length === 31) {
    const padded = new Uint8Array(SECP256K1_PRIVATE_KEY_LENGTH);
    padded.set(privateKey, 1);
    return padded;
  }
  if (privateKey.length !== SECP256K1_PRIVATE_KEY_LENGTH) {
    throw new Error(
      `Invalid ECDH private key length: expected 31-32 bytes, got ${privateKey.length}`,
    );
  }
  return privateKey;
}

/** Accepts 33 (compressed), 65 (0x04-prefixed) and 64 (raw X||Y) byte public keys. */
function normalizePublicKey(publicKey: Uint8Array): Uint8Array {
  if (!publicKey || publicKey.length === 0) {
    throw new Error('ECDH public key is required');
  }
  if (publicKey.length === SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH) {
    return publicKey;
  }
  if (
    publicKey.length === SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH &&
    publicKey[0] === UNCOMPRESSED_MAGIC
  ) {
    return publicKey;
  }
  if (publicKey.length === SECP256K1_RAW_PUBLIC_KEY_LENGTH) {
    const prefixed = new Uint8Array(SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH);
    prefixed[0] = UNCOMPRESSED_MAGIC;
    prefixed.set(publicKey, 1);
    return prefixed;
  }
  throw new Error(
    `Invalid public key length: expected 33 (compressed), 64 (uncompressed raw), or 65 (uncompressed with prefix) bytes, got ${publicKey.length}`,
  );
}

/**
 * ECDH on secp256k1 returning the full 65-byte uncompressed shared point
 * (0x04 || X || Y). Both coordinates are kept as HKDF input.
 */
export function computeEcdhSharedPoint(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): Uint8Array {
  return sharedPoint(privateKey, publicKey, false);
}
/**
 * `nodeScalarCheck` keeps the 5.x node (sync) error class: for a compressed
 * public key it validated the scalar with Node's `createECDH().setPrivateKey`,
 * which throws a RangeError. The 5.x browser (async) path threw noble's Error.
 * Both reject exactly the same inputs; only the error class differs.
 */
function sharedPoint(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
  nodeScalarCheck: boolean,
): Uint8Array {
  const priv = normalizePrivateKey(privateKey);
  const pub = normalizePublicKey(publicKey);
  try {
    if (
      nodeScalarCheck &&
      pub.length === SECP256K1_COMPRESSED_PUBLIC_KEY_LENGTH &&
      !secp256k1.utils.isValidPrivateKey(priv)
    ) {
      throw new RangeError('Private key is not valid for specified curve.');
    }
    return secp256k1.getSharedSecret(priv, pub, false);
  } finally {
    if (priv !== privateKey) priv.fill(0);
  }
}

function checkSharedPoint(sharedPoint: Uint8Array): void {
  if (
    !sharedPoint ||
    sharedPoint.length !== SECP256K1_UNCOMPRESSED_PUBLIC_KEY_LENGTH ||
    sharedPoint[0] !== UNCOMPRESSED_MAGIC
  ) {
    throw new Error(
      'ECDH shared secret must be the 65-byte uncompressed point (0x04 || X || Y)',
    );
  }
}

/** HKDF-SHA512 with @noble/hashes (synchronous). */
export function hkdfSha512(
  ikm: Uint8Array,
  salt: Uint8Array | null | undefined,
  info: string,
  length: number,
): Uint8Array {
  const actualSalt =
    salt && salt.length > 0 ? salt : new Uint8Array(HKDF_HASH_LENGTH);
  return nobleHkdf(sha512, ikm, actualSalt, info, length);
}

/** HKDF-SHA512 with WebCrypto. */
export async function hkdfSha512Async(
  ikm: Uint8Array,
  salt: Uint8Array | null | undefined,
  info: string,
  length: number,
): Promise<Uint8Array> {
  const actualSalt =
    salt && salt.length > 0 ? salt : new Uint8Array(HKDF_HASH_LENGTH);
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    ikm as BufferSource,
    { name: 'HKDF' },
    false,
    ['deriveBits'],
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: actualSalt as BufferSource,
      info: new TextEncoder().encode(info),
    },
    keyMaterial,
    length * 8,
  );
  return new Uint8Array(derived);
}

/**
 * Derives voting keys from an already computed 65-byte ECDH point. Needs no
 * curve library on the caller's side.
 */
export function deriveVotingKeysFromSharedSecret(
  sharedPoint: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): KeyPair {
  checkSharedPoint(sharedPoint);
  const o = resolveOptions(options);
  const seed = hkdfSha512(sharedPoint, o.salt, o.hkdfInfo, o.hkdfLength);
  try {
    return generatePaillierKeyPairFromSeed(seed, {
      bits: o.keypairBitLength,
      primeTestIterations: o.primeTestIterations,
    });
  } finally {
    seed.fill(0);
  }
}

/** Async twin of {@link deriveVotingKeysFromSharedSecret} (WebCrypto HKDF). */
export async function deriveVotingKeysFromSharedSecretAsync(
  sharedPoint: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): Promise<KeyPair> {
  checkSharedPoint(sharedPoint);
  const o = resolveOptions(options);
  const seed = await hkdfSha512Async(
    sharedPoint,
    o.salt,
    o.hkdfInfo,
    o.hkdfLength,
  );
  try {
    return generatePaillierKeyPairFromSeed(seed, {
      bits: o.keypairBitLength,
      primeTestIterations: o.primeTestIterations,
    });
  } finally {
    seed.fill(0);
  }
}

/**
 * Derives voting keys from a secp256k1 key pair (synchronous, Node and browsers).
 *
 * @param ecdhPrivKey 31 or 32 byte private key
 * @param ecdhPubKey 33, 64 or 65 byte public key
 */
export function deriveVotingKeysFromECDH(
  ecdhPrivKey: Uint8Array,
  ecdhPubKey: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): KeyPair {
  const shared = sharedPoint(ecdhPrivKey, ecdhPubKey, true);
  try {
    return deriveVotingKeysFromSharedSecret(shared, options);
  } finally {
    shared.fill(0);
  }
}

/** Async twin of {@link deriveVotingKeysFromECDH} (WebCrypto HKDF). */
export async function deriveVotingKeysFromECDHAsync(
  ecdhPrivKey: Uint8Array,
  ecdhPubKey: Uint8Array,
  options: DeriveVotingKeysOptions = {},
): Promise<KeyPair> {
  const shared = computeEcdhSharedPoint(ecdhPrivKey, ecdhPubKey);
  try {
    return await deriveVotingKeysFromSharedSecretAsync(shared, options);
  } finally {
    shared.fill(0);
  }
}

function backendKeys(backend: IEciesVotingBackend): {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
} {
  const holder = backend?.privateKey;
  const raw =
    holder instanceof Uint8Array
      ? holder
      : (holder as { value: Uint8Array } | undefined)?.value;
  if (!raw) {
    throw new Error('ECDH private key is required');
  }
  return { privateKey: new Uint8Array(raw), publicKey: backend.publicKey };
}

/** Derives voting keys for an ECIES identity (self-ECDH, as `Member` does). */
export function deriveVotingKeysFromEcies(
  backend: IEciesVotingBackend,
  options: DeriveVotingKeysOptions = {},
): KeyPair {
  const { privateKey, publicKey } = backendKeys(backend);
  try {
    return deriveVotingKeysFromECDH(privateKey, publicKey, options);
  } finally {
    privateKey.fill(0);
  }
}

/** Async twin of {@link deriveVotingKeysFromEcies}. */
export async function deriveVotingKeysFromEciesAsync(
  backend: IEciesVotingBackend,
  options: DeriveVotingKeysOptions = {},
): Promise<KeyPair> {
  const { privateKey, publicKey } = backendKeys(backend);
  try {
    return await deriveVotingKeysFromECDHAsync(privateKey, publicKey, options);
  } finally {
    privateKey.fill(0);
  }
}
