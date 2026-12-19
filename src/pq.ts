/**
 * Post-quantum wallet adapter (`@digitaldefiance/express-suite-voting/pq`).
 *
 * Derives Paillier voting keys from a wallet that can derive domain-separated
 * secrets. The wallet never exports its seeds: voting asks it for a 32-byte
 * secret bound to a label and an encoded context, then stretches it:
 *
 *   label   = "express-suite-voting/pq-paillier/v1"
 *   ctx     = encodePqContext({ network, accountIndex, credentialId, generation })
 *   secret  = wallet.deriveSecret(label, ctx, 32)
 *   prk     = HKDF-Extract(SHA-512, salt = SHA-512(label), ikm = secret)
 *   okm     = HKDF-Expand(SHA-512, prk, info = label || ctx, L = 64)
 *   keys    = generatePaillierKeyPairFromSeed(okm, { requireFullModulus: true })
 *
 * Paillier, threshold decryption, receipts and proofs remain classical; see
 * docs/DERIVATION_AND_SECURITY.md. Nothing here imports pq-crypto.
 */
import { expand, extract } from '@noble/hashes/hkdf';
import { sha512 } from '@noble/hashes/sha2';
import type { KeyPair, PrivateKey, PublicKey } from 'paillier-bigint';
import {
  encodePqContext,
  type PqVotingContext,
} from './lib/context-encoding.js';
import type {
  IVotingAuthority,
  IVotingIdProvider,
  PlatformID,
} from './lib/interfaces/platform.js';
import { generatePaillierKeyPairFromSeed } from './lib/paillier-keygen.js';

export { encodePqContext, type PqVotingContext };
/** Suite 1 public key bytes, for suite-generic key accessors (same format as VotingService.votingPublicKeyToBuffer). */
export { encodePaillierSuitePublicKey } from './lib/suites/paillier-public-key.js';

/** Domain label and version of this derivation. */
export const PQ_VOTING_LABEL = 'express-suite-voting/pq-paillier/v1';
/** Length in bytes of the wallet secret consumed by the derivation. */
export const PQ_SECRET_LENGTH = 32;
const OKM_LENGTH = 64;

/** What a wallet must offer so voting keys can be derived from it. */
export interface IPqSecretDeriver {
  /**
   * Returns `length` secret bytes bound to the wallet's secret material, the
   * domain label and the context. Must be deterministic. The caller zeroes
   * the returned array.
   */
  deriveSecret(
    domainLabel: string,
    context: Uint8Array,
    length: number,
  ): Uint8Array | Promise<Uint8Array>;
}

/** A post-quantum wallet that also signs, so it can act as a poll authority. */
export interface IPqVotingBackend<TSignature extends Uint8Array = Uint8Array>
  extends IPqSecretDeriver {
  sign(data: Uint8Array): TSignature;
  verify(signature: TSignature, data: Uint8Array): boolean;
}

function assertSecret(secret: unknown): asserts secret is Uint8Array {
  if (!(secret instanceof Uint8Array)) {
    throw new Error('Wallet secret must be a Uint8Array');
  }
  if (secret.length !== PQ_SECRET_LENGTH) {
    throw new Error(
      `Wallet secret must be exactly ${PQ_SECRET_LENGTH} bytes, got ${secret.length}`,
    );
  }
  let allSame = true;
  for (let i = 1; i < secret.length; i++) {
    if (secret[i] !== secret[0]) {
      allSame = false;
      break;
    }
  }
  if (allSame) {
    throw new Error(
      'Wallet secret rejected: constant or all-zero secrets carry no entropy',
    );
  }
}

/**
 * Derives voting keys from a post-quantum wallet and a context.
 *
 * Errors never contain secret bytes. Intermediate secrets (wallet secret, PRK,
 * OKM) are overwritten before this function returns or throws.
 */
export async function deriveVotingKeysFromPq(
  wallet: IPqSecretDeriver,
  context: PqVotingContext,
): Promise<KeyPair> {
  if (!wallet || typeof wallet.deriveSecret !== 'function') {
    throw new Error('A wallet with deriveSecret() is required');
  }
  const encodedContext = encodePqContext(context);
  const labelBytes = new TextEncoder().encode(PQ_VOTING_LABEL);

  let secret: Uint8Array | undefined;
  let prk: Uint8Array | undefined;
  let okm: Uint8Array | undefined;
  try {
    try {
      secret = await wallet.deriveSecret(
        PQ_VOTING_LABEL,
        encodedContext,
        PQ_SECRET_LENGTH,
      );
    } catch {
      throw new Error('Wallet failed to derive the voting secret');
    }
    assertSecret(secret);

    prk = extract(sha512, secret, sha512(labelBytes));
    const info = new Uint8Array(labelBytes.length + encodedContext.length);
    info.set(labelBytes, 0);
    info.set(encodedContext, labelBytes.length);
    okm = expand(sha512, prk, info, OKM_LENGTH);

    return generatePaillierKeyPairFromSeed(okm, { requireFullModulus: true });
  } finally {
    if (secret instanceof Uint8Array) secret.fill(0);
    prk?.fill(0);
    okm?.fill(0);
  }
}

/**
 * Poll authority backed by a post-quantum wallet. Signatures and receipts use
 * the wallet's own (post-quantum) signature scheme; the Paillier keys are
 * derived with {@link deriveVotingKeysFromPq}.
 */
export class PqVotingAuthority<
  TID extends PlatformID = Uint8Array,
  TSignature extends Uint8Array = Uint8Array,
> implements IVotingAuthority<TID, TSignature>
{
  private _votingPublicKey?: PublicKey;
  private _votingPrivateKey?: PrivateKey;

  constructor(
    private readonly backend: IPqVotingBackend<TSignature>,
    public readonly id: TID,
    public readonly idProvider: IVotingIdProvider<TID>,
  ) {}

  get idBytes(): Uint8Array {
    return this.idProvider.toBytes(this.id);
  }

  get votingPublicKey(): PublicKey | undefined {
    return this._votingPublicKey;
  }

  get votingPrivateKey(): PrivateKey | undefined {
    return this._votingPrivateKey;
  }

  /** Derives and loads the voting keys for `context`. */
  async deriveVotingKeys(context: PqVotingContext): Promise<void> {
    const keys = await deriveVotingKeysFromPq(this.backend, context);
    this._votingPublicKey = keys.publicKey;
    this._votingPrivateKey = keys.privateKey;
  }

  /** Drops the Paillier private key. The public key stays loaded. */
  unloadVotingPrivateKey(): void {
    this._votingPrivateKey = undefined;
  }

  sign(data: Uint8Array): TSignature {
    return this.backend.sign(data);
  }

  verify(signature: TSignature, data: Uint8Array): boolean {
    return this.backend.verify(signature, data);
  }
}
