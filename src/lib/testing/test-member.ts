/**
 * Test-only member used by specs and examples.
 *
 * Implements {@link IVotingAuthority} with real secp256k1 ECDSA signatures and
 * a 12-byte random ID provider. It does not depend on any ECIES or
 * post-quantum library. Not exported from the package entry points.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha2';
import { randomBytes } from '@noble/hashes/utils';
import type { PrivateKey, PublicKey } from 'paillier-bigint';
import type {
  IVotingAuthority,
  IVotingIdProvider,
} from '../interfaces/platform.js';
import { VotingService } from '../voting.service.js';

const ID_BYTE_LENGTH = 12;

/** 12-byte ID provider for tests (same width as an ObjectId). */
export const TEST_ID_PROVIDER: IVotingIdProvider<Uint8Array> = {
  byteLength: ID_BYTE_LENGTH,
  generate: () => randomBytes(ID_BYTE_LENGTH),
  toBytes: (id: Uint8Array) => id,
};

export class TestMember implements IVotingAuthority<Uint8Array> {
  public readonly idProvider = TEST_ID_PROVIDER;
  public readonly id: Uint8Array;
  public readonly publicKey: Uint8Array;
  private readonly signingKey: Uint8Array;
  private _votingPublicKey?: PublicKey;
  private _votingPrivateKey?: PrivateKey;

  constructor(public readonly name: string = 'Test Member') {
    this.id = TEST_ID_PROVIDER.generate();
    this.signingKey = secp256k1.utils.randomPrivateKey();
    this.publicKey = secp256k1.getPublicKey(this.signingKey, true);
  }

  static create(name?: string): TestMember {
    return new TestMember(name);
  }

  get idBytes(): Uint8Array {
    return this.id;
  }

  get votingPublicKey(): PublicKey | undefined {
    return this._votingPublicKey;
  }

  get votingPrivateKey(): PrivateKey | undefined {
    return this._votingPrivateKey;
  }

  get hasVotingPrivateKey(): boolean {
    return this._votingPrivateKey !== undefined;
  }

  sign(data: Uint8Array): Uint8Array {
    return secp256k1
      .sign(sha256(data), this.signingKey)
      .toCompactRawBytes();
  }

  verify(signature: Uint8Array, data: Uint8Array): boolean {
    try {
      return secp256k1.verify(signature, sha256(data), this.publicKey);
    } catch {
      return false;
    }
  }

  loadVotingKeys(
    votingPublicKey: PublicKey,
    votingPrivateKey?: PrivateKey,
  ): void {
    this._votingPublicKey = votingPublicKey;
    this._votingPrivateKey = votingPrivateKey;
  }

  /** Derive a fresh 3072-bit Paillier key pair from a random 32-byte seed. */
  async deriveVotingKeys(): Promise<void> {
    const keyPair = await VotingService.getInstance().generateDeterministicKeyPair(
      randomBytes(32),
    );
    this._votingPublicKey = keyPair.publicKey;
    this._votingPrivateKey = keyPair.privateKey;
  }

  unloadVotingPrivateKey(): void {
    this._votingPrivateKey = undefined;
  }
}
