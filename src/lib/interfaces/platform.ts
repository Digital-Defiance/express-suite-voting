/**
 * Structural types the voting package needs from its host application.
 *
 * The voting package does not import any member, ID provider or crypto-service
 * implementation. Hosts (for example ECIES or post-quantum members) satisfy
 * these interfaces structurally.
 */
import type { PrivateKey, PublicKey } from 'paillier-bigint';

/**
 * Platform-agnostic identifier type. Uint8Array covers raw bytes and
 * subclasses (GUID buffers, Node Buffers); `object` covers types such as
 * MongoDB ObjectId; `string` covers string identifiers.
 */
export type PlatformID = Uint8Array | string | object;

/**
 * Platform-agnostic byte buffer. Node.js Buffer is a Uint8Array subclass and
 * therefore always satisfies this type.
 */
export type PlatformBuffer = Uint8Array;

/**
 * The part of an ID provider the voting package uses: it converts the
 * application's native ID type to canonical bytes and generates new IDs.
 */
export interface IVotingIdProvider<TID = unknown> {
  /** Fixed byte length of IDs produced by this provider */
  readonly byteLength: number;
  /** Generate a new random ID as canonical bytes */
  generate(): Uint8Array;
  /** Convert an ID in its native form to canonical bytes */
  toBytes(id: TID): Uint8Array;
}

/**
 * A voter: only the identity is needed to cast a vote and obtain a receipt.
 */
export interface IVotingVoter<TID extends PlatformID = Uint8Array> {
  /** Native ID of the voter */
  readonly id: TID;
  /** Canonical byte form of the ID */
  readonly idBytes: Uint8Array;
}

/**
 * A poll authority: identifies itself, signs and verifies receipts, log
 * entries and bulletin-board records, and carries the Paillier voting keys.
 *
 * `TSignature` is the signature byte type of the host (Uint8Array, or a
 * branded Buffer type on Node.js).
 */
export interface IVotingAuthority<
  TID extends PlatformID = Uint8Array,
  TSignature extends Uint8Array = Uint8Array,
> extends IVotingVoter<TID> {
  /** ID provider that converts `TID` to bytes */
  readonly idProvider: IVotingIdProvider<TID>;
  /**
   * Paillier public voting key derived for the member, if loaded. Not used
   * as a poll key in 2.0.0: polls take a per-poll key (generatePaillierPollKeys).
   */
  readonly votingPublicKey?: PublicKey;
  /** Paillier private voting key of the member, if loaded. Not a poll key. */
  readonly votingPrivateKey?: PrivateKey;
  /** Sign data with the authority's signing key */
  sign(data: Uint8Array): TSignature;
  /** Verify a signature produced by `sign` */
  verify(signature: TSignature, data: Uint8Array): boolean;
}
