/**
 * Canonical byte encoding of ballot records, shared by receipts, the
 * bulletin board and persistence.
 *
 * Layout (all integers unsigned big-endian):
 *   u32 ballotSuite || u32 count || count × (u32 length || ciphertext bytes)
 * and, in the full record encoding only, u32 proofLength || proof bytes
 * (proofLength 0xFFFFFFFF means "no proof").
 */
import { sha256 } from '@noble/hashes/sha2';
import type { EncryptedVote } from '../interfaces/encrypted-vote.js';
import type { BallotSuiteId } from './ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './errors.js';

const NO_PROOF = 0xffffffff;

/** Big-endian u32. */
export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError('u32be: value out of range');
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

/** Concatenates byte arrays. */
export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function assertRecordShape(record: EncryptedVote): void {
  if (
    record === null ||
    typeof record !== 'object' ||
    !Array.isArray(record.ciphertexts) ||
    !record.ciphertexts.every((c) => c instanceof Uint8Array)
  ) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'ballot record must carry Uint8Array ciphertexts',
    );
  }
}

/**
 * Copies a ballot record into plain Uint8Arrays (a Node Buffer's slice()
 * shares memory, so `new Uint8Array(view)` is used). The ciphertext list is
 * frozen. Throws MalformedBallot when the record shape is wrong.
 */
export function copyBallotRecord(record: EncryptedVote): EncryptedVote {
  assertRecordShape(record);
  if (record.proof !== undefined && !(record.proof instanceof Uint8Array)) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'ballot proof must be a Uint8Array',
    );
  }
  const ciphertexts = Object.freeze(
    record.ciphertexts.map((c) => new Uint8Array(c)),
  );
  return record.proof === undefined
    ? { ballotSuite: record.ballotSuite, ciphertexts }
    : {
        ballotSuite: record.ballotSuite,
        ciphertexts,
        proof: new Uint8Array(record.proof),
      };
}

/** Suite id and length-prefixed ciphertexts (no proof). */
export function ballotCiphertextBytes(record: EncryptedVote): Uint8Array {
  assertRecordShape(record);
  const parts: Uint8Array[] = [
    u32be(record.ballotSuite),
    u32be(record.ciphertexts.length),
  ];
  for (const c of record.ciphertexts) {
    parts.push(u32be(c.length), c);
  }
  return concatBytes(parts);
}

/** SHA-256 over the suite id and the length-prefixed ciphertexts. */
export function ballotHash(record: EncryptedVote): Uint8Array {
  return sha256(ballotCiphertextBytes(record));
}

/** Full record encoding, including the optional proof. */
export function encodeBallotRecord(record: EncryptedVote): Uint8Array {
  const body = ballotCiphertextBytes(record);
  if (record.proof === undefined) {
    return concatBytes([body, u32be(NO_PROOF)]);
  }
  if (!(record.proof instanceof Uint8Array)) {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'ballot proof must be a Uint8Array',
    );
  }
  return concatBytes([body, u32be(record.proof.length), record.proof]);
}

/**
 * Decodes one record written by {@link encodeBallotRecord} starting at
 * `offset`. Returns the record and the offset just past it. The returned
 * byte arrays are copies.
 */
export function decodeBallotRecord(
  bytes: Uint8Array,
  offset = 0,
): { record: EncryptedVote; next: number } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fail = (): never => {
    throw new BallotSuiteError(
      BallotSuiteErrorType.MalformedBallot,
      'truncated ballot record',
    );
  };
  const readU32 = (): number => {
    if (offset + 4 > bytes.length) fail();
    const v = view.getUint32(offset, false);
    offset += 4;
    return v;
  };
  const readBytes = (len: number): Uint8Array => {
    if (offset + len > bytes.length) fail();
    const out = new Uint8Array(bytes.subarray(offset, offset + len));
    offset += len;
    return out;
  };
  const ballotSuite = readU32() as BallotSuiteId;
  const count = readU32();
  const ciphertexts: Uint8Array[] = [];
  for (let i = 0; i < count; i++) ciphertexts.push(readBytes(readU32()));
  const proofLen = readU32();
  const record: EncryptedVote =
    proofLen === NO_PROOF
      ? { ballotSuite, ciphertexts }
      : { ballotSuite, ciphertexts, proof: readBytes(proofLen) };
  return { record, next: offset };
}
