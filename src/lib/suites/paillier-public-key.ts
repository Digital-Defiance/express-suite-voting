/**
 * Suite 1 (Paillier) public key bytes for suite-generic key accessors.
 *
 * This is the {@link VotingService.votingPublicKeyToBuffer} format, which
 * delegates here; there is no separate suite encoding:
 * `[magic:4][version:1][keyId:32][n_length:4][n][checksum:32]`.
 *
 * Kept free of voting.service.ts imports so `/ecies` and `/pq` can export it
 * without an import cycle.
 */
import type { PublicKey } from 'paillier-bigint';
import { VOTING } from '../interfaces/voting-consts.js';

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest('SHA-256', data as BufferSource),
  );
}

/** Encodes a Paillier public key for ballot suite 1 (`BallotSuiteId.Paillier`). */
export async function encodePaillierSuitePublicKey(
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
  const keyId = await sha256(nBytesForKeyId);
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
  const checksum = await sha256(result.subarray(0, payloadLength));
  result.set(checksum, payloadLength);
  return result;
}
