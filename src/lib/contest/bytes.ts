/**
 * Byte helpers for the contest module (internal, not exported from the
 * package root).
 */
import { concatBytes, u32be } from '../suites/record-encoding.js';

const encoder = new TextEncoder();

/** UTF-8 bytes of a string. */
export function utf8(s: string): Uint8Array {
  return encoder.encode(s);
}

/** u32be(length) || bytes. */
export function lengthPrefixed(bytes: Uint8Array): Uint8Array {
  return concatBytes([u32be(bytes.length), bytes]);
}

/** Big-endian u64 of a non-negative safe integer. */
export function u64be(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new RangeError('u64be: value must be a non-negative safe integer');
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
  return out;
}

/** Sign byte (0 non-negative, 1 negative) || length-prefixed magnitude. */
export function signedBigint(value: bigint): Uint8Array {
  const magnitude = value < 0n ? -value : value;
  const hex = magnitude.toString(16);
  const padded = hex.length % 2 === 0 ? hex : `0${hex}`;
  const bytes = new Uint8Array(padded.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return concatBytes([Uint8Array.of(value < 0n ? 1 : 0), lengthPrefixed(bytes)]);
}

/** Absent: 0x00. Present: 0x01 || length-prefixed bytes. */
export function optionalBytes(bytes: Uint8Array | undefined): Uint8Array {
  return bytes === undefined
    ? Uint8Array.of(0)
    : concatBytes([Uint8Array.of(1), lengthPrefixed(bytes)]);
}

/** Equality of two byte arrays, without an early exit on the first difference. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Lower-case hex of bytes. */
export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export { concatBytes, u32be };
