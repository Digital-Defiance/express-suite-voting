/**
 * Canonical, injective encoding of the post-quantum derivation context.
 *
 * Every field is written as `u32-BE length || bytes`, in this fixed order:
 * network, accountIndex, credentialId, generation. `accountIndex` and
 * `generation` are 4-byte big-endian unsigned integers. Because every field is
 * length-prefixed, two different contexts can never encode to the same bytes.
 */

/** Identifies which voting key a wallet derives. */
export interface PqVotingContext {
  /** Network or deployment name, for example `mainnet`. 1 to 256 UTF-8 bytes. */
  network: string;
  /** Account index, unsigned 32-bit integer. */
  accountIndex: number;
  /** Credential identifier. 1 to 1024 UTF-8 bytes. */
  credentialId: string;
  /** Key generation (rotation counter), unsigned 32-bit integer. */
  generation: number;
}

export const MAX_NETWORK_BYTES = 256;
export const MAX_CREDENTIAL_ID_BYTES = 1024;
const MAX_U32 = 0xffffffff;
const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function encodeText(name: string, value: unknown, maxBytes: number): Uint8Array {
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Invalid voting context: ${name} must be a non-empty string`);
  }
  if (LONE_SURROGATE.test(value)) {
    throw new Error(`Invalid voting context: ${name} is not well-formed text`);
  }
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > maxBytes) {
    throw new Error(
      `Invalid voting context: ${name} exceeds ${maxBytes} bytes`,
    );
  }
  return bytes;
}

function encodeU32(name: string, value: unknown): Uint8Array {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > MAX_U32
  ) {
    throw new Error(
      `Invalid voting context: ${name} must be an integer in 0..${MAX_U32}`,
    );
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}

/** Encodes a context. Throws a plain `Error` naming the bad field (never its value). */
export function encodePqContext(context: PqVotingContext): Uint8Array {
  if (context === null || typeof context !== 'object') {
    throw new Error('Invalid voting context: an object is required');
  }
  const fields = [
    encodeText('network', context.network, MAX_NETWORK_BYTES),
    encodeU32('accountIndex', context.accountIndex),
    encodeText('credentialId', context.credentialId, MAX_CREDENTIAL_ID_BYTES),
    encodeU32('generation', context.generation),
  ];
  const total = fields.reduce((sum, f) => sum + 4 + f.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const field of fields) {
    view.setUint32(offset, field.length, false);
    out.set(field, offset + 4);
    offset += 4 + field.length;
  }
  return out;
}
