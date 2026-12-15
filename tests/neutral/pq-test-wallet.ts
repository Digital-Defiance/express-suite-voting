/**
 * Test double for a post-quantum wallet. It derives secrets with
 * HKDF-SHA512(ikm = fixed seed, salt = label, info = context), which is all
 * the voting package asks of a wallet. The seed is a public test constant.
 */
import { hkdf } from '@noble/hashes/hkdf';
import { sha512 } from '@noble/hashes/sha2';
import { hmac } from '@noble/hashes/hmac';
import type { IPqVotingBackend } from '../../src/pq.js';
import { hexToBytes } from './helpers.js';

export const TEST_WALLET_SEED_HEX =
  '5a3c91e07b2d48f6c1a0e9d3745b86f2109ce7a4d8b3652fa17c0e9b4d286a53';

export function makeTestWallet(
  seedHex: string = TEST_WALLET_SEED_HEX,
): IPqVotingBackend & { calls: Array<{ label: string; length: number }> } {
  const seed = hexToBytes(seedHex);
  const macKey = hkdf(sha512, seed, undefined, 'test-sign-key', 32);
  const calls: Array<{ label: string; length: number }> = [];
  return {
    calls,
    deriveSecret(label: string, context: Uint8Array, length: number): Uint8Array {
      calls.push({ label, length });
      return hkdf(sha512, seed, new TextEncoder().encode(label), context, length);
    },
    // HMAC stands in for a post-quantum signature in these tests.
    sign(data: Uint8Array): Uint8Array {
      return hmac(sha512, macKey, data);
    },
    verify(signature: Uint8Array, data: Uint8Array): boolean {
      const expected = hmac(sha512, macKey, data);
      return (
        signature.length === expected.length &&
        signature.every((b, i) => b === expected[i])
      );
    },
  };
}

export const BASE_CONTEXT = {
  network: 'brightchain-testnet',
  accountIndex: 0,
  credentialId: 'credential-alpha',
  generation: 1,
} as const;
