import { describe, expect, it } from '@jest/globals';
import { encodePqContext } from '../../src/lib/context-encoding.js';
import { bytesToHex } from './helpers.js';
import { BASE_CONTEXT } from './pq-test-wallet.js';

describe('encodePqContext', () => {
  it('writes u32-BE length-prefixed network, accountIndex, credentialId, generation', () => {
    const enc = encodePqContext({ network: 'ab', accountIndex: 1, credentialId: 'c', generation: 258 });
    expect(bytesToHex(enc)).toBe(
      '00000002' + '6162' + '00000004' + '00000001' + '00000001' + '63' + '00000004' + '00000102',
    );
  });

  it('is injective across field boundaries', () => {
    const a = encodePqContext({ ...BASE_CONTEXT, network: 'ab', credentialId: 'c' });
    const b = encodePqContext({ ...BASE_CONTEXT, network: 'a', credentialId: 'bc' });
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    expect(bytesToHex(encodePqContext({ ...BASE_CONTEXT, accountIndex: 1 }))).not.toBe(
      bytesToHex(encodePqContext({ ...BASE_CONTEXT, generation: 1, accountIndex: 0 })),
    );
  });

  it('encodes multi-byte UTF-8 and the u32 extremes', () => {
    const enc = encodePqContext({ network: 'réseau', accountIndex: 0xffffffff, credentialId: '日本', generation: 0 });
    expect(enc.length).toBe(4 + 7 + 4 + 4 + 4 + 6 + 4 + 4);
  });

  it.each([
    ['empty network', { ...BASE_CONTEXT, network: '' }, 'network'],
    ['oversized network', { ...BASE_CONTEXT, network: 'n'.repeat(257) }, 'network'],
    ['non-string network', { ...BASE_CONTEXT, network: 5 as unknown as string }, 'network'],
    ['lone surrogate network', { ...BASE_CONTEXT, network: 'a\uD800' }, 'network'],
    ['empty credentialId', { ...BASE_CONTEXT, credentialId: '' }, 'credentialId'],
    ['oversized credentialId', { ...BASE_CONTEXT, credentialId: 'c'.repeat(1025) }, 'credentialId'],
    ['negative accountIndex', { ...BASE_CONTEXT, accountIndex: -1 }, 'accountIndex'],
    ['fractional accountIndex', { ...BASE_CONTEXT, accountIndex: 1.5 }, 'accountIndex'],
    ['NaN accountIndex', { ...BASE_CONTEXT, accountIndex: NaN }, 'accountIndex'],
    ['accountIndex above u32', { ...BASE_CONTEXT, accountIndex: 2 ** 32 }, 'accountIndex'],
    ['string generation', { ...BASE_CONTEXT, generation: '1' as unknown as number }, 'generation'],
    ['generation above u32', { ...BASE_CONTEXT, generation: 2 ** 32 }, 'generation'],
  ])('rejects %s', (_name, context, field) => {
    expect(() => encodePqContext(context)).toThrow(field);
  });

  it('rejects a missing context and never echoes field values', () => {
    expect(() => encodePqContext(undefined as never)).toThrow('object is required');
    try {
      encodePqContext({ ...BASE_CONTEXT, credentialId: 'x'.repeat(2000) });
    } catch (error) {
      expect((error as Error).message).not.toContain('xxxx');
    }
  });
});
