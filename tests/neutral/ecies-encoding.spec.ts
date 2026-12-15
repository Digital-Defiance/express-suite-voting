/** Key-encoding edge cases of the ECIES adapter (cheap: no key generation unless noted). */
import { describe, expect, it } from '@jest/globals';
import { secp256k1 } from '@noble/curves/secp256k1';
import vectors from '../fixtures/bridge-vectors.json';
import {
  computeEcdhSharedPoint,
  deriveVotingKeysFromECDH,
  deriveVotingKeysFromECDHAsync,
  deriveVotingKeysFromEcies,
  deriveVotingKeysFromSharedSecret,
} from '../../src/ecies.js';
import { bytesToHex, hexToBytes } from './helpers.js';

const v = (vectors as unknown as Array<{
  stage1_ecdh: { privateKey: string; publicKey_uncompressed: string; sharedSecret: string };
}>)[0].stage1_ecdh;
const priv = hexToBytes(v.privateKey);
const pubFull = hexToBytes(v.publicKey_uncompressed);
const pubCompressed = secp256k1.getPublicKey(priv, true);
const pubRaw = pubFull.subarray(1);

describe('ECIES key encodings', () => {
  it('accepts 33-byte compressed, 64-byte raw and 65-byte uncompressed public keys', () => {
    expect(pubFull).toHaveLength(65);
    expect(pubCompressed).toHaveLength(33);
    expect(pubRaw).toHaveLength(64);
    for (const pub of [pubFull, pubCompressed, pubRaw]) {
      expect(bytesToHex(computeEcdhSharedPoint(priv, pub))).toBe(v.sharedSecret);
    }
  });

  it('left-pads a 31-byte private key to 32 bytes', () => {
    const leadingZero = new Uint8Array(32);
    leadingZero.set(priv.subarray(1), 1);
    expect(leadingZero[0]).toBe(0);
    const pub = secp256k1.getPublicKey(leadingZero, false);
    const from32 = computeEcdhSharedPoint(leadingZero, pub);
    const from31 = computeEcdhSharedPoint(leadingZero.subarray(1), pub);
    expect(bytesToHex(from31)).toBe(bytesToHex(from32));
  });

  it('does not modify the caller key material', () => {
    const privCopy = new Uint8Array(priv);
    const short = priv.slice(0, 31);
    const shortCopy = new Uint8Array(short);
    computeEcdhSharedPoint(privCopy, pubFull);
    try { computeEcdhSharedPoint(short, pubFull); } catch { /* wrong point is fine */ }
    expect(privCopy).toEqual(priv);
    expect(short).toEqual(shortCopy);
  });

  it('rejects bad private key lengths and missing keys', () => {
    expect(() => computeEcdhSharedPoint(new Uint8Array(0), pubFull)).toThrow('ECDH private key is required');
    expect(() => computeEcdhSharedPoint(new Uint8Array(30), pubFull)).toThrow('expected 31-32 bytes, got 30');
    expect(() => computeEcdhSharedPoint(new Uint8Array(33), pubFull)).toThrow('expected 31-32 bytes, got 33');
    expect(() => computeEcdhSharedPoint(priv, new Uint8Array(0))).toThrow('ECDH public key is required');
  });

  it('rejects bad public key lengths and a 65-byte key without the 0x04 prefix', () => {
    expect(() => computeEcdhSharedPoint(priv, new Uint8Array(32))).toThrow('Invalid public key length');
    expect(() => computeEcdhSharedPoint(priv, new Uint8Array(66))).toThrow('Invalid public key length');
    const wrongPrefix = new Uint8Array(pubFull);
    wrongPrefix[0] = 0x05;
    expect(() => computeEcdhSharedPoint(priv, wrongPrefix)).toThrow('Invalid public key length');
  });

  it('rejects a point that is not on the curve', () => {
    const offCurve = new Uint8Array(pubFull);
    offCurve[64] ^= 0x01;
    expect(() => computeEcdhSharedPoint(priv, offCurve)).toThrow();
  });

  it('rejects shared secrets that are not a 65-byte uncompressed point', () => {
    expect(() => deriveVotingKeysFromSharedSecret(new Uint8Array(32))).toThrow('65-byte uncompressed point');
    const noPrefix = hexToBytes(v.sharedSecret);
    noPrefix[0] = 0x02;
    expect(() => deriveVotingKeysFromSharedSecret(noPrefix)).toThrow('65-byte uncompressed point');
  });

  it('rejects an identity without a private key', () => {
    expect(() => deriveVotingKeysFromEcies({ publicKey: pubFull })).toThrow('ECDH private key is required');
  });

  it('applies key-generation limits through the options', async () => {
    expect(() => deriveVotingKeysFromECDH(priv, pubFull, { keypairBitLength: 1024 })).toThrow('at least 2048');
    expect(() => deriveVotingKeysFromECDH(priv, pubFull, { primeTestIterations: 8 })).toThrow('at least 64');
    await expect(deriveVotingKeysFromECDHAsync(priv, pubFull, { keypairBitLength: 2049 })).rejects.toThrow('must be even');
  });

  it('sync equals async at 2048 bits, and info/salt change the result', async () => {
    const opts = { keypairBitLength: 2048, primeTestIterations: 64 };
    const a = deriveVotingKeysFromECDH(priv, pubFull, opts);
    const b = await deriveVotingKeysFromECDHAsync(priv, pubFull, opts);
    expect(b.publicKey.n).toBe(a.publicKey.n);
    expect(b.privateKey.lambda).toBe(a.privateKey.lambda);
    expect([2047, 2048]).toContain(a.publicKey.n.toString(2).length);
    const other = deriveVotingKeysFromECDH(priv, pubFull, { ...opts, hkdfInfo: 'Other' });
    expect(other.publicKey.n).not.toBe(a.publicKey.n);
    const salted = deriveVotingKeysFromECDH(priv, pubFull, { ...opts, salt: new Uint8Array(64).fill(7) });
    expect(salted.publicKey.n).not.toBe(a.publicKey.n);
    const explicitZero = deriveVotingKeysFromECDH(priv, pubFull, { ...opts, salt: new Uint8Array(64) });
    expect(explicitZero.publicKey.n).toBe(a.publicKey.n);
  });
});
