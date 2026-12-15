# Key derivation and security notes

This document gives the exact formulas and parameters used to derive Paillier voting keys, and states what is and is not post-quantum. The longer design paper is `PAILLIER_BRIDGE_KEY_DERIVATION.md`.

## Post-quantum status

The Paillier cryptosystem, threshold decryption, receipts and zero-knowledge or tally proofs in this package are classical, not post-quantum. Their security rests on the hardness of factoring a 3072-bit modulus (and related problems), which Shor's algorithm breaks on a large quantum computer.

The `/pq` entry point changes only where the key *seed* comes from: a post-quantum wallet instead of a secp256k1 key. The resulting Paillier keys, the ballots encrypted under them, partial decryptions and proofs stay classical. Signatures on receipts are post-quantum only if the host's authority signs with a post-quantum scheme, and only for the signature itself.

## Shared key generation

Both derivations end in `generatePaillierKeyPairFromSeed(seed)` (`src/lib/paillier-keygen.ts`). It is synchronous and uses only `@noble/hashes` and `paillier-bigint`.

1. HMAC-DRBG (NIST SP 800-90A) over HMAC-SHA512 is instantiated with `seed`: `K = 0x00 * 64`, `V = 0x01 * 64`, then `update(seed)`. It is the uniform bit source only. Output is used as is; nothing is reduced modulo anything or truncated.
2. `p`, then `q`, are drawn by rejection sampling. Each draw takes 192 bytes (1536 bits) from the DRBG, sets the top bit (exact 1536-bit length) and the low bit (odd), and rejects the candidate unless it passes:
   - a sieve over the primes below 256;
   - 12 fixed Miller-Rabin witnesses (the primes 2 to 37, mapped as `(w mod (n-2)) + 2`);
   - witnesses 13 to 256 derived as `HMAC-SHA256(key = UTF-8(hex(n)), data = UTF-8(hex(round)))`, interpreted as a big-endian integer `h`, with `a = (h mod (n-3)) + 2`.
   At most 10000 candidates are drawn per prime.
3. Checks: `p != q`; `|p - q| >= 2^768`; `gcd(n, lambda) = 1`.
4. `n = p*q` (3072 bits), `g = n + 1`, `lambda = lcm(p-1, q-1)`, `mu = (L(g^lambda mod n^2))^-1 mod n` with `L(x) = (x-1)/n`.
5. A fresh encryption of 42 must decrypt to 42.

The ECIES path accepts any `(p, q)` that passes these checks. The PQ path additionally redraws the pair (at most 64 times) until `n` has exactly 3072 bits, because a product of two 1536-bit numbers can have 3071 bits.

The ECIES path keeps accepting a 3071-bit `n` by owner decision. The original ecies-lib and node-ecies-lib code accepted it, and requiring 3072 bits would change the voting keys of every existing ECIES member whose key pair gives a 3071-bit product. Only `/pq` forces 3072 bits. The legacy vectors (see "Frozen vectors") include 3071-bit and 3072-bit cases.

## ECIES derivation (`/ecies`)

```
shared = ECDH_secp256k1(priv, pub)           full 65-byte uncompressed point 0x04 || X || Y
seed   = HKDF-SHA512(ikm = shared,
                     salt = 64 zero bytes,   also used when salt is empty or absent
                     info = "PaillierPrimeGen",
                     L    = 64)
keys   = generatePaillierKeyPairFromSeed(seed)
```

- Private key: 32 bytes, or 31 bytes (a dropped leading zero), left-padded to 32.
- Public key: 33 bytes (compressed), 64 bytes (raw `X || Y`, `0x04` is prepended) or 65 bytes (`0x04` prefix).
- `deriveVotingKeysFromECDH` / `deriveVotingKeysFromEcies` use `@noble/hashes` HKDF. The `Async` variants use WebCrypto HKDF-SHA512. The two give identical keys.
- `deriveVotingKeysFromSharedSecret(shared)` takes an already computed 65-byte point.
- The frozen vectors in `tests/fixtures/bridge-vectors.json` pin every stage: ECDH point, HKDF seed, DRBG initial state, `p`, `q`, `n`, `lambda`, `mu` and the key ID.
- Invalid keys are rejected with the same error messages as 5.x. One error class differs between the wrappers, as it did in 5.x: with a 33-byte public key, an out-of-range private key (zero, or at least the curve order) makes the sync functions throw a `RangeError` (5.x node used `createECDH().setPrivateKey`), while the `Async` functions throw an `Error` (5.x browser used `@noble/curves`).

Key ID: `SHA-256(UTF-8(hex(n) left-padded with zeros to 768 characters))`. Serialized keys use the BCVK v2 layout with a trailing SHA-256 checksum.

### Frozen vectors

Two fixtures pin the ECIES path. Neither is ever regenerated to make a test pass.

- `tests/fixtures/bridge-vectors.json`: the two stage-by-stage bridge vectors, moved unchanged from node-ecies-lib `tests/fixtures/bridge-vectors.json` at commit `30c25c9ff71d7ba2d7a6edb0f93cca46bff8b5ab` (SHA-256 `a40044b26ba295ca998bb3d9ce318e90e294e00b0a4cc9e30ec265d146f57347`). Checked by `tests/neutral/bridge-vectors.spec.ts`.
- `tests/fixtures/legacy-ecies-vectors.json`: produced by running the original code, ecies-lib `4a264c1cf4dca858593d12c5e38b3b4ab7ac7562` (tag `v5.2.3`, async browser) and node-ecies-lib `30c25c9ff71d7ba2d7a6edb0f93cca46bff8b5ab` (sync node), with `scripts/generate-legacy-ecies-vectors.ts`. The generator runs `git archive` copies of both commits from a temp dir, first checks that both old implementations reproduce the bridge vectors, and requires both to agree on every vector. It holds 9 valid vectors (self pairs, 31-byte private keys, a cross pair, all three public-key forms, 3071-bit and 3072-bit `n`), 36 HKDF vectors (null, empty and explicit salts) and 26 invalid-key vectors with the old error outcomes. Checked, sync and async, by `tests/neutral/legacy-ecies-vectors.spec.ts`. The old derivation API had no salt option, so `DeriveVotingKeysOptions.salt` has no legacy reference.

## Post-quantum derivation (`/pq`)

```
label  = "express-suite-voting/pq-paillier/v1"
ctx    = u32(len(network))      || network      (UTF-8, 1..256 bytes)
      || u32(4) || u32(accountIndex)
      || u32(len(credentialId)) || credentialId (UTF-8, 1..1024 bytes)
      || u32(4) || u32(generation)               all u32 big-endian
secret = wallet.deriveSecret(label, ctx, 32)
prk    = HKDF-Extract(SHA-512, salt = SHA-512(label), ikm = secret)
okm    = HKDF-Expand(SHA-512, prk, info = label || ctx, L = 64)
keys   = generatePaillierKeyPairFromSeed(okm), with the 3072-bit modulus requirement
```

- The wallet never exports a seed. It supplies `deriveSecret(domainLabel, context, length)`, which must be deterministic and bound to its own secret material, the label and the context.
- The real implementation is `PQUnlockedWalletHandle.deriveSecret` in `@digitaldefiance/express-suite-pq-crypto` 0.3.0 or later: HKDF-SHA512 over both wallet seeds, domain-separated by the label, the context and the output length. Pass the unlocked handle as the wallet; it satisfies `IPqSecretDeriver` structurally, so this package imports nothing from pq-crypto. pq-crypto's `src/lib/voting-pq-integration.spec.ts` checks the pair against frozen vectors.
- The secret must be a `Uint8Array` of exactly 32 bytes and must not be all-zero or constant. Wrong types, wrong lengths and constant secrets are rejected. The wallet secret, PRK and OKM are overwritten in a `finally` block. Error messages never contain secret bytes or context values.
- A different network, account index, credential ID, generation or wallet secret gives an unrelated modulus with no shared prime. Changing `generation` rotates the key.

## Effective entropy

Both derivations are reproducible functions of one short secret, so the keys are only as unpredictable as that secret, not as large as the 3072-bit modulus suggests:

- ECIES: at most 256 bits (the secp256k1 private key). The curve itself offers about 128 bits of security against a classical attacker.
- PQ: at most 256 bits (the 32-byte wallet secret). The 64-byte OKM is a PRF expansion of it and adds no entropy.

An attacker who recovers the secret recovers the Paillier private key. A classical attacker factoring `n` needs roughly 2^128 work, matching the 3072-bit modulus. Derived keys are recoverable from the secret, so they offer no forward secrecy.
