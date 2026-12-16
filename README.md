# @digitaldefiance/express-suite-voting

Paillier homomorphic voting for Express Suite: polls, ballots, tallying, hierarchical
aggregation, threshold (k-of-n guardian) decryption, audit logs, bulletin boards and
instance-isolated Paillier keys.

```sh
npm install @digitaldefiance/express-suite-voting
```

ESM only. Node.js 20.19+ and current browsers.

**CommonJS consumers must use `import()`, not `require()`.** Node's `require(esm)` refuses any
ES module graph that contains a top-level await, and paillier-bigint's Node ESM build reaches
one (in bigint-crypto-utils). `require('@digitaldefiance/express-suite-voting')` and its
subpaths therefore throw `ERR_REQUIRE_ASYNC_MODULE`. Load the package with
`await import('@digitaldefiance/express-suite-voting/ecies')` (or the entry you need), as
ecies-lib and node-ecies-lib 6.0.1 do. ES modules and bundlers can use a static `import`.

## Entry points

| Import | Contents |
| --- | --- |
| `@digitaldefiance/express-suite-voting` | Runtime-neutral core (Uint8Array; async key derivation): `Poll`, `PollFactory`, `VoteEncoder`, `PollTallier`, aggregators, threshold module, `VotingService` (async), isolated keys, `VotingError` and `VotingErrorType`, the `VOTING` constants, structural host interfaces. |
| `@digitaldefiance/express-suite-voting/node` | Node.js additions: synchronous `VotingService` (node:crypto, Buffer), Buffer isolated keys, disk persistence (`NodeVoteLogger`, `NodeCheckpointManager`), Buffer-typed bulletin board / audit log / event logger, Buffer threshold extensions, `VotingPoll`. |
| `@digitaldefiance/express-suite-voting/ecies` | ECIES key adapter: `deriveVotingKeysFromEcies` / `deriveVotingKeysFromECDH` (sync) and `...Async` (WebCrypto HKDF), `deriveVotingKeysFromSharedSecret`, structural `IEciesVotingBackend`. Keys match the frozen bridge vectors. |
| `@digitaldefiance/express-suite-voting/pq` | Post-quantum wallet adapter: `deriveVotingKeysFromPq(wallet, context)` over a structural `deriveSecret` wallet, `PqVotingAuthority`, `IPqVotingBackend`. |

## Dependency direction

The package is a leaf. It depends on `paillier-bigint`, `@noble/hashes` and `@noble/curves`
only, and must not depend on `@digitaldefiance/ecies-lib`, `@digitaldefiance/node-ecies-lib`
or `@digitaldefiance/express-suite-pq-crypto` (enforced by `dependency-direction.spec.ts`).
Hosts supply members through the structural interfaces `IVotingAuthority`, `IVotingVoter`
and `IVotingIdProvider`.

## Security note

Paillier encryption, threshold decryption, receipts and proofs are classical, not post-quantum.
See `docs/DERIVATION_AND_SECURITY.md` for the exact derivation formulas, the effective entropy
bound and this statement in full, `docs/PAILLIER_BRIDGE_KEY_DERIVATION.md` for the design paper, `docs/RECONCILIATION.md` for how
the former ecies-lib and node-ecies-lib forks were merged, and `docs/VOTING_SYSTEM.md` for
the full voting system guide.

Paillier private keys (λ and μ) are JavaScript BigInts, which cannot be overwritten or erased.
`unloadVotingPrivateKey()` (on `PqVotingAuthority` and on the ECIES `Member`) only drops the
reference, so the key stays in memory until it is garbage-collected. The byte intermediates of
the derivation are zeroed after use: the private-key copies, the ECDH shared point, the HKDF
seed, the wallet secret, PRK and OKM of the `/pq` path, and the DRBG state.
