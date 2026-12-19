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
| `@digitaldefiance/express-suite-voting/lantern` | **Experimental** Lantern ballot suite (suite 2) over an injected pq-crypto `./ahe` module: `createLanternBallotSuite`, `generateLanternPollKeys`, `LanternPollTallier`, `LanternThresholdTally`, encoding and decryption plans. Refuses polls marked as real elections. |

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

## Lantern suite (experimental)

`@digitaldefiance/express-suite-voting/lantern` tallies polls with Lantern, the unstructured-LWE
additively homomorphic encryption in `@digitaldefiance/express-suite-pq-crypto/ahe` (0.6.x).
Voting does not depend on pq-crypto: the host loads the module and injects it.

```ts
import * as ahe from '@digitaldefiance/express-suite-pq-crypto/ahe';
import { Poll, VoteEncoder, createContest, signContestManifest, expectedBallotContext,
  finalizeContestBallots, approveFinalizedList, VotingMethod } from '@digitaldefiance/express-suite-voting';
import { createLanternBallotSuite, generateLanternPollKeys, lanternCountLimit,
  LanternPollTallier } from '@digitaldefiance/express-suite-voting/lantern';

const suite = createLanternBallotSuite(ahe, { params: ahe.AHE_PARAMS_U4608 });
const keys = generateLanternPollKeys(suite); // random, per poll
const manifest = signContestManifest(authority, createContest({
  electionId, contestId: pollIdBytes, choices, method: VotingMethod.Plurality,
  maxCountedBallots: 10_000, pollKey: keys.pollKey, countLimit: lanternCountLimit(suite),
}));
const poll = new Poll(pollId, choices, VotingMethod.Plurality, authority, keys.pollKey,
  { signedManifest: manifest });

// Each ballot is proven for its voter and this manifest.
const encoder = new VoteEncoder(keys.pollKey, {
  plan: poll.encodingPlan,
  ballotContext: expectedBallotContext(poll.manifestDigest!, voter.idBytes),
});
poll.vote(voter, encoder.encodePlurality(0, choices.length));

poll.close();
const list = finalizeContestBallots(manifest, [poll.getShardBallots('precinct-1')], authority);
const approval = approveFinalizedList(list, { index: 0, sign: (d) => authority.sign(d) });
const tallier = new LanternPollTallier(suite, keys, durableLedger);
const results = await tallier.tallyFinalized(list, [approval],
  new Map([[0, (s, d) => authority.verify(s, d)]]));
tallier.dispose(); // zeroes the secret seed
```

What to know before using it:

- **Not for real elections.** Lantern is experimental and has not been independently
  reviewed; the open proof items are listed in pq-crypto's Lantern review. The suite throws
  `BallotSuiteError(SuiteRefusesRealElection)` for every poll created with
  `realElection: true`, before any other check.
- **Post-quantum only for the encryption.** Receipts, manifest signatures and list approvals
  use the host's signing keys; the Paillier suite stays classical, not post-quantum.
- **Methods:** Plurality, YesNo, YesNoAbstain, Supermajority, Approval, Score, Weighted and
  Borda. Ranked choice, STV, STAR, two-round, Quadratic, Consensus and ConsentBased stay on
  the Paillier suite.
- **One proven ciphertext per ballot.** pq-crypto 0.6 decrypts only tallies of ballots with
  validity proofs, so a ballot holds at most `slots / 2` choices (16 at U4608). Each proof is
  bound to `expectedBallotContext(manifestDigest, voterKey)`; the poll verifies it at cast time
  and refuses repeated ciphertexts. A Lantern poll needs a signed contest manifest.
- **Count limit.** `maxCountedBallots × min(perCounterCap, maxSum)` must stay below 2^32 − 1
  and `maxCountedBallots` at most `params.maxWeight` (2^20). Voting and pq-crypto's
  `validateBallotRule` both check it when the poll is created.
- **Decryption budget.** Every decryption is charged to a durable ledger you supply
  (`LanternLedger`). One full-weight tally costs 2^32 units; a key holds 16 of them, a share
  of a t-of-N key `floor(16 / (N − t + 1))`. `planLanternDecryption` reports how many tallies
  fit; one final tally is always reserved and the rest is the interval-tally cap.
- **Threshold keys** come from the trustees' dealerless pq-crypto ceremony.
  `LanternThresholdTally` accepts its public key, verification keys and the trustees'
  finalized-list verifiers (`approvers`), supports at most `params.maxParties` (8) trustees,
  checks every partial decryption and names the trustees whose partials fail. Each trustee's
  `partialDecrypt` takes the finalized list and its approvals, checks them against the bound
  approvers and rebuilds the tally itself, so a coordinator cannot have trustees decrypt a
  tally of its choosing.
- **Tallies are process-local.** Lantern tally handles cannot be checkpointed; persist the
  ballots instead.
