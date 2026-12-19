# Reconciliation of the ecies-lib and node-ecies-lib voting forks

Rule: ecies-lib (`src/lib/voting`, the fuller fork) is the core; Node-only behavior is
ported into `src/node`. Old copies in the ecies packages stay until FEAT-003 removes them.

## Module decisions

| Module | Decision |
| --- | --- |
| poll-core, tallier, encoder, security, factory, hierarchical-aggregator, enumerations, interfaces, threshold/** | ecies-lib core. The node copies only specialised generics to `Buffer` and cast members; with structural interfaces they add nothing, so they are dropped. Buffer is a Uint8Array, so `Poll<Buffer>` works from the core. |
| factory | Core uses `authority.idProvider.generate()` for poll IDs. node-ecies-lib generated 16 random bytes. Behavior change for Node callers (FEAT-003 note). |
| bulletin-board, audit, event-logger | Core plus Node wrappers in `src/node` that return Buffer-typed fields, frozen lists, Buffer exports; `getVotes()` only exists in the Node wrapper. The core types now take `IVotingAuthority`; the Node wrappers no longer need the old `IMember` cast adapter. |
| persistent-state | Core `BatchVoteProcessor` stays; Node `BatchVoteProcessor` (loggers, checkpoints) and `NodeVoteLogger` / `NodeCheckpointManager` ported to `src/node`. |
| threshold | Core from ecies-lib. Node `ThresholdKeyGenerator`, `PartialDecryptionService`, `CeremonyCoordinator` (Buffer outputs) ported to `src/node/threshold`. Other node threshold wrappers (poll, factory, aggregators, audit log) were type-only and are dropped. |
| VotingPoll (`poll.ts`) | Ported to `src/node/poll.ts`. `ECIESService` and `Member` replaced by structural `IVotingPollCrypto`, `IVotingPollMember`. `getNodeRuntimeConfiguration().VOTING` replaced by the local `VOTING`. |
| voting.service | Browser/async variant is `src/lib/voting.service.ts`; Node sync variant is `src/node/voting.service.ts`. Both are unchanged algorithmically in this step; FEAT-002 moves key generation into one shared implementation. |
| isolated keys | Async Uint8Array classes in `src/lib`, sync Buffer classes in `src/node`. Interfaces in `src/lib/interfaces`. |
| `VotingError` | Plain `Error` subclass with `type`. Both forks used i18n `TypedHandleableError` with no registered translations, so no message text is lost. |
| VOTING constants | Identical in both forks; defined in `src/lib/interfaces/voting-consts.ts`. |

## Dropped (with reason)

- node `interfaces/voting-service.ts` (Buffer `IVotingService`) and `interfaces/voting-poll.ts`: unused and duplicated.
- `IECIESServiceWithVoting`: described `ECIESService.voting`, removed in FEAT-003.
- node `examples.ts` (pseudo-code in `console.log`) and `us-election-example.ts` (Member-coupled duplicate).
- Node `VotingPoll.newPollWithKeys` was removed in 2.0.0: it derived the Paillier key from an EC key. Use `VotingPoll.newPoll` with an explicit key pair.

## Specs

Moved and passing in voting: all core specs, `voting.service.spec` (both variants), isolated-key specs,
node persistence specs, Buffer threshold property spec, workflow integration spec (uses `TestMember`),
`safe-prime-benchmark`, plus the new `dependency-direction.spec.ts`.

Stay in the ecies packages until FEAT-003 (they need a real ECIES `Member`/`ECIESService`):
`poll.spec.ts` (VotingPoll), `cross-library-integration.spec.ts`, `tests/paillier-cross-platform.e2e.spec.ts`.

Dropped as moot after the merge (they compared the two forks): `enumerations.pbt`, `export-parity.pbt`,
`serialization-format-equivalence.pbt`, `cross-platform-encryption.pbt`, `buffer-type-substitution.pbt`, and the
Buffer-typed duplicates of the core specs.

`tests/scripts/generate-bridge-vectors.spec.ts` rewrites `bridge-vectors.json`; it was NOT moved. The fixture
is frozen and must never be regenerated.

## Test helpers

`src/lib/testing/` (not built, not exported): `TestMember` (secp256k1 signatures, 12-byte IDs, Paillier keys
from `VotingService`), `TestVoterPool`, a console-muting helper and the usage examples.
