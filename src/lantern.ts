/**
 * Lantern ballot suite (`@digitaldefiance/express-suite-voting/lantern`).
 * EXPERIMENTAL: refuses polls marked as real elections.
 *
 * Lantern is pq-crypto's post-quantum additively homomorphic encryption.
 * Voting does not depend on pq-crypto: the host loads pq-crypto's `./ahe`
 * subpath (0.6.x) and passes the module to createLanternBallotSuite, with
 * the module's own parameter constant (AHE_PARAMS_U4608).
 *
 * Only the encryption is post-quantum. Lantern is not independently
 * reviewed; its proof items are open (see the pq-crypto Lantern review).
 * Every ballot carries a validity proof bound to the contest manifest and
 * the voter, every tally decryption is charged to a durable ledger, and
 * threshold keys support at most params.maxParties (8) trustees. Ranked
 * choice, STV, STAR and the other non-additive methods stay on the
 * Paillier suite.
 */
export * from './lib/lantern/index.js';
