/**
 * Poll Tallier - holds the poll's Paillier private key, decrypts results.
 * Separate from Poll to enforce role separation.
 *
 * Additive methods are tallied homomorphically: the tallier adds every
 * ballot per choice and decrypts only the per-choice totals. Ranked choice,
 * STV, the STAR runoff, Quadratic and ConsentBased still decrypt ballots
 * one by one (Paillier path only).
 */
import type { PrivateKey, PublicKey } from 'paillier-bigint';
import { IVotingAuthority, PlatformID } from './interfaces/platform.js';
import { VotingMethod } from './enumerations/index.js';
import type { EncryptedVote, IPollTallier, PollResults } from './interfaces/index.js';
import type { IPoll } from './interfaces/index.js';
import {
  additiveResult,
  consensusResult,
  consentBasedResult,
  quadraticResult,
  rankedChoiceResult,
  rankingFromPositions,
  starFinalists,
  starResult,
  stvResult,
  twoRoundResult,
  type MethodResultMeta,
} from './method-results.js';
import { BallotSuiteId } from './suites/ballot-suite-id.js';
import { BallotSuiteError, BallotSuiteErrorType } from './suites/errors.js';
import { paillierSuite } from './suites/paillier-suite.js';

export class PollTallier<
  TID extends PlatformID = Uint8Array,
> implements IPollTallier<TID> {
  /**
   * @param _authority - the election authority (kept for API compatibility;
   *   its member voting keys are not used)
   * @param privateKey - the poll's Paillier private key
   * @param publicKey - the poll's Paillier public key
   */
  constructor(
    private readonly _authority: IVotingAuthority<TID>,
    private readonly privateKey: PrivateKey,
    private readonly publicKey: PublicKey,
  ) {
    if (!privateKey) {
      throw new Error('private key must be provided');
    }
    if (!publicKey) {
      throw new Error('public key must be provided');
    }
  }

  /**
   * Tally votes and determine winner(s)
   * Can only be called after poll is closed
   */
  tally(poll: IPoll<TID>): PollResults {
    if (!poll.isClosed) throw new Error('Poll must be closed');
    if (poll.ballotSuite !== undefined && poll.ballotSuite !== BallotSuiteId.Paillier) {
      throw new BallotSuiteError(
        BallotSuiteErrorType.WrongSuite,
        'PollTallier tallies Paillier polls only',
      );
    }
    const choiceCount = poll.choices.length;
    const ballots = this._parseAll(poll.getEncryptedVotes(), poll.method, choiceCount);
    const meta: MethodResultMeta = {
      method: poll.method,
      choices: poll.choices,
      voterCount: poll.voterCount,
    };
    switch (poll.method) {
      case VotingMethod.Plurality:
      case VotingMethod.Approval:
      case VotingMethod.Weighted:
      case VotingMethod.Borda:
      case VotingMethod.Score:
      case VotingMethod.YesNo:
      case VotingMethod.YesNoAbstain:
      case VotingMethod.Supermajority:
        return additiveResult(meta, this._decryptedSums(ballots, choiceCount));
      case VotingMethod.RankedChoice:
        return rankedChoiceResult(meta, this._decryptRankings(ballots));
      case VotingMethod.TwoRound:
        return twoRoundResult(meta, this._decryptedSums(ballots, choiceCount));
      case VotingMethod.STAR: {
        const scores = this._decryptedSums(ballots, choiceCount);
        const finalists = starFinalists(scores);
        const finalistScores = ballots.map(
          (b) =>
            [
              this._decryptOne(b[finalists[0]], false),
              this._decryptOne(b[finalists[1]], false),
            ] as const,
        );
        return starResult(meta, scores, finalists, finalistScores);
      }
      case VotingMethod.STV:
        return stvResult(meta, this._decryptRankings(ballots), ballots.length);
      case VotingMethod.Quadratic:
        return quadraticResult(
          meta,
          ballots.map((b) => b.map((c) => this._decryptOne(c, false))),
        );
      case VotingMethod.Consensus:
        return consensusResult(
          meta,
          this._decryptedSums(ballots, choiceCount),
          ballots.length,
        );
      case VotingMethod.ConsentBased:
        return consentBasedResult(
          meta,
          ballots.map((b) => b.map((c) => this._decryptOne(c, true))),
        );
      default:
        throw new Error(`Unknown voting method: ${poll.method}`);
    }
  }

  /**
   * Parses every ballot record through the Paillier suite before any
   * decryption. A malformed, foreign-suite or out-of-range ballot fails the
   * whole tally.
   */
  private _parseAll(
    votes: ReadonlyMap<string, EncryptedVote>,
    method: VotingMethod,
    choiceCount: number,
  ): bigint[][] {
    const plan = paillierSuite.planEncoding({ method, choiceCount });
    return Array.from(votes.values(), (record) =>
      paillierSuite.parseBallot(this.publicKey, plan, record),
    );
  }

  /**
   * Homomorphically adds every ballot per choice, then decrypts each choice's
   * total once. The tallier never decrypts an individual ballot, so it learns
   * only the totals: choiceCount decryptions regardless of the number of voters.
   */
  private _decryptedSums(ballots: readonly bigint[][], choiceCount: number): bigint[] {
    const sums: (bigint | undefined)[] = new Array(choiceCount).fill(undefined);
    for (const encrypted of ballots) {
      for (let i = 0; i < choiceCount; i++) {
        const acc = sums[i];
        sums[i] =
          acc === undefined
            ? encrypted[i]
            : this.publicKey.addition(acc, encrypted[i]);
      }
    }
    return sums.map((c) =>
      c === undefined ? 0n : (this.privateKey.decrypt(c) as bigint),
    );
  }

  /**
   * Decrypts one parsed ciphertext (multi-round and insecure methods only).
   * With `signed`, values above n/2 are read as negative (ConsentBased
   * objections are encoded as n - 1).
   */
  private _decryptOne(c: bigint, signed: boolean): bigint {
    const x = this.privateKey.decrypt(c) as bigint;
    const n = this.publicKey.n;
    return signed && x > n / 2n ? x - n : x;
  }

  private _decryptRankings(ballots: readonly bigint[][]): number[][] {
    return ballots.map((b) =>
      rankingFromPositions(b.map((c) => this._decryptOne(c, false))),
    );
  }
}
