/**
 * Poll Tallier - Holds private key, decrypts results
 * Separate from Poll to enforce role separation
 */
import type { PrivateKey, PublicKey } from 'paillier-bigint';
import { IVotingAuthority, PlatformID } from './interfaces/platform.js';
import { VotingMethod } from './enumerations/index.js';
import { IPollTallier, PollResults, RoundResult } from './interfaces/index.js';
import type { IPoll } from './interfaces/index.js';

export class PollTallier<
  TID extends PlatformID = Uint8Array,
> implements IPollTallier<TID> {
  constructor(
    private readonly __authority: IVotingAuthority<TID>,
    private readonly votingPrivateKey: PrivateKey,
    private readonly __votingPublicKey: PublicKey,
  ) {
    if (!__authority.votingPrivateKey) {
      throw new Error('Authority must have private key');
    }
  }

  /**
   * Tally votes and determine winner(s)
   * Can only be called after poll is closed
   */
  tally(poll: IPoll<TID>): PollResults {
    if (!poll.isClosed) throw new Error('Poll must be closed');

    const votes = poll.getEncryptedVotes();
    const choiceCount = poll.choices.length;

    switch (poll.method) {
      case VotingMethod.Plurality:
      case VotingMethod.Approval:
      case VotingMethod.Weighted:
        return this._tallyAdditive(poll, votes, choiceCount);

      case VotingMethod.Borda:
      case VotingMethod.Score:
        return this._tallyScored(poll, votes, choiceCount);

      case VotingMethod.YesNo:
      case VotingMethod.YesNoAbstain:
      case VotingMethod.Supermajority:
        return this._tallyYesNo(poll, votes, choiceCount);

      case VotingMethod.RankedChoice:
        return this._tallyRankedChoice(poll, votes, choiceCount);

      case VotingMethod.TwoRound:
        return this._tallyTwoRound(poll, votes, choiceCount);

      case VotingMethod.STAR:
        return this._tallySTAR(poll, votes, choiceCount);

      case VotingMethod.STV:
        return this._tallySTV(poll, votes, choiceCount);

      case VotingMethod.Quadratic:
        return this._tallyQuadratic(poll, votes, choiceCount);

      case VotingMethod.Consensus:
        return this._tallyConsensus(poll, votes, choiceCount);

      case VotingMethod.ConsentBased:
        return this._tallyConsentBased(poll, votes, choiceCount);

      default:
        throw new Error(`Unknown voting method: ${poll.method}`);
    }
  }

  private _tallyAdditive(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const tallies = this._decryptedSums(votes, choiceCount);

    const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
    const winners = tallies
      .map((v, i) => (v === maxVotes ? i : -1))
      .filter((i) => i >= 0);

    return {
      method: poll.method,
      choices: [...poll.choices],
      winner: winners.length === 1 ? winners[0] : undefined,
      winners: winners.length > 1 ? winners : undefined,
      tallies,
      voterCount: poll.voterCount,
    };
  }

  /**
   * Homomorphically adds every ballot per choice, then decrypts each choice's
   * total once. The tallier never decrypts an individual ballot, so it learns
   * only the totals: choiceCount decryptions regardless of the number of voters.
   */
  private _decryptedSums(
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): bigint[] {
    const sums: (bigint | undefined)[] = new Array(choiceCount).fill(undefined);
    for (const encrypted of votes.values()) {
      if (encrypted.length < choiceCount) {
        throw new Error('Encrypted vote has fewer entries than choices');
      }
      for (let i = 0; i < choiceCount; i++) {
        this._checkCiphertext(encrypted[i]);
        const acc = sums[i];
        sums[i] =
          acc === undefined
            ? encrypted[i]
            : this.__votingPublicKey.addition(acc, encrypted[i]);
      }
    }
    return sums.map((c) =>
      c === undefined ? 0n : (this.votingPrivateKey.decrypt(c) as bigint),
    );
  }

  /**
   * Rejects values that cannot be honest Paillier ciphertexts: non-bigints,
   * anything outside (0, n^2), and anything sharing a factor with n (which
   * would also leak the factorization). A tampered tally fails loudly.
   */
  private _checkCiphertext(c: unknown): asserts c is bigint {
    const n = this.__votingPublicKey.n;
    if (typeof c !== 'bigint' || c <= 0n || c >= n * n) {
      throw new Error('Invalid ciphertext in encrypted vote');
    }
    let a = c % n;
    let b = n;
    while (b !== 0n) [a, b] = [b, a % b];
    if (a !== 1n) throw new Error('Invalid ciphertext in encrypted vote');
  }

  /** Decrypts one validated ciphertext (multi-round and legacy paths only). */
  private _decryptOne(c: bigint): bigint {
    this._checkCiphertext(c);
    return this.votingPrivateKey.decrypt(c) as bigint;
  }

  private _tallyScored(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    return this._tallyAdditive(poll, votes, choiceCount);
  }

  private _tallyYesNo(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    return this._tallyAdditive(poll, votes, choiceCount);
  }

  /**
   * True Ranked Choice Voting (Instant Runoff)
   * Requires multiple rounds of elimination
   */
  private _tallyRankedChoice(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const rounds: RoundResult[] = [];
    const eliminated = new Set<number>();
    const rankings = this._decryptRankings(votes, choiceCount);

    let round = 0;
    while (true) {
      round++;
      const tallies = this._countFirstChoices(
        rankings,
        eliminated,
        choiceCount,
      );
      const totalVotes = tallies.reduce((sum, v) => sum + v, 0n);
      const majority = totalVotes / 2n;

      // Find max votes among non-eliminated candidates
      let maxVotes = 0n;
      for (let i = 0; i < choiceCount; i++) {
        if (!eliminated.has(i) && tallies[i] > maxVotes) {
          maxVotes = tallies[i];
        }
      }

      const topCandidates = tallies
        .map((v, i) => (!eliminated.has(i) && v === maxVotes ? i : -1))
        .filter((i) => i >= 0);

      rounds.push({
        round,
        tallies: [...tallies],
        eliminated: undefined,
        winner: undefined,
      });

      // Check for majority winner
      if (maxVotes > majority && topCandidates.length === 1) {
        rounds[rounds.length - 1].winner = topCandidates[0];
        return {
          method: VotingMethod.RankedChoice,
          choices: [...poll.choices],
          winner: topCandidates[0],
          eliminated: Array.from(eliminated),
          rounds,
          tallies,
          voterCount: poll.voterCount,
        };
      }

      // Check if only one candidate remains
      const remaining = choiceCount - eliminated.size;
      if (remaining === 1) {
        const winner = tallies.findIndex((_, i) => !eliminated.has(i));
        rounds[rounds.length - 1].winner = winner;
        return {
          method: VotingMethod.RankedChoice,
          choices: [...poll.choices],
          winner,
          eliminated: Array.from(eliminated),
          rounds,
          tallies,
          voterCount: poll.voterCount,
        };
      }

      // Eliminate candidate with fewest votes (highest index breaks ties)
      let minVotes = totalVotes;
      let toEliminate = -1;
      for (let i = choiceCount - 1; i >= 0; i--) {
        if (!eliminated.has(i) && tallies[i] <= minVotes) {
          minVotes = tallies[i];
          toEliminate = i;
        }
      }

      if (toEliminate === -1) break; // Safety check

      eliminated.add(toEliminate);
      rounds[rounds.length - 1].eliminated = toEliminate;
    }

    // Fallback: return current leader
    const finalTallies = this._countFirstChoices(
      rankings,
      eliminated,
      choiceCount,
    );
    let maxVotes = 0n;
    let winner = 0;
    for (let i = 0; i < choiceCount; i++) {
      if (!eliminated.has(i) && finalTallies[i] > maxVotes) {
        maxVotes = finalTallies[i];
        winner = i;
      }
    }

    return {
      method: VotingMethod.RankedChoice,
      choices: [...poll.choices],
      winner,
      eliminated: Array.from(eliminated),
      rounds,
      tallies: finalTallies,
      voterCount: poll.voterCount,
    };
  }

  private _decryptRankings(
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): number[][] {
    const rankings: number[][] = [];

    for (const encrypted of votes.values()) {
      const rankedChoices: { choice: number; rank: number }[] = [];
      for (let i = 0; i < choiceCount; i++) {
        const rank = Number(this._decryptOne(encrypted[i]));
        if (rank > 0) {
          rankedChoices.push({ choice: i, rank });
        }
      }
      rankedChoices.sort((a, b) => a.rank - b.rank);
      rankings.push(rankedChoices.map((rc) => rc.choice));
    }

    return rankings;
  }

  private _countFirstChoices(
    rankings: number[][],
    eliminated: Set<number>,
    choiceCount: number,
  ): bigint[] {
    const tallies = new Array(choiceCount).fill(0n);

    for (const ranking of rankings) {
      // Find first non-eliminated choice
      for (const choice of ranking) {
        if (!eliminated.has(choice)) {
          tallies[choice]++;
          break;
        }
      }
    }

    return tallies;
  }

  private _tallyQuadratic(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const tallies = new Array(choiceCount).fill(0n) as bigint[];

    for (const encrypted of votes.values()) {
      for (let i = 0; i < choiceCount; i++) {
        const weight = this._decryptOne(encrypted[i]);
        tallies[i] += weight * weight; // Quadratic: cost = votes^2
      }
    }

    const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
    const winners = tallies
      .map((v, i) => (v === maxVotes ? i : -1))
      .filter((i) => i >= 0);

    return {
      method: VotingMethod.Quadratic,
      choices: [...poll.choices],
      winner: winners.length === 1 ? winners[0] : undefined,
      winners: winners.length > 1 ? winners : undefined,
      tallies,
      voterCount: poll.voterCount,
    };
  }

  private _tallyConsensus(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const totalVoters = BigInt(votes.size);
    const tallies = this._decryptedSums(votes, choiceCount);

    // Consensus requires unanimous or near-unanimous (95%+)
    const threshold = (totalVoters * 95n) / 100n;
    const winners = tallies
      .map((v, i) => (v >= threshold ? i : -1))
      .filter((i) => i >= 0);

    return {
      method: VotingMethod.Consensus,
      choices: [...poll.choices],
      winner: winners.length === 1 ? winners[0] : undefined,
      winners: winners.length > 0 ? winners : undefined,
      tallies,
      voterCount: poll.voterCount,
    };
  }

  private _tallyConsentBased(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const tallies = new Array(choiceCount).fill(0n) as bigint[];
    const objections = new Array(choiceCount).fill(0n) as bigint[];

    for (const encrypted of votes.values()) {
      for (let i = 0; i < choiceCount; i++) {
        const vote = this._decryptOne(encrypted[i]);
        if (vote > 0n) {
          tallies[i]++; // Support
        } else if (vote < 0n) {
          objections[i]++; // Strong objection
        }
      }
    }

    // Consent-based: no strong objections
    const winners = objections
      .map((obj, i) => (obj === 0n ? i : -1))
      .filter((i) => i >= 0);

    return {
      method: VotingMethod.ConsentBased,
      choices: [...poll.choices],
      winner: winners.length === 1 ? winners[0] : undefined,
      winners: winners.length > 0 ? winners : undefined,
      tallies,
      voterCount: poll.voterCount,
    };
  }

  private _tallyTwoRound(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const rounds: RoundResult[] = [];
    // Round 1: Count all votes (homomorphic sum, one decryption per choice)
    const tallies = this._decryptedSums(votes, choiceCount);

    const totalVotes = tallies.reduce((sum, v) => sum + v, 0n);
    const majority = totalVotes / 2n;

    rounds.push({ round: 1, tallies: [...tallies] });

    // Check for majority winner
    const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
    if (maxVotes > majority) {
      const winner = tallies.findIndex((v) => v === maxVotes);
      rounds[0].winner = winner;
      return {
        method: VotingMethod.TwoRound,
        choices: [...poll.choices],
        winner,
        rounds,
        tallies,
        voterCount: poll.voterCount,
      };
    }

    // Round 2: Top 2 candidates (simulated - would need actual second poll)
    const sorted = tallies
      .map((v, i) => ({ votes: v, index: i }))
      .sort((a, b) => (b.votes > a.votes ? 1 : -1));

    const top2 = [sorted[0].index, sorted[1].index];
    const runoffTallies = new Array(choiceCount).fill(0n) as bigint[];
    runoffTallies[top2[0]] = sorted[0].votes;
    runoffTallies[top2[1]] = sorted[1].votes;

    const winner = sorted[0].index;
    rounds.push({ round: 2, tallies: runoffTallies, winner });

    return {
      method: VotingMethod.TwoRound,
      choices: [...poll.choices],
      winner,
      rounds,
      tallies: runoffTallies,
      voterCount: poll.voterCount,
    };
  }

  private _tallySTAR(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const rounds: RoundResult[] = [];
    // Round 1: Score voting - homomorphic sum of all scores
    const scores = this._decryptedSums(votes, choiceCount);

    rounds.push({ round: 1, tallies: [...scores] });

    // Find top 2 by score
    const sorted = scores
      .map((s, i) => ({ score: s, index: i }))
      .sort((a, b) => (b.score > a.score ? 1 : -1));

    const top2 = [sorted[0].index, sorted[1].index];

    // Round 2: Automatic runoff - count preferences between top 2
    const runoffTallies = new Array(choiceCount).fill(0n) as bigint[];

    for (const encrypted of votes.values()) {
      const score0 = this._decryptOne(encrypted[top2[0]]);
      const score1 = this._decryptOne(encrypted[top2[1]]);

      if (score0 > score1) {
        runoffTallies[top2[0]]++;
      } else if (score1 > score0) {
        runoffTallies[top2[1]]++;
      }
    }

    const winner =
      runoffTallies[top2[0]] >= runoffTallies[top2[1]] ? top2[0] : top2[1];
    rounds.push({ round: 2, tallies: runoffTallies, winner });

    return {
      method: VotingMethod.STAR,
      choices: [...poll.choices],
      winner,
      rounds,
      tallies: runoffTallies,
      voterCount: poll.voterCount,
    };
  }

  private _tallySTV(
    poll: IPoll<TID>,
    votes: ReadonlyMap<string, readonly bigint[]>,
    choiceCount: number,
  ): PollResults {
    const rounds: RoundResult[] = [];
    const eliminated = new Set<number>();
    const winners: number[] = [];
    const rankings = this._decryptRankings(votes, choiceCount);
    const seatsToFill = Math.min(3, choiceCount); // Default 3 seats
    const quota = BigInt(votes.size) / BigInt(seatsToFill + 1) + 1n; // Droop quota

    let round = 0;
    while (winners.length < seatsToFill && eliminated.size < choiceCount) {
      round++;
      const tallies = this._countFirstChoices(
        rankings,
        eliminated,
        choiceCount,
      );

      rounds.push({ round, tallies: [...tallies] });

      // Check for candidates meeting quota
      const meetingQuota = tallies
        .map((v, i) =>
          !eliminated.has(i) && !winners.includes(i) && v >= quota ? i : -1,
        )
        .filter((i) => i >= 0);

      if (meetingQuota.length > 0) {
        winners.push(...meetingQuota);
        meetingQuota.forEach((i) => eliminated.add(i));
        rounds[rounds.length - 1].winner = meetingQuota[0];
        continue;
      }

      // No one meets quota - eliminate lowest
      const remaining = tallies
        .map((v, i) =>
          !eliminated.has(i) && !winners.includes(i)
            ? { votes: v, index: i }
            : null,
        )
        .filter((x) => x !== null);

      if (remaining.length === 0) break;

      const minVotes = remaining.reduce(
        (min, x) => (x!.votes < min ? x!.votes : min),
        remaining[0]!.votes,
      );
      const toEliminate = remaining.find((x) => x!.votes === minVotes)!.index;

      eliminated.add(toEliminate);
      rounds[rounds.length - 1].eliminated = toEliminate;
    }

    const finalTallies = new Array(choiceCount).fill(0n) as bigint[];
    winners.forEach((w) => (finalTallies[w] = 1n));

    return {
      method: VotingMethod.STV,
      choices: [...poll.choices],
      winners,
      eliminated: Array.from(eliminated),
      rounds,
      tallies: finalTallies,
      voterCount: poll.voterCount,
    };
  }
}
