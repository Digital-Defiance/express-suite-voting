/**
 * Winner logic for every voting method, as pure functions over decrypted
 * totals or decrypted rankings. Suite talliers decrypt; these functions
 * decide. Shared by the Paillier tallier and the Lantern tallier.
 */
import { VotingMethod } from './enumerations/index.js';
import type { PollResults, RoundResult } from './interfaces/index.js';

/** Poll metadata the result functions need. */
export interface MethodResultMeta {
  readonly method: VotingMethod;
  readonly choices: ReadonlyArray<string>;
  readonly voterCount: number;
}

/**
 * Most-total-wins result (Plurality, Approval, Weighted, Borda, Score,
 * YesNo, YesNoAbstain, Supermajority). A tie yields `winners`.
 */
export function additiveResult(
  meta: MethodResultMeta,
  tallies: bigint[],
): PollResults {
  const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
  const winners = tallies
    .map((v, i) => (v === maxVotes ? i : -1))
    .filter((i) => i >= 0);
  return {
    method: meta.method,
    choices: [...meta.choices],
    winner: winners.length === 1 ? winners[0] : undefined,
    winners: winners.length > 1 ? winners : undefined,
    tallies,
    voterCount: meta.voterCount,
  };
}

/** Consensus: every choice with at least 95% of the ballots wins. */
export function consensusResult(
  meta: MethodResultMeta,
  tallies: bigint[],
  ballotCount: number,
): PollResults {
  const threshold = (BigInt(ballotCount) * 95n) / 100n;
  const winners = tallies
    .map((v, i) => (v >= threshold ? i : -1))
    .filter((i) => i >= 0);
  return {
    method: VotingMethod.Consensus,
    choices: [...meta.choices],
    winner: winners.length === 1 ? winners[0] : undefined,
    winners: winners.length > 0 ? winners : undefined,
    tallies,
    voterCount: meta.voterCount,
  };
}

/** Two-round: a majority wins round 1, else the top two go to round 2. */
export function twoRoundResult(
  meta: MethodResultMeta,
  tallies: bigint[],
): PollResults {
  const choiceCount = meta.choices.length;
  const rounds: RoundResult[] = [];
  const totalVotes = tallies.reduce((sum, v) => sum + v, 0n);
  const majority = totalVotes / 2n;
  rounds.push({ round: 1, tallies: [...tallies] });
  const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
  if (maxVotes > majority) {
    const winner = tallies.findIndex((v) => v === maxVotes);
    rounds[0].winner = winner;
    return {
      method: VotingMethod.TwoRound,
      choices: [...meta.choices],
      winner,
      rounds,
      tallies,
      voterCount: meta.voterCount,
    };
  }
  // Round 2: top 2 candidates (simulated - would need an actual second poll)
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
    choices: [...meta.choices],
    winner,
    rounds,
    tallies: runoffTallies,
    voterCount: meta.voterCount,
  };
}

/** STAR: the two highest score totals go to the automatic runoff. */
export function starFinalists(scores: readonly bigint[]): [number, number] {
  const sorted = scores
    .map((s, i) => ({ score: s, index: i }))
    .sort((a, b) => (b.score > a.score ? 1 : -1));
  return [sorted[0].index, sorted[1].index];
}

/**
 * STAR result from the score totals and, per ballot, the scores the ballot
 * gave the two finalists (in finalist order).
 */
export function starResult(
  meta: MethodResultMeta,
  scores: bigint[],
  finalists: readonly [number, number],
  finalistScores: readonly (readonly [bigint, bigint])[],
): PollResults {
  const choiceCount = meta.choices.length;
  const rounds: RoundResult[] = [{ round: 1, tallies: [...scores] }];
  const runoffTallies = new Array(choiceCount).fill(0n) as bigint[];
  for (const [score0, score1] of finalistScores) {
    if (score0 > score1) {
      runoffTallies[finalists[0]]++;
    } else if (score1 > score0) {
      runoffTallies[finalists[1]]++;
    }
  }
  const winner =
    runoffTallies[finalists[0]] >= runoffTallies[finalists[1]]
      ? finalists[0]
      : finalists[1];
  rounds.push({ round: 2, tallies: runoffTallies, winner });
  return {
    method: VotingMethod.STAR,
    choices: [...meta.choices],
    winner,
    rounds,
    tallies: runoffTallies,
    voterCount: meta.voterCount,
  };
}

/**
 * Converts one ballot's per-choice rank positions (1-indexed, 0 = unranked)
 * into the ordered list of ranked choices.
 */
export function rankingFromPositions(positions: readonly bigint[]): number[] {
  const ranked: { choice: number; rank: number }[] = [];
  positions.forEach((p, choice) => {
    const rank = Number(p);
    if (rank > 0) ranked.push({ choice, rank });
  });
  ranked.sort((a, b) => a.rank - b.rank);
  return ranked.map((rc) => rc.choice);
}

/** First-choice counts, skipping eliminated candidates. */
export function countFirstChoices(
  rankings: readonly (readonly number[])[],
  eliminated: ReadonlySet<number>,
  choiceCount: number,
): bigint[] {
  const tallies = new Array(choiceCount).fill(0n) as bigint[];
  for (const ranking of rankings) {
    for (const choice of ranking) {
      if (!eliminated.has(choice)) {
        tallies[choice]++;
        break;
      }
    }
  }
  return tallies;
}

/** Instant-runoff voting over decrypted rankings. */
export function rankedChoiceResult(
  meta: MethodResultMeta,
  rankings: readonly (readonly number[])[],
): PollResults {
  const choiceCount = meta.choices.length;
  const rounds: RoundResult[] = [];
  const eliminated = new Set<number>();
  let round = 0;
  while (true) {
    round++;
    const tallies = countFirstChoices(rankings, eliminated, choiceCount);
    const totalVotes = tallies.reduce((sum, v) => sum + v, 0n);
    const majority = totalVotes / 2n;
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
    if (maxVotes > majority && topCandidates.length === 1) {
      rounds[rounds.length - 1].winner = topCandidates[0];
      return {
        method: VotingMethod.RankedChoice,
        choices: [...meta.choices],
        winner: topCandidates[0],
        eliminated: Array.from(eliminated),
        rounds,
        tallies,
        voterCount: meta.voterCount,
      };
    }
    const remaining = choiceCount - eliminated.size;
    if (remaining === 1) {
      const winner = tallies.findIndex((_, i) => !eliminated.has(i));
      rounds[rounds.length - 1].winner = winner;
      return {
        method: VotingMethod.RankedChoice,
        choices: [...meta.choices],
        winner,
        eliminated: Array.from(eliminated),
        rounds,
        tallies,
        voterCount: meta.voterCount,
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
  const finalTallies = countFirstChoices(rankings, eliminated, choiceCount);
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
    choices: [...meta.choices],
    winner,
    eliminated: Array.from(eliminated),
    rounds,
    tallies: finalTallies,
    voterCount: meta.voterCount,
  };
}

/** Single transferable vote (3 seats by default, Droop quota). */
export function stvResult(
  meta: MethodResultMeta,
  rankings: readonly (readonly number[])[],
  ballotCount: number,
): PollResults {
  const choiceCount = meta.choices.length;
  const rounds: RoundResult[] = [];
  const eliminated = new Set<number>();
  const winners: number[] = [];
  const seatsToFill = Math.min(3, choiceCount);
  const quota = BigInt(ballotCount) / BigInt(seatsToFill + 1) + 1n;
  let round = 0;
  while (winners.length < seatsToFill && eliminated.size < choiceCount) {
    round++;
    const tallies = countFirstChoices(rankings, eliminated, choiceCount);
    rounds.push({ round, tallies: [...tallies] });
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
    const remaining = tallies
      .map((v, i) =>
        !eliminated.has(i) && !winners.includes(i)
          ? { votes: v, index: i }
          : null,
      )
      .filter((x): x is { votes: bigint; index: number } => x !== null);
    if (remaining.length === 0) break;
    const minVotes = remaining.reduce(
      (min, x) => (x.votes < min ? x.votes : min),
      remaining[0].votes,
    );
    const toEliminate = remaining.find((x) => x.votes === minVotes)!.index;
    eliminated.add(toEliminate);
    rounds[rounds.length - 1].eliminated = toEliminate;
  }
  const finalTallies = new Array(choiceCount).fill(0n) as bigint[];
  winners.forEach((w) => (finalTallies[w] = 1n));
  return {
    method: VotingMethod.STV,
    choices: [...meta.choices],
    winners,
    eliminated: Array.from(eliminated),
    rounds,
    tallies: finalTallies,
    voterCount: meta.voterCount,
  };
}

/** Quadratic: each ballot's per-choice votes count squared. */
export function quadraticResult(
  meta: MethodResultMeta,
  perBallot: readonly (readonly bigint[])[],
): PollResults {
  const choiceCount = meta.choices.length;
  const tallies = new Array(choiceCount).fill(0n) as bigint[];
  for (const ballot of perBallot) {
    for (let i = 0; i < choiceCount; i++) {
      tallies[i] += ballot[i] * ballot[i];
    }
  }
  const maxVotes = tallies.reduce((max, v) => (v > max ? v : max), 0n);
  const winners = tallies
    .map((v, i) => (v === maxVotes ? i : -1))
    .filter((i) => i >= 0);
  return {
    method: VotingMethod.Quadratic,
    choices: [...meta.choices],
    winner: winners.length === 1 ? winners[0] : undefined,
    winners: winners.length > 1 ? winners : undefined,
    tallies,
    voterCount: meta.voterCount,
  };
}

/**
 * Consent-based: per-ballot signed values (1 support, 0 neutral, -1
 * objection). A choice wins when no ballot objects to it. `tallies` counts
 * support.
 */
export function consentBasedResult(
  meta: MethodResultMeta,
  perBallot: readonly (readonly bigint[])[],
): PollResults {
  const choiceCount = meta.choices.length;
  const tallies = new Array(choiceCount).fill(0n) as bigint[];
  const objections = new Array(choiceCount).fill(0n) as bigint[];
  for (const ballot of perBallot) {
    for (let i = 0; i < choiceCount; i++) {
      if (ballot[i] > 0n) {
        tallies[i]++;
      } else if (ballot[i] < 0n) {
        objections[i]++;
      }
    }
  }
  const winners = objections
    .map((obj, i) => (obj === 0n ? i : -1))
    .filter((i) => i >= 0);
  return {
    method: VotingMethod.ConsentBased,
    choices: [...meta.choices],
    winner: winners.length === 1 ? winners[0] : undefined,
    winners: winners.length > 0 ? winners : undefined,
    tallies,
    voterCount: meta.voterCount,
  };
}
