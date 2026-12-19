/**
 * The injected module: every LanternAheModule function exists on the real
 * pq-crypto `./ahe`, and the suite refuses incomplete modules and unsafe
 * parameter choices.
 */
import { describe, expect, it } from '@jest/globals';
import {
  assertLanternAheModule,
  createLanternBallotSuite,
  LANTERN_AHE_FUNCTIONS,
} from '../../src/lantern.js';
import { BallotSuiteId } from '../../src/lib/suites/ballot-suite-id.js';
import { ahe, lanternModule, TOY, toySuite } from './helpers.js';

describe('LanternAheModule conformance', () => {
  it('every function voting calls is a function on the real ./ahe module', () => {
    const real = ahe as unknown as Record<string, unknown>;
    for (const name of LANTERN_AHE_FUNCTIONS) {
      expect(typeof real[name]).toBe('function');
    }
    expect(() => assertLanternAheModule(ahe)).not.toThrow();
  });

  it('the list covers every key of the structural interface', () => {
    // A module built only from the listed names passes the runtime check.
    const subset = Object.fromEntries(
      LANTERN_AHE_FUNCTIONS.map((n) => [n, (ahe as unknown as Record<string, unknown>)[n]]),
    );
    expect(() => assertLanternAheModule(subset)).not.toThrow();
    expect(new Set(LANTERN_AHE_FUNCTIONS).size).toBe(LANTERN_AHE_FUNCTIONS.length);
  });

  it('a module missing a function is refused with its name', () => {
    const { aheTallyProvenBallots: _omit, ...partial } = lanternModule;
    expect(() => createLanternBallotSuite(partial as never, { params: TOY, allowInsecureTestParams: true })).toThrow(
      /aheTallyProvenBallots/,
    );
    expect(() => assertLanternAheModule(null)).toThrow(TypeError);
  });

  it('toy parameters need allowInsecureTestParams', () => {
    expect(() => createLanternBallotSuite(lanternModule, { params: TOY })).toThrow(/tests only/);
  });

  it('production parameters are Lantern-U4608 only', () => {
    expect(() =>
      createLanternBallotSuite(lanternModule, { params: { ...ahe.AHE_PARAMS_U4608, id: 0x02 } }),
    ).toThrow(/Lantern-U4608/);
    const suite = createLanternBallotSuite(lanternModule, { params: ahe.AHE_PARAMS_U4608 });
    expect(suite.id).toBe(BallotSuiteId.LanternU4608);
    expect(suite.name).toBe('Lantern-U4608');
  });

  it('the suite is experimental and binds ballot contexts', () => {
    const suite = toySuite();
    expect(suite.experimental).toBe(true);
    expect(suite.bindsBallotContext).toBe(true);
    expect(suite.mix).toBeUndefined();
  });
});
