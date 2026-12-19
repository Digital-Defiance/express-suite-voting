import { ballotStyleFor } from './ballot-style.js';

describe('ballotStyleFor', () => {
  const contests = [
    { id: 'governor', jurisdictionRefs: ['state:WA'] },
    { id: 'county-measure-1', jurisdictionRefs: ['county:king'] },
    { id: 'city-council-3', jurisdictionRefs: ['city:seattle:district-3'] },
    { id: 'school-levy', jurisdictionRefs: ['school:sd-1', 'school:sd-2'] },
    { id: 'tacoma-recall', jurisdictionRefs: ['city:tacoma'] },
  ];

  it('returns every contest of overlapping districts, in contest order', () => {
    const voter = [
      'school:sd-2',
      'state:WA',
      'county:king',
      'city:seattle:district-3',
    ];
    expect(ballotStyleFor(voter, contests)).toEqual([
      'governor',
      'county-measure-1',
      'city-council-3',
      'school-levy',
    ]);
  });

  it('includes a contest once even when several districts match', () => {
    expect(
      ballotStyleFor(['school:sd-1', 'school:sd-2'], contests),
    ).toEqual(['school-levy']);
  });

  it('excludes contests of other districts', () => {
    expect(ballotStyleFor(['city:tacoma'], contests)).toEqual(['tacoma-recall']);
    expect(ballotStyleFor(['county:pierce'], contests)).toEqual([]);
    expect(ballotStyleFor([], contests)).toEqual([]);
  });
});
