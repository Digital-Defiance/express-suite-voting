import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const configDir = dirname(fileURLToPath(import.meta.url));
const swcJestConfig = JSON.parse(
  readFileSync(resolve(configDir, '.spec.swcrc'), 'utf8'),
);
swcJestConfig.swcrc = false;

export default {
  displayName: '@digitaldefiance/express-suite-voting',
  preset: '../../jest.preset.js',
  testEnvironment: 'node',
  testMatch: ['<rootDir>/src/**/*.spec.ts', '<rootDir>/tests/**/*.spec.ts'],
  maxWorkers: 1,
  testTimeout: 120000,
  transform: {
    '^.+\\.[tj]s$': ['@swc/jest', swcJestConfig],
  },
  // pq-crypto's sources import ESM-only @noble/@scure releases.
  transformIgnorePatterns: ['/node_modules/(?!(@noble|@scure)/)'],
  moduleNameMapper: {
    // Sources use ESM-style `.js` specifiers; map them back to the .ts files.
    '^(\\.{1,2}/.*)\\.js$': '$1',
    // Lantern tests (tests/lantern) inject pq-crypto's ./ahe from source.
    // Voting itself never imports pq-crypto (dependency-direction.spec.ts).
    '^@digitaldefiance/express-suite-pq-crypto/ahe$':
      '<rootDir>/../digitaldefiance-express-suite-pq-crypto/src/ahe.ts',
    '^@digitaldefiance/express-suite-pq-crypto/ahe/testing$':
      '<rootDir>/../digitaldefiance-express-suite-pq-crypto/src/ahe-testing.ts',
  },
  moduleFileExtensions: ['ts', 'js', 'html'],
  coverageDirectory: 'test-output/jest/coverage',
};
