import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const configDir = dirname(fileURLToPath(import.meta.url));
const swcJestConfig = JSON.parse(
  readFileSync(resolve(configDir, '.spec.swcrc'), 'utf8'),
);
swcJestConfig.swcrc = false;
/**
 * Browser project: runs only the runtime-neutral specs (tests/neutral) under
 * jsdom with WebCrypto, so the async ECIES wrapper and the PQ derivation are
 * exercised the way a browser app uses them.
 */
export default {
  displayName: '@digitaldefiance/express-suite-voting (browser)',
  preset: '../../jest.preset.js',
  testEnvironment: 'jsdom',
  setupFiles: ['<rootDir>/tests/browser-setup.ts'],
  testMatch: ['<rootDir>/tests/neutral/**/*.spec.ts'],
  maxWorkers: 1,
  testTimeout: 600000,
  transform: {
    '^.+\\.[tj]s$': ['@swc/jest', swcJestConfig],
  },
  moduleNameMapper: {
    '^(\\.{1,2}/.*)\\.js$': '$1',
  },
  moduleFileExtensions: ['ts', 'js', 'json', 'html'],
  coverageDirectory: 'test-output/jest/coverage-browser',
};
