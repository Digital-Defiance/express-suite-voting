// Removes the workspace-only "@express-suite/source" export condition (which points at .ts sources
// that are not published) from the built package manifest. Run after build, before npm publish:
//   node_modules/.bin/jiti packages/digitaldefiance-express-suite-voting/scripts/strip-dev-export.ts
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEV_CONDITION = '@express-suite/source';
const manifestPath = resolve(dirname(fileURLToPath(import.meta.url)), '../../../dist/packages/digitaldefiance-express-suite-voting/package.json');

function strip(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(strip);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== DEV_CONDITION).map(([key, entry]) => [key, strip(entry)]));
}

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { exports?: unknown };
manifest.exports = strip(manifest.exports);
const output = JSON.stringify(manifest, null, 2) + '\n';
if (output.includes(DEV_CONDITION)) throw new Error('Failed to strip ' + DEV_CONDITION);
writeFileSync(manifestPath, output);
console.log('Stripped ' + DEV_CONDITION + ' from ' + manifestPath);
