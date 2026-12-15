/**
 * The voting package is a leaf: it must not depend, at runtime or in source,
 * on the ECIES libraries or on the post-quantum crypto package.
 */
import { describe, it, expect } from '@jest/globals';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const FORBIDDEN = [
  '@digitaldefiance/ecies-lib',
  '@digitaldefiance/node-ecies-lib',
  '@digitaldefiance/express-suite-pq-crypto',
];

const packageRoot = resolve(process.cwd(), 'packages/digitaldefiance-express-suite-voting');
const root = statSync(join(packageRoot, 'package.json'), { throwIfNoEntry: false })
  ? packageRoot
  : process.cwd();

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });
}

describe('dependency direction', () => {
  it('package.json declares no forbidden dependency of any kind', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    const declared = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
      ...Object.keys(pkg.optionalDependencies ?? {}),
    ];
    for (const name of FORBIDDEN) {
      expect(declared).not.toContain(name);
    }
  });

  it('no source file imports a forbidden module', () => {
    const files = walk(join(root, 'src')).filter(
      (f) => f.endsWith('.ts') && !f.endsWith('dependency-direction.spec.ts'),
    );
    expect(files.length).toBeGreaterThan(0);
    const importPattern = /(?:from|import|require)\s*\(?\s*['"]([^'"]+)['"]/g;
    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(importPattern)) {
        const spec = match[1];
        if (FORBIDDEN.some((name) => spec === name || spec.startsWith(name + '/'))) {
          offenders.push(`${file}: ${spec}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });
});
