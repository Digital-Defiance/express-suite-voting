// Generates tests/fixtures/legacy-ecies-vectors.json by running the ORIGINAL pre-extraction ECIES
// voting code (ecies-lib v5.2.3 browser/async and node-ecies-lib node/sync) from git-archive copies
// in a temp dir. The archived files are loaded with jiti and never edited. The fixture is frozen:
// never regenerate it to make a test pass. Run once from the workspace root:
//   node_modules/.bin/jiti packages/digitaldefiance-express-suite-voting/scripts/generate-legacy-ecies-vectors.ts [--force]
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { secp256k1 } from '@noble/curves/secp256k1';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha2';
import { createJiti } from 'jiti';

const ECIES_LIB_COMMIT = '4a264c1cf4dca858593d12c5e38b3b4ab7ac7562';
const ECIES_LIB_TAG = 'v5.2.3';
const NODE_ECIES_LIB_COMMIT = '30c25c9ff71d7ba2d7a6edb0f93cca46bff8b5ab';
// Both old packages pin @digitaldefiance/i18n-lib 4.8.0; the workspace symlink points at unbuilt sources.
const I18N_LIB_COMMIT = 'ad2e7d61db0a539449df4861fe393e247c70bb05';
const I18N_LIB_TAG = 'v4.8.0';
const GENERATOR_PATH = 'packages/digitaldefiance-express-suite-voting/scripts/generate-legacy-ecies-vectors.ts';
const KEY_MATERIAL_LABEL = 'express-suite legacy ecies vectors v1';
const OLD_MODULE = 'src/services/voting.service.ts';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const packageDir = resolve(scriptDir, '..');
const packagesDir = resolve(packageDir, '..');
const workspaceDir = resolve(packagesDir, '..');
const fixturePath = join(packageDir, 'tests/fixtures/legacy-ecies-vectors.json');
const bridgeFixturePath = join(packageDir, 'tests/fixtures/bridge-vectors.json');
const eciesLibRepo = join(packagesDir, 'digitaldefiance-ecies-lib');
const nodeEciesLibRepo = join(packagesDir, 'digitaldefiance-node-ecies-lib');
const i18nLibRepo = join(packagesDir, 'digitaldefiance-i18n-lib');

type Bytes = Uint8Array;
type PubForm = 'uncompressed' | 'compressed' | 'raw64';
interface OldKeyPair {
  publicKey: { n: bigint; g: bigint };
  privateKey: { lambda: bigint; mu: bigint };
}
interface OldDrbg { generate(n: number): unknown }
interface OldNode {
  hkdf(secret: Bytes, salt: Bytes | null, info: string, length: number, alg?: string): Bytes;
  SecureDeterministicDRBG: new (seed: Bytes) => OldDrbg;
  generateDeterministicPrime(drbg: OldDrbg, bits: number, iterations: number): bigint;
  deriveVotingKeysFromECDH(priv: Bytes, pub: Bytes): OldKeyPair;
  VotingService: { getInstance(): { votingPublicKeyToBuffer(k: unknown): Bytes; votingPrivateKeyToBuffer(k: unknown): Bytes } };
}
interface OldBrowser {
  hkdf(secret: Bytes, salt: Bytes | null, info: string, length: number, alg?: string): Promise<Bytes>;
  SecureDeterministicDRBG: { create(seed: Bytes): Promise<unknown> };
  generateDeterministicPrime(drbg: unknown, bits: number, iterations: number): Promise<bigint>;
  deriveVotingKeysFromECDH(priv: Bytes, pub: Bytes): Promise<OldKeyPair>;
  VotingService: { getInstance(): { votingPublicKeyToBuffer(k: unknown): Promise<Bytes>; votingPrivateKeyToBuffer(k: unknown): Promise<Bytes> } };
}
interface Outcome { threw: boolean; errorName?: string; message?: string; nHex?: string }

const hex = (b: Bytes): string => Buffer.from(b).toString('hex');
const unhex = (h: string): Bytes => new Uint8Array(Buffer.from(h, 'hex'));
const sha256Hex = (b: Bytes): string => createHash('sha256').update(b).digest('hex');
const bitLen = (v: bigint): number => v.toString(2).length;
const CURVE_N = secp256k1.CURVE.n;
const CURVE_P = secp256k1.CURVE.Fp.ORDER;

function fail(message: string): never {
  throw new Error('generate-legacy-ecies-vectors: ' + message);
}
function git(repo: string, args: string[]): string {
  return execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8' }).trim();
}
function bytesToBig(b: Bytes): bigint {
  return b.length === 0 ? 0n : BigInt('0x' + hex(b));
}
function bigTo32(v: bigint): Bytes {
  return unhex(v.toString(16).padStart(64, '0'));
}
function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) r = (r * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return r;
}

/** HMAC-DRBG (SP 800-90A, SHA-256, no reseed) for reproducible key material. */
class KeyMaterialDrbg {
  private k = new Uint8Array(32);
  private v = new Uint8Array(32).fill(1);
  constructor(seed: Bytes) {
    this.update(seed);
  }
  private update(data?: Bytes): void {
    const extra = data ?? new Uint8Array(0);
    this.k = hmac(sha256, this.k, Uint8Array.of(...this.v, 0x00, ...extra));
    this.v = hmac(sha256, this.k, this.v);
    if (data) {
      this.k = hmac(sha256, this.k, Uint8Array.of(...this.v, 0x01, ...extra));
      this.v = hmac(sha256, this.k, this.v);
    }
  }
  generate(length: number): Bytes {
    const out = new Uint8Array(length);
    for (let off = 0; off < length; off += 32) {
      this.v = hmac(sha256, this.k, this.v);
      out.set(this.v.subarray(0, Math.min(32, length - off)), off);
    }
    this.update();
    return out;
  }
  privateKey(): Bytes {
    for (;;) {
      const candidate = this.generate(32);
      const k = bytesToBig(candidate);
      if (k > 0n && k < CURVE_N) return candidate;
    }
  }
  /** A valid key whose first byte is 0x00, returned as its 31 trailing bytes. */
  privateKey31(): Bytes {
    for (;;) {
      const candidate = this.privateKey();
      if (candidate[0] === 0x00) return candidate.slice(1);
    }
  }
}

function pad32(priv: Bytes): Bytes {
  if (priv.length === 32) return priv;
  const out = new Uint8Array(32);
  out.set(priv, 32 - priv.length);
  return out;
}
function publicForms(priv: Bytes): Record<PubForm, Bytes> {
  const uncompressed = secp256k1.getPublicKey(pad32(priv), false);
  return {
    uncompressed,
    compressed: secp256k1.getPublicKey(pad32(priv), true),
    raw64: uncompressed.slice(1),
  };
}
function sameKeys(a: OldKeyPair, b: OldKeyPair): boolean {
  return a.publicKey.n === b.publicKey.n && a.privateKey.lambda === b.privateKey.lambda && a.privateKey.mu === b.privateKey.mu;
}
function describeError(error: unknown): Outcome {
  const e = error as { name?: unknown; message?: unknown };
  return { threw: true, errorName: String(e?.name), message: String(e?.message) };
}

async function main(): Promise<void> {
  const force = process.argv.includes('--force');
  if (existsSync(fixturePath) && !force) {
    console.error('Refusing to overwrite ' + fixturePath + ' (frozen fixture). Pass --force only to deliberately regenerate it.');
    process.exitCode = 1;
    return;
  }
  for (const [repo, commit] of [[eciesLibRepo, ECIES_LIB_COMMIT], [nodeEciesLibRepo, NODE_ECIES_LIB_COMMIT]] as const) {
    const head = git(repo, ['rev-parse', 'HEAD']);
    if (head !== commit) fail(`${repo} HEAD is ${head}, expected pinned ${commit}`);
  }
  for (const [repo, tag, commit] of [[eciesLibRepo, ECIES_LIB_TAG, ECIES_LIB_COMMIT], [i18nLibRepo, I18N_LIB_TAG, I18N_LIB_COMMIT]] as const) {
    const tagCommit = git(repo, ['rev-parse', tag + '^{commit}']);
    if (tagCommit !== commit) fail(`${repo} ${tag} resolves to ${tagCommit}, expected ${commit}`);
  }

  const tmp = mkdtempSync(join(tmpdir(), 'legacy-ecies-vectors-'));
  try {
    for (const [repo, commit, name] of [
      [eciesLibRepo, ECIES_LIB_COMMIT, 'ecies-lib'],
      [nodeEciesLibRepo, NODE_ECIES_LIB_COMMIT, 'node-ecies-lib'],
      [i18nLibRepo, I18N_LIB_COMMIT, 'i18n-lib'],
    ] as const) {
      const dest = join(tmp, name);
      mkdirSync(dest);
      const tar = execFileSync('git', ['-C', repo, 'archive', '--format=tar', commit], { maxBuffer: 1 << 30 });
      execFileSync('tar', ['-x', '-C', dest], { input: tar });
    }
    symlinkSync(join(workspaceDir, 'node_modules'), join(tmp, 'node_modules'), 'dir');

    // The old node module imports @digitaldefiance/ecies-lib (pinned 5.2.3 = the archived v5.2.3 copy) and both
    // import @digitaldefiance/i18n-lib (pinned 4.8.0 = the archived v4.8.0 copy). Point them at the archives.
    const alias = {
      '@digitaldefiance/ecies-lib': join(tmp, 'ecies-lib/src/index.ts'),
      '@digitaldefiance/i18n-lib': join(tmp, 'i18n-lib/src/index.ts'),
    };
    const jiti = createJiti(import.meta.url, { moduleCache: false, alias });
    const browser = (await jiti.import(join(tmp, 'ecies-lib', OLD_MODULE))) as OldBrowser;
    const node = (await jiti.import(join(tmp, 'node-ecies-lib', OLD_MODULE))) as OldNode;
    const nodeService = node.VotingService.getInstance();
    const browserService = browser.VotingService.getInstance();

    // Self-check: both old implementations reproduce the frozen bridge vectors.
    const bridge = JSON.parse(readFileSync(bridgeFixturePath, 'utf8')) as Array<{
      id: string;
      stage1_ecdh: { privateKey: string; publicKey_uncompressed: string };
      stage4_paillier: { n_hex: string; lambda_hex: string; mu_hex: string };
    }>;
    for (const v of bridge) {
      const priv = unhex(v.stage1_ecdh.privateKey);
      const pub = unhex(v.stage1_ecdh.publicKey_uncompressed);
      const expected = v.stage4_paillier;
      for (const [label, keys] of [
        ['old node', node.deriveVotingKeysFromECDH(priv, pub)],
        ['old browser', await browser.deriveVotingKeysFromECDH(priv, pub)],
      ] as const) {
        if (
          keys.publicKey.n.toString(16) !== expected.n_hex ||
          keys.privateKey.lambda.toString(16) !== expected.lambda_hex ||
          keys.privateKey.mu.toString(16) !== expected.mu_hex
        ) {
          fail(`self-check: ${label} does not reproduce bridge ${v.id}`);
        }
      }
    }
    console.log(`Self-check passed: old node and old browser reproduce bridge vectors ${bridge.map((v) => v.id).join(', ')} (n, lambda, mu).`);

    const drbg = new KeyMaterialDrbg(sha256(new TextEncoder().encode(KEY_MATERIAL_LABEL)));
    const forms: PubForm[] = ['uncompressed', 'compressed', 'raw64'];
    const valid: Record<string, unknown>[] = [];
    const bitLengths = new Set<number>();

    const addValid = async (id: string, description: string, priv: Bytes, pubOwner: Bytes, inputForm: PubForm) => {
      const pubs = publicForms(pubOwner);
      const shared = secp256k1.getSharedSecret(pad32(priv), pubs.uncompressed, false);
      const seed = node.hkdf(shared, Buffer.alloc(0), 'PaillierPrimeGen', 64, 'sha512');
      const browserSeed = await browser.hkdf(shared, null, 'PaillierPrimeGen', 64, 'SHA-512');
      if (hex(seed) !== hex(browserSeed)) fail(`${id}: old node and old browser HKDF seeds differ`);
      const primeDrbg = new node.SecureDeterministicDRBG(seed);
      const p = node.generateDeterministicPrime(primeDrbg, 1536, 256);
      const q = node.generateDeterministicPrime(primeDrbg, 1536, 256);
      const nodeNByForm: Record<string, string> = {};
      let nodeKeys: OldKeyPair | undefined;
      for (const form of forms) {
        const keys = node.deriveVotingKeysFromECDH(priv, pubs[form]);
        nodeNByForm[form] = keys.publicKey.n.toString(16);
        if (form === inputForm) nodeKeys = keys;
      }
      if (new Set(Object.values(nodeNByForm)).size !== 1) fail(`${id}: old node n differs across public-key forms`);
      const browserKeys = await browser.deriveVotingKeysFromECDH(priv, pubs[inputForm]);
      if (!nodeKeys || !sameKeys(nodeKeys, browserKeys)) fail(`${id}: old node and old browser derivations differ`);
      const n = nodeKeys.publicKey.n;
      if (n !== p * q) fail(`${id}: old derivation n is not p*q from the old DRBG`);
      const pubBufHash = sha256Hex(nodeService.votingPublicKeyToBuffer(nodeKeys.publicKey));
      const privBufHash = sha256Hex(nodeService.votingPrivateKeyToBuffer(nodeKeys.privateKey));
      if (pubBufHash !== sha256Hex(await browserService.votingPublicKeyToBuffer(browserKeys.publicKey))) fail(`${id}: public buffers differ`);
      if (privBufHash !== sha256Hex(await browserService.votingPrivateKeyToBuffer(browserKeys.privateKey))) fail(`${id}: private buffers differ`);
      const paddedNHex = n.toString(16).padStart(768, '0');
      bitLengths.add(bitLen(n));
      valid.push({
        id,
        description,
        privateKey: hex(priv),
        privateKeyLength: priv.length,
        publicKey: { uncompressed: hex(pubs.uncompressed), compressed: hex(pubs.compressed), raw64: hex(pubs.raw64) },
        inputForm,
        sharedSecret: hex(shared),
        seed: hex(seed),
        p: p.toString(16),
        pBitLength: bitLen(p),
        q: q.toString(16),
        qBitLength: bitLen(q),
        n: n.toString(16),
        nBitLength: bitLen(n),
        lambda: nodeKeys.privateKey.lambda.toString(16),
        mu: nodeKeys.privateKey.mu.toString(16),
        keyId: sha256Hex(new TextEncoder().encode(paddedNHex)),
        publicKeyBufferSha256: pubBufHash,
        privateKeyBufferSha256: privBufHash,
        oldNodeNByPublicKeyForm: nodeNByForm,
      });
      console.log(`  ${id}: n ${bitLen(n)} bits (${inputForm})`);
    };

    console.log('Deriving valid vectors...');
    const selfKeys: Bytes[] = [];
    for (let i = 0; i < 6; i++) {
      const priv = drbg.privateKey();
      selfKeys.push(priv);
      await addValid(`self-${i + 1}`, 'self-ECDH pair', priv, priv, forms[i % 3]);
    }
    for (const [i, form] of (['uncompressed', 'compressed'] as const).entries()) {
      const priv = drbg.privateKey31();
      await addValid(`priv31-${i + 1}`, '31-byte private key (leading 0x00 dropped), self-ECDH', priv, priv, form);
    }
    await addValid('cross-1', 'cross pair: private key of self-1 with public key of self-2', selfKeys[0], selfKeys[1], 'uncompressed');
    for (let i = 0; !(bitLengths.has(3071) && bitLengths.has(3072)); i++) {
      if (i >= 32) fail('no 3071/3072-bit mix after 32 extra pairs');
      const priv = drbg.privateKey();
      await addValid(`extra-${i + 1}`, 'extra self-ECDH pair (drawn until both 3071- and 3072-bit n exist)', priv, priv, forms[i % 3]);
    }

    console.log('HKDF vectors...');
    const ikm = unhex(valid[0].sharedSecret as string);
    const pattern = (length: number, start: number): Bytes => Uint8Array.from({ length }, (_, i) => (start + i * 7) & 0xff || 0x5a);
    const salts: Array<[string, Bytes | null]> = [
      ['null', null],
      ['empty', new Uint8Array(0)],
      ['zero-64', new Uint8Array(64)],
      ['pattern-16', pattern(16, 0x11)],
      ['pattern-64', pattern(64, 0x23)],
      ['pattern-100', pattern(100, 0x35)],
    ];
    const hkdfVectors: Record<string, unknown>[] = [];
    for (const [saltLabel, salt] of salts) {
      for (const info of ['PaillierPrimeGen', 'custom-info']) {
        for (const length of [32, 64, 100]) {
          const okm = node.hkdf(ikm, salt === null ? null : Buffer.from(salt), info, length, 'sha512');
          const okmBrowser = await browser.hkdf(ikm, salt, info, length, 'SHA-512');
          if (hex(okm) !== hex(okmBrowser)) fail(`hkdf ${saltLabel}/${info}/${length}: old node and old browser differ`);
          hkdfVectors.push({
            id: `hkdf-${saltLabel}-${info}-${length}`,
            ikm: hex(ikm),
            salt: salt === null ? null : hex(salt),
            saltLabel,
            info,
            length,
            okm: hex(okm),
          });
        }
      }
    }

    console.log('Invalid vectors...');
    const basePriv = selfKeys[0];
    const basePubs = publicForms(basePriv);
    const runNode = (priv: Bytes, pub: Bytes): Outcome => {
      try {
        return { threw: false, nHex: node.deriveVotingKeysFromECDH(priv, pub).publicKey.n.toString(16) };
      } catch (error) {
        return describeError(error);
      }
    };
    const runBrowser = async (priv: Bytes, pub: Bytes): Promise<Outcome> => {
      try {
        return { threw: false, nHex: (await browser.deriveVotingKeysFromECDH(priv, pub)).publicKey.n.toString(16) };
      } catch (error) {
        return describeError(error);
      }
    };
    const notOnCurve = (raw: Bytes): Bytes => {
      const out = raw.slice();
      for (;;) {
        out[out.length - 1] ^= 0x01;
        const x = bytesToBig(out.subarray(out.length - 64, out.length - 32));
        const y = bytesToBig(out.subarray(out.length - 32));
        if ((y * y) % CURVE_P !== (modPow(x, 3n, CURVE_P) + 7n) % CURVE_P) return out;
      }
    };
    let nonResidueX = 1n;
    while (modPow((modPow(nonResidueX, 3n, CURVE_P) + 7n) % CURVE_P, (CURVE_P - 1n) / 2n, CURVE_P) !== CURVE_P - 1n) nonResidueX++;
    const withPrefix = (prefix: number, body: Bytes): Bytes => Uint8Array.of(prefix, ...body);
    const invalidPrivateKeys: Array<[string, Bytes]> = [
      ['empty', new Uint8Array(0)],
      ['len-30', basePriv.slice(0, 30)],
      ['len-33', Uint8Array.of(0x00, ...basePriv)],
      ['zero-32', new Uint8Array(32)],
      ['curve-order', bigTo32(CURVE_N)],
      ['curve-order-plus-1', bigTo32(CURVE_N + 1n)],
      ['ff-32', new Uint8Array(32).fill(0xff)],
      ['zero-31', new Uint8Array(31)],
    ];
    const invalidPublicKeys: Array<[string, Bytes]> = [
      ['empty', new Uint8Array(0)],
      ['len-32', basePubs.raw64.slice(0, 32)],
      ['len-34', Uint8Array.of(...basePubs.compressed, 0x00)],
      ['len-63', basePubs.raw64.slice(0, 63)],
      ['len-66', Uint8Array.of(...basePubs.uncompressed, 0x00)],
      ['prefix-05-65', withPrefix(0x05, basePubs.raw64)],
      ['not-on-curve-65', withPrefix(0x04, notOnCurve(basePubs.raw64))],
      ['not-on-curve-raw64', notOnCurve(basePubs.raw64)],
      ['compressed-no-sqrt', withPrefix(0x02, bigTo32(nonResidueX))],
      ['prefix-05-33', withPrefix(0x05, basePubs.compressed.slice(1))],
    ];
    const invalid: Record<string, unknown>[] = [];
    const addInvalid = async (id: string, kind: string, priv: Bytes, pub: Bytes) => {
      const oldNode = runNode(priv, pub);
      const oldBrowser = await runBrowser(priv, pub);
      const entry: Record<string, unknown> = { id, kind, privateKey: hex(priv), publicKey: hex(pub), oldNode, oldBrowser };
      if (oldNode.threw && oldBrowser.threw && oldNode.message !== oldBrowser.message) {
        entry.note = 'old node and old browser messages differ, so only threw and errorName are compared';
      }
      invalid.push(entry);
      console.log(`  ${id}: node ${oldNode.threw ? oldNode.errorName : 'ok'}, browser ${oldBrowser.threw ? oldBrowser.errorName : 'ok'}`);
    };
    for (const [label, priv] of invalidPrivateKeys) {
      for (const form of ['uncompressed', 'compressed'] as const) {
        await addInvalid(`priv-${label}/pub-${form}`, 'privateKey', priv, basePubs[form]);
      }
    }
    for (const [label, pub] of invalidPublicKeys) {
      await addInvalid(`pub-${label}`, 'publicKey', basePriv, pub);
    }

    const versionOf = (pkg: string): string =>
      (JSON.parse(readFileSync(join(workspaceDir, 'node_modules', pkg, 'package.json'), 'utf8')) as { version: string }).version;
    const fixture = {
      provenance: {
        description:
          'Reference vectors produced by the original pre-extraction ECIES voting code: old node = node-ecies-lib deriveVotingKeysFromECDH (sync), old browser = ecies-lib deriveVotingKeysFromECDH (async, WebCrypto).',
        eciesLib: { commit: ECIES_LIB_COMMIT, tag: ECIES_LIB_TAG, module: OLD_MODULE },
        nodeEciesLib: { commit: NODE_ECIES_LIB_COMMIT, module: OLD_MODULE },
        generator: GENERATOR_PATH,
        i18nLib: { commit: I18N_LIB_COMMIT, tag: I18N_LIB_TAG },
        harness: 'git archive copies under the OS temp dir, node_modules symlinked to the workspace, loaded with jiti; archived files never edited',
        jitiAliases: {
          '@digitaldefiance/ecies-lib': '<archive>/ecies-lib/src/index.ts (v5.2.3, the version node-ecies-lib pins)',
          '@digitaldefiance/i18n-lib': '<archive>/i18n-lib/src/index.ts (v4.8.0, the version both packages pin)',
        },
        selfCheck: 'old node and old browser reproduced tests/fixtures/bridge-vectors.json vector-1 and vector-2 (n, lambda, mu)',
        keyMaterial: `HMAC-DRBG (SHA-256) seeded with SHA-256("${KEY_MATERIAL_LABEL}")`,
        node: process.version,
        nobleCurves: versionOf('@noble/curves'),
        nobleHashes: versionOf('@noble/hashes'),
        generatedAt: new Date().toISOString(),
        frozen: 'never regenerate to make a test pass',
      },
      valid,
      hkdf: hkdfVectors,
      invalid,
    };
    writeFileSync(fixturePath, JSON.stringify(fixture, null, 2) + '\n');
    console.log(`Wrote ${fixturePath}: ${valid.length} valid, ${hkdfVectors.length} hkdf, ${invalid.length} invalid; n bit lengths ${[...bitLengths].sort().join(', ')}.`);
  } finally {
    // Remove the node_modules symlink itself first so cleanup can never touch the workspace.
    rmSync(join(tmp, 'node_modules'), { force: true });
    rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
