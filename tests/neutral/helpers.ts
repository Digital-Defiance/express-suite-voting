/** Small byte/bigint helpers shared by the runtime-neutral specs. */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error('odd-length hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function bigFromHex(hex: string): bigint {
  return BigInt('0x' + hex);
}

export function bitLength(value: bigint): number {
  return value.toString(2).length;
}

/** Strips leading zeros so vector hex and bigint.toString(16) compare equal. */
export function hexOf(value: bigint): string {
  return value.toString(16);
}

/** Independent Euclid gcd, written differently from the library's. */
export function refGcd(a: bigint, b: bigint): bigint {
  while (b) [a, b] = [b, a % b];
  return a;
}

export function refModPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  const bits = exp.toString(2);
  for (const bit of bits) {
    result = (result * result) % mod;
    if (bit === '1') result = (result * b) % mod;
  }
  return result;
}

/** Independent Miller-Rabin over the first 24 primes. */
export function refIsProbablePrime(n: bigint): boolean {
  const primes = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n];
  if (n < 2n) return false;
  for (const p of primes) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let r = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    r++;
  }
  outer: for (const a of primes) {
    let x = refModPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let i = 1; i < r; i++) {
      x = (x * x) % n;
      if (x === n - 1n) continue outer;
    }
    return false;
  }
  return true;
}
