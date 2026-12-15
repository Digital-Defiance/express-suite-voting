/**
 * jsdom ships neither WebCrypto nor TextEncoder. Install the platform
 * implementations so the browser project exercises `crypto.subtle` HKDF.
 */
import { webcrypto } from 'node:crypto';
import { TextDecoder, TextEncoder } from 'node:util';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
Object.assign(globalThis, { TextEncoder, TextDecoder });
