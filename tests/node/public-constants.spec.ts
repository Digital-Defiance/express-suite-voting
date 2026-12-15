/**
 * The voting root must expose the runtime voting constants and error codes that
 * ecies-lib 5.x exposed. The expected values are ecies-lib HEAD's
 * src/constants.ts VOTING object and src/enumerations/voting-error-type.ts enum
 * (both copied before the voting extraction), so the two cannot drift.
 */
import { describe, expect, it } from '@jest/globals';
import { VOTING, VotingErrorType, type IVotingConsts } from '../../src/index.js';

describe('public voting constants', () => {
  it('exports the runtime VOTING object with the ecies-lib 5.x values', () => {
    const typed: IVotingConsts = VOTING;
    expect(typed).toEqual({
      PRIME_GEN_INFO: 'PaillierPrimeGen',
      PRIME_TEST_ITERATIONS: 256,
      KEYPAIR_BIT_LENGTH: 3072,
      PUB_KEY_OFFSET: 768,
      HKDF_LENGTH: 64,
      HMAC_ALGORITHM: 'sha512',
      HASH_ALGORITHM: 'sha256',
      BITS_RADIX: 2,
      KEY_RADIX: 16,
      KEY_FORMAT: 'hex',
      DIGEST_FORMAT: 'hex',
      KEY_VERSION: 2,
      KEY_MAGIC: 'BCVK',
      DRBG_PRIME_ATTEMPTS: 20000,
      KEY_ID_LENGTH: 32,
      INSTANCE_ID_LENGTH: 32,
      CHECKSUM_LENGTH: 32,
    });
    expect(Object.isFrozen(VOTING)).toBe(true);
  });

  it('exports VotingErrorType with the ecies-lib 5.x member values', () => {
    expect(Object.values(VotingErrorType).sort()).toEqual(
      [
        'PrivateKeyMustBeBuffer',
        'PublicKeyMustBeBuffer',
        'InvalidPublicKeyFormat',
        'InvalidEcdhKeyPair',
        'FailedToDeriveVotingKeys',
        'FailedToGeneratePrime',
        'IdenticalPrimes',
        'KeyPairValidationFailed',
        'KeyPairTooSmall',
        'ModularInverseDoesNotExist',
        'InvalidKeyPairPublicKeyNotIsolated',
        'InvalidKeyPairPrivateKeyNotIsolated',
        'InvalidPublicKeyNotIsolated',
        'InvalidPublicKeyBufferTooShort',
        'InvalidPublicKeyBufferWrongMagic',
        'UnsupportedPublicKeyVersion',
        'InvalidPublicKeyBufferIncompleteN',
        'InvalidPublicKeyBufferFailedToParseN',
        'InvalidPublicKeyIdMismatch',
        'InvalidPrivateKeyBufferTooShort',
        'InvalidPrivateKeyBufferWrongMagic',
        'UnsupportedPrivateKeyVersion',
        'InvalidPrivateKeyBufferIncompleteLambda',
        'InvalidPrivateKeyBufferIncompleteMuLength',
        'InvalidPrivateKeyBufferIncompleteMu',
        'InvalidPrivateKeyBufferFailedToParse',
        'InvalidPrivateKeyBufferFailedToCreate',
        'InstanceIdMismatch',
        'InvalidCiphertextHmac',
        'CiphertextNotFromThisInstance',
        'InvalidPublicKeyChecksum',
        'InvalidPrivateKeyChecksum',
      ].sort(),
    );
    // The stable machine-readable code is the member name in 5.x too.
    for (const [name, value] of Object.entries(VotingErrorType)) {
      expect(value).toBe(name);
    }
  });
});
