/**
 * Failure branches of the conformance kit. Each broken provider makes one
 * specific mistake, and the test asserts that the named case reports it with
 * the expected message. Providers that declare fewer capabilities than the
 * reference provider must pass the kit, which exercises the skip branches.
 *
 * The negative control in conformance-negative.test.ts covers the three most
 * likely bridge defects; this file covers the rest of the kit.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { keyProviderConformanceCases } from '@open-transaction-layer/keys/conformance';
import {
  compressP256,
  KeyProvider,
  type Curve,
  type KeyInfo,
  type ProviderCapabilities,
  type PublicKey,
} from '@open-transaction-layer/keys';
import { InMemoryKeyProvider } from '../src/in-memory.ts';

type Factory = () => KeyProvider | Promise<KeyProvider>;

/** Runs one named case and returns its failure message, or `undefined` if it passed. */
async function outcome(caseName: string, factory: Factory): Promise<string | undefined> {
  const testCase = keyProviderConformanceCases().find((c) => c.name === caseName);
  assert.ok(testCase !== undefined, `no conformance case is named "${caseName}"`);
  try {
    await testCase.run(await factory());
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : 'non-Error rejection';
  }
}

async function assertFails(caseName: string, factory: Factory, pattern: RegExp): Promise<void> {
  const message = await outcome(caseName, factory);
  assert.ok(message !== undefined, `expected "${caseName}" to fail, but it passed`);
  assert.match(message, pattern);
}

async function assertPasses(caseName: string, factory: Factory): Promise<void> {
  const message = await outcome(caseName, factory);
  assert.equal(message, undefined, `expected "${caseName}" to pass`);
}

const NO_SUCH_KEY = 'no-such-key-exists';

/** The reference provider with its declared capabilities overridden. */
class CapabilityOverride extends InMemoryKeyProvider {
  readonly #overrides: Partial<ProviderCapabilities>;
  constructor(overrides: Partial<ProviderCapabilities>) {
    super();
    this.#overrides = overrides;
  }
  override capabilities(): ProviderCapabilities {
    return { ...super.capabilities(), ...this.#overrides };
  }
}

/**
 * A provider that is provisioned out of band: it can sign and look keys up,
 * but has no generateKey, deriveSharedSecret or exportPrivateKey method. Its
 * declared capabilities are overridable so that it can also lie about them.
 */
class SignOnlyProvider extends KeyProvider {
  override readonly id = 'sign-only';
  readonly #inner: InMemoryKeyProvider;
  readonly #overrides: Partial<ProviderCapabilities>;
  constructor(inner: InMemoryKeyProvider, overrides: Partial<ProviderCapabilities>) {
    super();
    this.#inner = inner;
    this.#overrides = overrides;
  }
  override capabilities(): ProviderCapabilities {
    return {
      signing: ['Ed25519', 'P-256'],
      keyAgreement: [],
      canGenerate: false,
      canExportPrivateKey: false,
      ...this.#overrides,
    };
  }
  override async getKey(label: string): Promise<KeyInfo> {
    return this.#inner.getKey(label);
  }
  override async listKeys(): Promise<readonly KeyInfo[]> {
    return this.#inner.listKeys();
  }
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    return this.#inner.sign(label, message);
  }
}

/** The keys the sign-only conformance cases look up by label, with their curves. */
const PRE_PROVISIONED: readonly [string, Curve][] = [
  ['sign-ed25519', 'Ed25519'],
  ['sign-p-256', 'P-256'],
  ['verify-ed25519', 'Ed25519'],
  ['verify-p-256', 'P-256'],
  ['fullmsg-ed25519', 'Ed25519'],
  ['fullmsg-p-256', 'P-256'],
];

async function provisioned(overrides: Partial<ProviderCapabilities>): Promise<KeyProvider> {
  const inner = new InMemoryKeyProvider();
  for (const [label, curve] of PRE_PROVISIONED) await inner.generateKey(label, curve);
  return new SignOnlyProvider(inner, overrides);
}

// ---- Broken providers -------------------------------------------------------

/** Claims to generate, but returns a KeyInfo labelled with some other key. */
class MislabelledGenerate extends InMemoryKeyProvider {
  override async generateKey(label: string, curve: Curve): Promise<KeyInfo> {
    const info = await super.generateKey(label, curve);
    return { ...info, handle: { label: 'something-else' } };
  }
}

/** Reports a public key one byte short, as a truncating bridge might. */
class TruncatedEd25519 extends InMemoryKeyProvider {
  override async generateKey(label: string, curve: Curve): Promise<KeyInfo> {
    const info = await super.generateKey(label, curve);
    if (curve !== 'Ed25519') return info;
    return { ...info, publicKey: { curve, bytes: info.publicKey.bytes.slice(0, 31) } };
  }
}

/** Reports a P-256 key in compressed form, which the layer forbids in KeyInfo. */
class CompressedP256 extends InMemoryKeyProvider {
  override async generateKey(label: string, curve: Curve): Promise<KeyInfo> {
    const info = await super.generateKey(label, curve);
    if (curve !== 'P-256') return info;
    return { ...info, publicKey: { curve, bytes: compressP256(info.publicKey.bytes) } };
  }
}

/** Returns a KeyInfo whose curve disagrees with the one that was requested. */
class WrongReportedCurve extends InMemoryKeyProvider {
  override async generateKey(label: string, curve: Curve): Promise<KeyInfo> {
    const info = await super.generateKey(label, curve);
    return curve === 'P-256' ? { ...info, curve: 'Ed25519' } : info;
  }
}

/** Signs but returns a signature one byte short. */
class ShortSignatures extends InMemoryKeyProvider {
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    const signature = await super.sign(label, message);
    return signature.slice(0, 63);
  }
}

/** Signs some other message than the one it was given. */
class SignsWrongMessage extends InMemoryKeyProvider {
  override async sign(_label: string, _message: Uint8Array): Promise<Uint8Array> {
    return super.sign(_label, new TextEncoder().encode('something else entirely'));
  }
}

/** Signs only the first 16 bytes of the message. */
class SignsPrefixOnly extends InMemoryKeyProvider {
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    return super.sign(label, message.slice(0, 16));
  }
}

/** Returns an all-zero signature for the empty message. */
class ZeroSignatureForEmpty extends InMemoryKeyProvider {
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    if (message.length === 0) return new Uint8Array(64);
    return super.sign(label, message);
  }
}

/** Signs with X25519 keys instead of refusing them. */
class SignsWithX25519 extends InMemoryKeyProvider {
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    const info = await this.getKey(label);
    if (info.curve === 'X25519') return new Uint8Array(64);
    return super.sign(label, message);
  }
}

/** Resolves a lookup for an unknown label instead of raising KeyNotFoundError. */
class ResolvesUnknownLabel extends InMemoryKeyProvider {
  override async getKey(label: string): Promise<KeyInfo> {
    if (label !== NO_SUCH_KEY) return super.getKey(label);
    return {
      handle: { label },
      curve: 'Ed25519',
      publicKey: { curve: 'Ed25519', bytes: new Uint8Array(32) },
    };
  }
}

/** Raises a backend error rather than KeyNotFoundError when signing an unknown label. */
class SignRaisesBackendError extends InMemoryKeyProvider {
  override async sign(label: string, message: Uint8Array): Promise<Uint8Array> {
    if (label === NO_SUCH_KEY) throw new Error('AccessDeniedException');
    return super.sign(label, message);
  }
}

/** Silently replaces an existing key instead of refusing the duplicate label. */
class OverwritesSilently extends InMemoryKeyProvider {
  readonly #seen = new Set<string>();
  override async generateKey(label: string, curve: Curve): Promise<KeyInfo> {
    if (this.#seen.has(label)) {
      const replacement = await super.generateKey(`${label}#replacement`, curve);
      return { ...replacement, handle: { label } };
    }
    this.#seen.add(label);
    return super.generateKey(label, curve);
  }
}

/** Lists nothing, even after keys have been generated. */
class EmptyListing extends InMemoryKeyProvider {
  override async listKeys(): Promise<readonly KeyInfo[]> {
    return [];
  }
}

/** Derives a secret that depends on which side asks, so the two parties disagree. */
class AsymmetricEcdh extends InMemoryKeyProvider {
  override async deriveSharedSecret(label: string, peerPublicKey: PublicKey): Promise<Uint8Array> {
    const secret = await super.deriveSharedSecret(label, peerPublicKey);
    if (label.startsWith('ecdh-a')) secret[0] = (secret[0] ?? 0) ^ 0xff;
    return secret;
  }
}

/** Returns an empty shared secret. */
class EmptyEcdh extends InMemoryKeyProvider {
  override async deriveSharedSecret(label: string, peerPublicKey: PublicKey): Promise<Uint8Array> {
    await super.deriveSharedSecret(label, peerPublicKey);
    return new Uint8Array(0);
  }
}

/** Accepts a peer key on a different curve rather than refusing it. */
class AcceptsMismatchedCurves extends InMemoryKeyProvider {
  override async deriveSharedSecret(label: string, peerPublicKey: PublicKey): Promise<Uint8Array> {
    const info = await this.getKey(label);
    if (info.curve !== peerPublicKey.curve) return new Uint8Array(32);
    return super.deriveSharedSecret(label, peerPublicKey);
  }
}

/** Declares export and returns no bytes. */
class EmptyExport extends InMemoryKeyProvider {
  override async exportPrivateKey(label: string): Promise<Uint8Array> {
    await super.exportPrivateKey(label);
    return new Uint8Array(0);
  }
}

// ---- Tests ------------------------------------------------------------------

describe('conformance kit failure branches', () => {
  describe('capability declarations', () => {
    it('rejects a signing list that includes a key-agreement-only curve', async () => {
      await assertFails(
        'capabilities() is internally coherent',
        () => new CapabilityOverride({ signing: ['Ed25519', 'P-256', 'X25519'] }),
        /must not contain a key-agreement-only curve such as X25519/,
      );
    });

    it('rejects Ed25519 listed as a key-agreement curve', async () => {
      await assertFails(
        'capabilities() is internally coherent',
        () => new CapabilityOverride({ keyAgreement: ['X25519', 'Ed25519'] }),
        /Ed25519 cannot perform key agreement/,
      );
    });

    it('rejects a provider that declares no signing curve', async () => {
      await assertFails(
        'capabilities() is internally coherent',
        () => new CapabilityOverride({ signing: [] }),
        /cannot participate in the Identity layer/,
      );
    });

    it('rejects a non-boolean canGenerate', async () => {
      await assertFails(
        'capabilities() is internally coherent',
        () => new CapabilityOverride({ canGenerate: 'yes' as unknown as boolean }),
        /'string'/,
      );
    });

    it('rejects canGenerate: false when generateKey is still exposed', async () => {
      await assertFails(
        'declared canGenerate matches observed behaviour',
        () => new CapabilityOverride({ canGenerate: false }),
        /declares canGenerate: false but exposes generateKey\(\)/,
      );
    });

    it('rejects canGenerate: true when the generated key has the wrong label', async () => {
      await assertFails(
        'declared canGenerate matches observed behaviour',
        () => new MislabelledGenerate(),
        /something-else/,
      );
    });

    it('rejects canGenerate: true when the provider has no signing curve to generate with', async () => {
      await assertFails(
        'declared canGenerate matches observed behaviour',
        () => new CapabilityOverride({ signing: [] }),
        /cannot participate in the Identity layer/,
      );
    });

    it('rejects canGenerate: true when generateKey is absent', async () => {
      await assertFails(
        'declared canGenerate matches observed behaviour',
        () => provisioned({ canGenerate: true }),
        /generateKey/,
      );
    });

    it('rejects canExportPrivateKey: true when exportPrivateKey is absent', async () => {
      await assertFails(
        'declared canExportPrivateKey matches observed behaviour',
        () => provisioned({ canExportPrivateKey: true }),
        /declares canExportPrivateKey: true but exposes no exportPrivateKey\(\)/,
      );
    });

    it('rejects canExportPrivateKey: false when exportPrivateKey is present', async () => {
      await assertFails(
        'declared canExportPrivateKey matches observed behaviour',
        () => new CapabilityOverride({ canExportPrivateKey: false }),
        /declares canExportPrivateKey: false but exposes exportPrivateKey\(\)/,
      );
    });
  });

  describe('key lookup', () => {
    it('rejects a provider that resolves an unknown label', async () => {
      await assertFails(
        'unknown label raises KeyNotFoundError, not a backend-native error',
        () => new ResolvesUnknownLabel(),
        /Missing expected rejection/,
      );
    });

    it('rejects a provider whose sign raises a backend error for an unknown label', async () => {
      await assertFails(
        'signing with an unknown label raises KeyNotFoundError',
        () => new SignRaisesBackendError(),
        /AccessDeniedException/,
      );
    });

    it('rejects a provider that overwrites an existing label', async () => {
      await assertFails(
        'generateKey refuses to overwrite an existing label',
        () => new OverwritesSilently(),
        /Missing expected rejection/,
      );
    });

    it('rejects a provider whose listKeys omits generated keys', async () => {
      await assertFails(
        'listKeys includes every key the provider reports',
        () => new EmptyListing(),
        /falsy value/,
      );
    });
  });

  describe('public key encoding', () => {
    it('rejects an Ed25519 public key that is not 32 bytes', async () => {
      await assertFails(
        'public key encoding is canonical for Ed25519',
        () => new TruncatedEd25519(),
        /Ed25519 public key must be 32 raw bytes/,
      );
    });

    it('rejects a P-256 public key in compressed form', async () => {
      await assertFails(
        'public key encoding is canonical for P-256',
        () => new CompressedP256(),
        /P-256 public key must be 65 raw bytes/,
      );
    });

    it('rejects KeyInfo whose curve disagrees with the requested curve', async () => {
      await assertFails(
        'public key encoding is canonical for P-256',
        () => new WrongReportedCurve(),
        /'Ed25519'/,
      );
    });
  });

  describe('signing', () => {
    it('rejects a signature that is not the fixed 64-byte width', async () => {
      await assertFails(
        'Ed25519: signature is raw fixed-width, never DER',
        () => new ShortSignatures(),
        /Ed25519 signature must be exactly 64 bytes/,
      );
    });

    it('rejects a signature that does not verify under the reported key', async () => {
      await assertFails(
        'Ed25519: signature verifies against the reported public key',
        () => new SignsWrongMessage(),
        /did not verify against the public key/,
      );
    });

    it('rejects a provider that signs only a prefix of the message', async () => {
      await assertFails(
        'P-256: signs the full message, not a truncated or pre-hashed one',
        () => new SignsPrefixOnly(),
        /falsy value/,
      );
    });

    it('rejects a provider whose empty-message signature does not verify', async () => {
      await assertFails(
        'Ed25519: signs the full message, not a truncated or pre-hashed one',
        () => new ZeroSignatureForEmpty(),
        /failed to sign an empty message/,
      );
    });

    it('rejects a provider that signs with an X25519 key', async () => {
      await assertFails(
        'signing with a key-agreement-only key raises UnsupportedOperationError',
        () => new SignsWithX25519(),
        /Missing expected rejection/,
      );
    });
  });

  describe('key agreement', () => {
    it('rejects a provider whose two parties derive different secrets', async () => {
      await assertFails(
        'X25519: ECDH is symmetric between two parties',
        () => new AsymmetricEcdh(),
        /both parties must derive an identical shared secret/,
      );
      await assertFails(
        'P-256: ECDH is symmetric between two parties',
        () => new AsymmetricEcdh(),
        /both parties must derive an identical shared secret/,
      );
    });

    it('rejects an empty shared secret', async () => {
      await assertFails(
        'X25519: ECDH is symmetric between two parties',
        () => new EmptyEcdh(),
        /shared secret must not be empty/,
      );
    });

    it('rejects a provider that accepts a peer key on a different curve', async () => {
      await assertFails(
        'ECDH across mismatched curves is rejected',
        () => new AcceptsMismatchedCurves(),
        /Missing expected rejection/,
      );
    });
  });

  describe('export', () => {
    it('rejects an exportPrivateKey that returns no bytes', async () => {
      await assertFails(
        'exportPrivateKey returns material only when declared (non-production only)',
        () => new EmptyExport(),
        /returned no bytes/,
      );
    });
  });

  describe('providers that declare less than the reference provider', () => {
    it('skips the generation-dependent agreement and export cases for a sign-only provider that declares them', async () => {
      // These cases need generateKey to set up their keys, so a provider that
      // cannot generate is skipped rather than failed. The kit therefore never
      // checks agreement or export on such a provider, which is worth knowing.
      const declaresAgreementAndExport = () =>
        provisioned({ keyAgreement: ['X25519', 'P-256'], canExportPrivateKey: true });
      for (const caseName of [
        'X25519: ECDH is symmetric between two parties',
        'P-256: ECDH is symmetric between two parties',
        'ECDH across mismatched curves is rejected',
        'exportPrivateKey returns material only when declared (non-production only)',
      ]) {
        await assertPasses(caseName, declaresAgreementAndExport);
      }
    });

    it('passes a sign-only provider with pre-provisioned keys', async () => {
      const failures: string[] = [];
      for (const testCase of keyProviderConformanceCases()) {
        const message = await outcome(testCase.name, () => provisioned({}));
        if (message !== undefined) failures.push(`${testCase.name}: ${message}`);
      }
      assert.deepEqual(failures, [], 'a correct sign-only provider must pass every case');
    });

    it('passes a provider that declares only P-256 signing and X25519 agreement', async () => {
      const factory = () => new CapabilityOverride({ signing: ['P-256'], keyAgreement: ['X25519'] });
      for (const testCase of keyProviderConformanceCases()) {
        await assertPasses(testCase.name, factory);
      }
    });

    it('passes a provider that declares only Ed25519 signing and no key agreement', async () => {
      const factory = () => new CapabilityOverride({ signing: ['Ed25519'], keyAgreement: [] });
      for (const testCase of keyProviderConformanceCases()) {
        await assertPasses(testCase.name, factory);
      }
    });
  });
});
