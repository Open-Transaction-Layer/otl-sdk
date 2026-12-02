import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { toMultibaseBase58 } from '@open-transaction-layer/keys';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';
import {
  appendEntry,
  buildDidDocument,
  createDid,
  createProof,
  deriveEntryHash,
  deriveKeyHash,
  deriveScid,
  documentKeysOf,
  formatVersionId,
  fromPlaceholders,
  parseVersionId,
  profileForMethod,
  explainCurveRejection,
  DIDWEBVH_1_0_PROFILE,
  OTL_EXTENDED_PROFILE,
  SCID_PLACEHOLDER,
  validateDidLog,
  verifyProof,
  verifyRaw,
  SigningError,
  InvalidDocumentError,
  type DidDocument,
  type DidLogEntry,
  type VerificationMethod,
} from '../src/index.ts';
import { keyFromKeyInfo } from '../src/didwebvh/document.ts';

const versionTime = '2026-01-01T00:00:00Z';

describe('proof verification selection and failure reporting (spec 6.3)', () => {
  it('reports a verificationMethod that no proof on the document carries', async () => {
    const provider = new InMemoryKeyProvider();
    const key = await provider.generateKey('k', 'Ed25519');
    const signed = await createProof({
      document: { '@context': ['https://www.w3.org/ns/credentials/v2'], subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });

    const result = await verifyProof({
      document: signed,
      publicKey: key.publicKey,
      verificationMethod: 'did:webvh:QmA:example.com#absent',
    });
    assert.equal(result.verified, false);
    assert.equal(result.reason, 'No proof found with verificationMethod "did:webvh:QmA:example.com#absent"');
  });

  it('refuses to choose between two proofs that name the same verificationMethod', async () => {
    const provider = new InMemoryKeyProvider();
    const key = await provider.generateKey('k', 'Ed25519');
    const once = await createProof({
      document: { subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });
    const twice = await createProof({
      document: once,
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });

    const result = await verifyProof({
      document: twice,
      publicKey: key.publicKey,
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });
    assert.equal(result.verified, false);
    assert.equal(result.reason, 'Multiple proofs share verificationMethod "did:webvh:QmA:example.com#k"');
  });

  it('refuses a document with several proofs when no verificationMethod says which to check', async () => {
    const provider = new InMemoryKeyProvider();
    const key = await provider.generateKey('k', 'Ed25519');
    const first = await createProof({
      document: { subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });
    const second = await createProof({
      document: first,
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#other',
    });

    const result = await verifyProof({ document: second, publicKey: key.publicKey });
    assert.equal(result.verified, false);
    assert.match(result.reason ?? '', /Document carries 2 proofs; specify verificationMethod to choose one/);
  });

  it('reports a verification key of the wrong length as a failed verification, not a throw', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k', 'Ed25519');
    const signed = await createProof({
      document: { subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });

    const truncated = { curve: 'Ed25519' as const, bytes: new Uint8Array(5) };
    const result = await verifyProof({ document: signed, publicKey: truncated });
    assert.equal(result.verified, false);
    assert.equal(result.reason, 'Verification failed: Expected 32 bytes for a Ed25519 public key, got 5');
  });

  it('appends to a document whose proofs already form a list, keeping the list', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k', 'Ed25519');
    const first = await createProof({
      document: { subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });
    const second = await createProof({
      document: first,
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#other',
    });
    const third = await createProof({
      document: second,
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#third',
    });

    assert.equal((third['proof'] as unknown[]).length, 3);
  });

  it('appends a proof to a document that already carries one single proof, producing a list', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k', 'Ed25519');
    const first = await createProof({
      document: { subject: 'x' },
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#k',
    });
    const second = await createProof({
      document: first,
      provider,
      keyLabel: 'k',
      verificationMethod: 'did:webvh:QmA:example.com#other',
    });

    assert.equal(Array.isArray(second['proof']), true);
    assert.equal((second['proof'] as unknown[]).length, 2);
  });
});

describe('raw signature verification (signing)', () => {
  it('reports a key of the wrong length as a signing failure, not a bare throw', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k', 'Ed25519');
    const signature = await provider.sign('k', new TextEncoder().encode('message'));

    const truncated = { curve: 'Ed25519' as const, bytes: new Uint8Array(5) };
    assert.throws(
      () =>
        verifyRaw({
          message: 'message',
          signature: toMultibaseBase58(signature),
          publicKey: truncated,
        }),
      (error: unknown) => {
        assert.ok(error instanceof SigningError);
        assert.equal(
          error.message,
          'Could not verify signature: Expected 32 bytes for a Ed25519 public key, got 5',
        );
        return true;
      },
    );
  });
});

describe('version identifiers (spec 3.2.2)', () => {
  it('refuses a version number too large to be represented exactly', () => {
    assert.throws(
      () => parseVersionId('99999999999999999999-QmHash'),
      (error: unknown) => {
        assert.ok(error instanceof InvalidDocumentError);
        assert.match(error.message, /Malformed versionId ".*"; version number is out of range/);
        return true;
      },
    );
  });

  it('reads a well-formed versionId into its number and hash', () => {
    assert.deepEqual(parseVersionId('12-QmHash'), { versionNumber: 12, entryHash: 'QmHash' });
  });
});

describe('method profiles (spec 2.2)', () => {
  it('recognises the profile a log announces, and nothing for an absent or unknown method', () => {
    assert.equal(profileForMethod(undefined), undefined);
    assert.equal(profileForMethod('did:webvh:9.9'), undefined);
    assert.equal(profileForMethod('did:webvh:1.0'), DIDWEBVH_1_0_PROFILE);
    assert.equal(profileForMethod(OTL_EXTENDED_PROFILE.method), OTL_EXTENDED_PROFILE);
  });

  it('permits a curve the profile lists, and explains one it does not', () => {
    assert.equal(explainCurveRejection(OTL_EXTENDED_PROFILE, 'P-256', 'DID Management Key'), undefined);
    const message = explainCurveRejection(OTL_EXTENDED_PROFILE, 'X25519', 'DID Management Key');
    assert.equal(
      message,
      `The DID Management Key uses X25519, which profile "${OTL_EXTENDED_PROFILE.method}" does not permit for ` +
        `log-entry proofs (allowed: Ed25519, P-256).`,
    );
  });

  it('gives the KMS hint only for P-256 under the stock profile, and a plain reason otherwise', () => {
    const stock = explainCurveRejection(DIDWEBVH_1_0_PROFILE, 'P-256', 'DID Management Key') ?? '';
    assert.match(stock, /AWS KMS supports it/);
    const other = explainCurveRejection(DIDWEBVH_1_0_PROFILE, 'X25519', 'pre-rotation key') ?? '';
    assert.doesNotMatch(other, /AWS KMS/);
    assert.match(other, /^The pre-rotation key uses X25519/);
  });
});

describe('document keys recovered from a published document (spec 3.3)', () => {
  const did = 'did:webvh:QmTestScid1111111111111111111111111111111111111:vasp.example.com';

  it('recovers no keys from a document that lists no verification methods', () => {
    const document = { '@context': [], id: did } as unknown as DidDocument;
    assert.deepEqual(documentKeysOf(document), []);
  });

  it('refuses a verification method carrying no key material', () => {
    const document = {
      '@context': [],
      id: did,
      verificationMethod: [{ id: `${did}#bare`, type: 'Ed25519VerificationKey2020', controller: did }],
    } as unknown as DidDocument;
    assert.throws(
      () => documentKeysOf(document),
      (error: unknown) => {
        assert.ok(error instanceof InvalidDocumentError);
        assert.match(
          error.message,
          /Verification method ".*#bare" of type "Ed25519VerificationKey2020" carries neither/,
        );
        return true;
      },
    );
  });

  it('reads a JWK key when the multibase form is present but empty', async () => {
    const provider = new InMemoryKeyProvider();
    const key = await provider.generateKey('k', 'Ed25519');
    const x = Buffer.from(key.publicKey.bytes).toString('base64url');
    const document = {
      '@context': [],
      id: did,
      verificationMethod: [
        {
          id: `${did}#jwk`,
          type: 'JsonWebKey2020',
          controller: did,
          publicKeyMultibase: '',
          publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x },
        },
      ],
      authentication: [`${did}#jwk`],
      assertionMethod: [`${did}#jwk`],
    } as unknown as DidDocument;

    const [recovered] = documentKeysOf(document);
    assert.equal(recovered?.fragment, 'jwk');
    assert.deepEqual(recovered?.purposes, ['authentication', 'assertionMethod']);
    assert.deepEqual(
      Buffer.from(recovered?.publicKey.bytes ?? new Uint8Array()),
      Buffer.from(key.publicKey.bytes),
    );
  });
});

describe('appending a log entry (spec 3.2.2)', () => {
  it('refuses to append after a previous entry that commits to no next key', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k0', 'Ed25519');
    await provider.generateKey('k1', 'Ed25519');
    const created = await createDid({
      domain: 'vasp.example.com',
      provider,
      managementKeyLabel: 'k0',
      preRotationKeyLabel: 'k1',
      versionTime,
    });
    const uncommitted = {
      ...created.entry,
      parameters: { ...created.entry.parameters, nextKeyHashes: [] },
    } as DidLogEntry;

    await assert.rejects(
      () =>
        appendEntry({
          previousEntry: uncommitted,
          state: created.entry.state,
          provider,
          signingKeyLabel: 'k1',
          nextKeyLabel: 'k0',
          versionTime: '2026-02-01T00:00:00Z',
        }),
      /carries no nextKeyHashes/,
    );
  });

  it('treats a previous entry with no nextKeyHashes member as committing to nothing', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k0', 'Ed25519');
    await provider.generateKey('k1', 'Ed25519');
    const created = await createDid({
      domain: 'vasp.example.com',
      provider,
      managementKeyLabel: 'k0',
      preRotationKeyLabel: 'k1',
      versionTime,
    });
    const { nextKeyHashes: _dropped, ...parameters } = created.entry.parameters;
    const absent = { ...created.entry, parameters } as DidLogEntry;

    await assert.rejects(
      () =>
        appendEntry({
          previousEntry: absent,
          state: created.entry.state,
          provider,
          signingKeyLabel: 'k1',
          nextKeyLabel: 'k0',
          versionTime: '2026-02-01T00:00:00Z',
        }),
      /carries no nextKeyHashes/,
    );
  });
});

describe('creating a DID (spec 2.2, 3.2.2)', () => {
  it('carries the portable flag into the genesis parameters when it is given', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k0', 'Ed25519');
    await provider.generateKey('k1', 'Ed25519');
    const created = await createDid({
      domain: 'vasp.example.com',
      provider,
      managementKeyLabel: 'k0',
      preRotationKeyLabel: 'k1',
      versionTime,
      portable: true,
    });
    assert.equal(created.entry.parameters.portable, true);
  });

  it('publishes the services it is given in the genesis document', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k0', 'Ed25519');
    await provider.generateKey('k1', 'Ed25519');
    const created = await createDid({
      domain: 'vasp.example.com',
      provider,
      managementKeyLabel: 'k0',
      preRotationKeyLabel: 'k1',
      versionTime,
      service: [
        { id: '#whois', type: 'OtlWhois', serviceEndpoint: 'https://vasp.example.com/.well-known/whois.vp' },
      ],
    });
    assert.deepEqual(
      created.entry.state.service?.map((s) => s.id),
      ['#whois'],
    );
  });
});

describe('log validation: update keys that cannot be decoded (spec 3.2.1)', () => {
  it('reports an update key that cannot be decoded, rather than accepting or throwing', async () => {
    // A genesis entry whose only update key is not a decodable multikey. Its
    // SCID and entry hash are computed correctly, so validation reaches the
    // proof check, where the key is refused.
    const badKey = 'zABC';
    const parameters = {
      method: 'did:webvh:1.0',
      scid: SCID_PLACEHOLDER,
      updateKeys: [badKey],
      nextKeyHashes: [deriveKeyHash(badKey)],
    };
    const preliminary: DidLogEntry = {
      versionId: SCID_PLACEHOLDER,
      versionTime,
      parameters,
      state: buildDidDocument({ did: `did:webvh:${SCID_PLACEHOLDER}:vasp.example.com`, keys: [] }),
    };
    const scid = deriveScid(preliminary);
    const substituted = fromPlaceholders(preliminary, scid);
    const entryHash = deriveEntryHash(substituted, scid);
    const genesis = {
      ...substituted,
      versionId: formatVersionId(1, entryHash),
      proof: [
        {
          type: 'DataIntegrityProof',
          cryptosuite: 'eddsa-jcs-2022',
          verificationMethod: `did:key:${badKey}#${badKey}`,
          proofPurpose: 'assertionMethod',
          proofValue: 'zNotChecked',
        },
      ],
    } as unknown as DidLogEntry;

    const result = await validateDidLog([genesis], { expectedDid: `did:webvh:${scid}:vasp.example.com` });
    assert.equal(result.valid, false);
    assert.ok(
      result.issues.some((issue) => /Could not decode update key/.test(issue.message)),
      result.issues.map((issue) => issue.message).join('; '),
    );
  });
});

describe('verification methods built into a document (spec 3.3)', () => {
  it('names the DID as controller of each method it builds', async () => {
    const provider = new InMemoryKeyProvider();
    const key = await provider.generateKey('k', 'Ed25519');
    const did = 'did:webvh:QmTestScid1111111111111111111111111111111111111:vasp.example.com';
    const document = buildDidDocument({
      did,
      keys: [keyFromKeyInfo('signing', key, ['assertionMethod'])],
    });
    const [method] = document.verificationMethod ?? [];
    assert.equal((method as VerificationMethod).controller, did);
    assert.equal(method?.id, `${did}#signing`);
  });
});
