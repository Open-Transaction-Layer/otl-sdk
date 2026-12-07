import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { statusEntryFor, verifyProof } from '@open-transaction-layer/core';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';
import { issueCredential } from '../src/credential.ts';
import { InvalidCredentialError } from '../src/errors.ts';
import { OtlHostingCredentialType, OTL_HOSTING_CREDENTIAL } from '../src/hosting/type.ts';
import { invalidSubject, validSubject, type CredentialType } from '../src/registry.ts';
import { LOU_DID, LOU_VC_KEY, STATUS_LIST_URL, VASP_DID } from './fixtures.ts';

const hosting = new OtlHostingCredentialType();

function issuesOfSubject(subject: unknown): string {
  return hosting.validateSubject(subject).issues.join('\n');
}

describe('OtlHostingCredential subject validation (spec 4.14)', () => {
  const good = { id: VASP_DID, commonName: 'Example VASP' };

  it('refuses a subject that is not an object', () => {
    for (const subject of [null, 'text', 7]) {
      assert.deepEqual(hosting.validateSubject(subject), {
        valid: false,
        issues: ['credentialSubject must be an object'],
      });
    }
  });

  it('accepts a well-formed subject, with or without watchers', () => {
    assert.deepEqual(hosting.validateSubject(good), validSubject);
    assert.deepEqual(
      hosting.validateSubject({ ...good, watchers: ['https://watcher-a.example.net'] }),
      validSubject,
    );
  });

  it('requires a did:webvh subject identifier', () => {
    assert.match(
      issuesOfSubject({ ...good, id: 'did:web:vasp.example.com' }),
      /credentialSubject\.id must be a did:webvh DID/,
    );
    assert.match(
      issuesOfSubject({ commonName: 'Example VASP' }),
      /credentialSubject\.id must be a did:webvh DID/,
    );
  });

  it('requires a common name that is text, not blank, and within the length limit', () => {
    assert.match(issuesOfSubject({ id: VASP_DID, commonName: 42 }), /commonName is required \(spec 4\.14\)/);
    assert.match(issuesOfSubject({ ...good, commonName: '   ' }), /commonName must not be blank/);
    assert.match(
      issuesOfSubject({ ...good, commonName: 'x'.repeat(129) }),
      /commonName must be at most 128 characters/,
    );
    assert.equal(hosting.validateSubject({ ...good, commonName: 'x'.repeat(128) }).valid, true);
  });

  it('refuses control characters and bidirectional overrides in the common name', () => {
    const message = /commonName must not contain control characters/;
    assert.match(issuesOfSubject({ ...good, commonName: 'Example\nVASP' }), message, 'newline');
    assert.match(issuesOfSubject({ ...good, commonName: 'gro.elpmaxe‮' }), message, 'RLO override');
    assert.match(issuesOfSubject({ ...good, commonName: 'a⁦b' }), message, 'isolate');
  });

  it('keeps zero-width joiners, which some scripts need', () => {
    assert.equal(hosting.validateSubject({ ...good, commonName: 'ز‌ا' }).valid, true);
  });

  it('requires watchers to be a list of HTTPS URLs', () => {
    assert.match(
      issuesOfSubject({ ...good, watchers: 'https://w.example' }),
      /watchers must be an array of HTTPS URLs/,
    );
    assert.match(issuesOfSubject({ ...good, watchers: [42] }), /every watcher must be a string/);
    assert.match(
      issuesOfSubject({ ...good, watchers: ['http://w.example'] }),
      /watcher "http:\/\/w\.example" must be an absolute https:\/\/ URL \(spec 4\.14\)/,
    );
    assert.match(
      issuesOfSubject({ ...good, watchers: ['not a url'] }),
      /watcher "not a url" must be an absolute https/,
    );
  });

  it('refuses a watcher listed twice, since it would inflate corroboration', () => {
    const duplicated = { ...good, watchers: ['https://w.example', 'https://w.example'] };
    assert.match(issuesOfSubject(duplicated), /watcher "https:\/\/w\.example" is listed more than once/);
  });

  it('accepts an empty watcher list as equivalent to omitting it', () => {
    assert.equal(hosting.validateSubject({ ...good, watchers: [] }).valid, true);
  });
});

describe('OtlHostingCredential subject construction', () => {
  it('trims the common name and copies the watchers', async () => {
    const watchers = ['https://watcher-a.example.net'];
    const built = await hosting.buildSubject({ commonName: '  Example VASP  ', watchers });
    assert.deepEqual(built, { commonName: 'Example VASP', watchers: ['https://watcher-a.example.net'] });
    assert.notEqual(built['watchers'], watchers, 'the list is copied rather than shared');
  });

  it('leaves out watchers when none were supplied', async () => {
    const built = await hosting.buildSubject({ commonName: 'Example VASP' });
    assert.deepEqual(built, { commonName: 'Example VASP' });
    assert.equal('watchers' in built, false);
  });
});

/** A type that asks for nothing beyond a name, to reach issuance branches the hosting type never hits. */
function plainType(overrides: Partial<CredentialType<{ name: string }, { name: string }>> = {}) {
  const base: CredentialType<{ name: string }, { name: string }> = {
    typeName: 'OtlPlainCredential',
    additionalContexts: [],
    requiresCredentialStatus: false,
    requiresValidUntil: false,
    allowsSelfIssuance: false,
    buildSubject: (input) => Promise.resolve({ name: input.name }),
    validateSubject: () => validSubject,
  };
  return { ...base, ...overrides };
}

async function providerWithIssuanceKey() {
  const provider = new InMemoryKeyProvider();
  const key = await provider.generateKey('issuance', 'Ed25519');
  return { provider, key };
}

describe('issuing a credential (spec 4.3, 4.8)', () => {
  it('refuses a verification method that is not a key of the issuer (spec 3.2.1)', async () => {
    const { provider } = await providerWithIssuanceKey();
    await assert.rejects(
      () =>
        issueCredential({
          type: plainType(),
          input: { name: 'x' },
          issuer: LOU_DID,
          subject: VASP_DID,
          provider,
          keyLabel: 'issuance',
          verificationMethod: `${VASP_DID}#credential-issuance-key`,
        }),
      (error: unknown) => {
        assert.ok(error instanceof InvalidCredentialError);
        assert.match(error.message, /is not a key of the issuer/);
        return true;
      },
    );
  });

  it('refuses to self-issue a hosting credential (spec 4.13)', async () => {
    const { provider } = await providerWithIssuanceKey();
    await assert.rejects(
      () =>
        issueCredential({
          type: hosting,
          input: { commonName: 'Example VASP' },
          issuer: LOU_DID,
          subject: LOU_DID,
          provider,
          keyLabel: 'issuance',
          verificationMethod: LOU_VC_KEY,
          credentialStatus: [statusEntryFor(STATUS_LIST_URL, 1)],
        }),
      /OtlHostingCredential may not be self-issued/,
    );
  });

  it('refuses a hosting credential that carries no status entry (spec 4.13)', async () => {
    const { provider } = await providerWithIssuanceKey();
    for (const credentialStatus of [undefined, []] as const) {
      await assert.rejects(
        () =>
          issueCredential({
            type: hosting,
            input: { commonName: 'Example VASP' },
            issuer: LOU_DID,
            subject: VASP_DID,
            provider,
            keyLabel: 'issuance',
            verificationMethod: LOU_VC_KEY,
            ...(credentialStatus === undefined ? {} : { credentialStatus }),
          }),
        /OtlHostingCredential requires a credentialStatus entry/,
      );
    }
  });

  it('refuses to issue a subject the type rejects', async () => {
    const { provider } = await providerWithIssuanceKey();
    await assert.rejects(
      () =>
        issueCredential({
          type: hosting,
          input: { commonName: '   ' },
          issuer: LOU_DID,
          subject: VASP_DID,
          provider,
          keyLabel: 'issuance',
          verificationMethod: LOU_VC_KEY,
          credentialStatus: [statusEntryFor(STATUS_LIST_URL, 1)],
        }),
      /OtlHostingCredential credentialSubject is invalid: credentialSubject\.commonName must not be blank/,
    );
  });

  it('refuses a type that requires validUntil when neither the caller nor the type supplies one', async () => {
    const { provider } = await providerWithIssuanceKey();
    await assert.rejects(
      () =>
        issueCredential({
          type: plainType({ requiresValidUntil: true }),
          input: { name: 'x' },
          issuer: LOU_DID,
          subject: VASP_DID,
          provider,
          keyLabel: 'issuance',
          verificationMethod: LOU_VC_KEY,
        }),
      /OtlPlainCredential requires validUntil; verifiers MUST reject it as expired without one \(spec 4\.8\)/,
    );
  });

  it('uses the type default for validUntil when the caller supplies none', async () => {
    const { provider } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: plainType({ requiresValidUntil: true, defaultValidUntil: () => '2027-01-01T00:00:00Z' }),
      input: { name: 'x' },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
    });
    assert.equal(credential.validUntil, '2027-01-01T00:00:00Z');
  });

  it('omits validUntil when the type default is empty', async () => {
    const { provider } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: plainType({ defaultValidUntil: () => '' }),
      input: { name: 'x' },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
    });
    assert.equal('validUntil' in credential, false);
  });

  it('prefers a caller-supplied validUntil over the type default', async () => {
    const { provider } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: plainType({ defaultValidUntil: () => '2027-01-01T00:00:00Z' }),
      input: { name: 'x' },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
      validUntil: '2026-09-01T00:00:00Z',
    });
    assert.equal(credential.validUntil, '2026-09-01T00:00:00Z');
  });

  it('omits credentialStatus when a type that does not require it is given none', async () => {
    const { provider } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: plainType(),
      input: { name: 'x' },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
    });
    assert.equal('credentialStatus' in credential, false);
  });

  it('refuses a credential the type rejects as a whole, naming the issues', async () => {
    const { provider } = await providerWithIssuanceKey();
    await assert.rejects(
      () =>
        issueCredential({
          type: plainType({ validateCredential: () => invalidSubject('outer field contradicts subject') }),
          input: { name: 'x' },
          issuer: LOU_DID,
          subject: VASP_DID,
          provider,
          keyLabel: 'issuance',
          verificationMethod: LOU_VC_KEY,
        }),
      /OtlPlainCredential is invalid: outer field contradicts subject/,
    );
  });

  it('produces a credential that verifies under the issuer key, with the given id', async () => {
    const { provider, key } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: hosting,
      input: { commonName: 'Example VASP', watchers: ['https://watcher-a.example.net'] },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
      credentialStatus: [statusEntryFor(STATUS_LIST_URL, 4)],
      id: 'urn:uuid:00000000-0000-4000-8000-000000000001',
    });
    assert.equal(credential.id, 'urn:uuid:00000000-0000-4000-8000-000000000001');
    assert.deepEqual(credential.type, ['VerifiableCredential', OTL_HOSTING_CREDENTIAL]);
    const result = await verifyProof({ document: credential, publicKey: key.publicKey });
    assert.equal(result.verified, true, result.reason ?? 'no reason reported');
  });

  it('defaults the id to a urn:uuid and the validFrom to a timestamp', async () => {
    const { provider } = await providerWithIssuanceKey();
    const credential = await issueCredential({
      type: plainType(),
      input: { name: 'x' },
      issuer: LOU_DID,
      subject: VASP_DID,
      provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
    });
    assert.match(credential.id, /^urn:uuid:[0-9a-f-]{36}$/);
    assert.equal(Number.isNaN(Date.parse(credential.validFrom)), false);
  });
});
