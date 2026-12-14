import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Bitstring, buildStatusListCredential, createDid, createProof } from '@open-transaction-layer/core';
import { defaultRegistry, TrustPerimeter } from '@open-transaction-layer/credentials';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';
import { DOMAIN, LOG_URL, publishParticipant, serveMap, WHOIS_URL, type Published } from './fixtures.ts';
import {
  fetchStatusList,
  fetchWhois,
  PROVISIONAL_VP_KEY_FRAGMENT,
  ResolutionError,
  resolveAssertionKey,
  verifyWhois,
  type VerifiablePresentation,
} from '../src/index.ts';

const CONTEXT = ['https://www.w3.org/ns/credentials/v2'];

function resolutionErrorMatching(pattern: RegExp) {
  return (error: unknown): boolean => {
    assert.ok(error instanceof ResolutionError, `expected a ResolutionError, got ${String(error)}`);
    assert.match(error.message, pattern);
    return true;
  };
}

/** A presentation signed by the holder's key of the given label and fragment. */
async function signedPresentation(
  published: Published,
  keyLabel: string,
  fragment: string,
  extra: Record<string, unknown> = {},
): Promise<VerifiablePresentation> {
  const document = await createProof({
    document: {
      '@context': CONTEXT,
      type: ['VerifiablePresentation'],
      holder: published.created.did,
      verifiableCredential: [],
      ...extra,
    },
    provider: published.provider,
    keyLabel,
    verificationMethod: `${published.created.did}#${fragment}`,
    proofPurpose: 'authentication',
  });
  return document as unknown as VerifiablePresentation;
}

function verifierFor(published: Published, presentation?: VerifiablePresentation, vpKeyFragment?: string) {
  const fetch = serveMap(published.routes);
  return verifyWhois({
    did: published.created.did,
    registry: defaultRegistry(),
    trustPerimeter: new TrustPerimeter(),
    resolveAssertionKey: resolveAssertionKey({ fetch }),
    fetchStatusList: () => Promise.reject(new Error('no status list is expected in these tests')),
    fetchOptions: { fetch },
    ...(presentation !== undefined ? { presentation } : {}),
    ...(vpKeyFragment !== undefined ? { vpKeyFragment } : {}),
  });
}

describe('fetching a whois presentation (spec 4.4)', () => {
  it('refuses to fetch whois for a DID whose log does not validate', async () => {
    const published = await publishParticipant();
    const entries = published.entries.map((entry) => ({ ...entry }));
    // Changing a version time breaks that entry's hash, so the log is rejected.
    (entries[1] as { versionTime: string }).versionTime = '2030-01-01T00:00:00Z';
    const routes = {
      ...published.routes,
      [LOG_URL]: entries.map((entry) => JSON.stringify(entry)).join('\n'),
    };

    await assert.rejects(
      () => fetchWhois(published.created.did, { fetch: serveMap(routes) }),
      resolutionErrorMatching(/^Cannot fetch whois for "did:webvh:.*": its DID log failed validation:/),
    );
  });

  it('fetches the implicit /whois.vp endpoint when the log advertises no whois service', async () => {
    const provider = new InMemoryKeyProvider();
    await provider.generateKey('k0', 'Ed25519');
    await provider.generateKey('k1', 'Ed25519');
    const created = await createDid({
      domain: DOMAIN,
      provider,
      managementKeyLabel: 'k0',
      preRotationKeyLabel: 'k1',
      versionTime: '2026-01-01T00:00:00Z',
    });
    const presentation = { '@context': CONTEXT, type: ['VerifiablePresentation'], holder: created.did };
    const routes = {
      [LOG_URL]: JSON.stringify(created.entry),
      [WHOIS_URL]: JSON.stringify(presentation),
    };

    const fetched = await fetchWhois(created.did, { fetch: serveMap(routes) });
    assert.equal(fetched.holder, created.did);
  });

  it('uses an explicit #whois service instead of the implicit endpoint', async () => {
    const endpoint = `https://${DOMAIN}/credentials/participant.vp`;
    const { created, routes } = await publishParticipant(endpoint);
    const presentation = {
      '@context': CONTEXT,
      type: ['VerifiablePresentation'],
      holder: created.did,
      verifiableCredential: [],
    };
    const fetched = await fetchWhois(created.did, {
      fetch: serveMap({ ...routes, [endpoint]: JSON.stringify(presentation) }),
    });
    assert.deepEqual(fetched, presentation);
  });

  it('refuses a presentation served for a different holder', async () => {
    const published = await publishParticipant();
    const routes = {
      ...published.routes,
      [WHOIS_URL]: JSON.stringify({
        '@context': CONTEXT,
        type: ['VerifiablePresentation'],
        holder: 'did:webvh:QmX:x',
      }),
    };
    await assert.rejects(
      () => fetchWhois(published.created.did, { fetch: serveMap(routes) }),
      resolutionErrorMatching(/declares holder "did:webvh:QmX:x", not "did:webvh/),
    );
  });
});

describe('verifying a presentation the caller supplies (spec 5.3)', () => {
  it('refuses a supplied presentation that names another holder', async () => {
    const published = await publishParticipant();
    const forged = {
      '@context': CONTEXT,
      type: ['VerifiablePresentation'],
      holder: 'did:webvh:QmX:attacker.example',
      verifiableCredential: [],
    };
    await assert.rejects(
      () => verifierFor(published, forged),
      resolutionErrorMatching(
        /^Presentation declares holder "did:webvh:QmX:attacker\.example", not "did:webvh/,
      ),
    );
  });

  it('verifies a presentation signed by the key the holder authenticates with', async () => {
    const published = await publishParticipant();
    const presentation = await signedPresentation(published, 'assertion', 'assertion-key');

    const result = await verifierFor(published, presentation);
    assert.equal(result.presentationVerified, true, result.presentationIssue ?? 'no reason reported');
    assert.equal(result.presentationIssue, undefined);
  });

  it('reports a presentation signed by a key other than the one it names', async () => {
    // The proof names the holder's assertion key, but the signature was made with
    // the issuance key, so the presentation does not verify.
    const published = await publishParticipant();
    const presentation = await signedPresentation(published, 'issuance', 'assertion-key');

    const result = await verifierFor(published, presentation);
    assert.equal(result.presentationVerified, false);
    assert.equal(result.presentationIssue, 'Signature does not verify against the supplied key');
  });

  it('reports a presentation whose named key the holder does not designate for authentication', async () => {
    // The relationship check runs before the method lookup, so a key that is not
    // referenced under authentication is refused for that reason.
    const published = await publishParticipant();
    const presentation = await signedPresentation(published, 'assertion', 'assertion-key');

    const result = await verifierFor(published, presentation, '#no-such-key');
    assert.equal(result.presentationVerified, false);
    assert.match(result.presentationIssue ?? '', /does not reference ".*#no-such-key" under authentication/);
  });

  it('uses the provisional key fragment by default, and the override when given', async () => {
    assert.equal(PROVISIONAL_VP_KEY_FRAGMENT, '#assertion-key');
    const published = await publishParticipant();
    const presentation = await signedPresentation(published, 'auth-only', 'auth-only-key');

    // The default fragment names a different key, so the override is what makes
    // this presentation verify.
    const byDefault = await verifierFor(published, presentation);
    assert.equal(byDefault.presentationVerified, false);
    const overridden = await verifierFor(published, presentation, '#auth-only-key');
    assert.equal(overridden.presentationVerified, true, overridden.presentationIssue ?? 'no reason reported');
  });

  it('reports a presentation with no proof, and fails each credential it holds', async () => {
    const published = await publishParticipant();
    const unsigned = {
      '@context': CONTEXT,
      type: ['VerifiablePresentation'],
      holder: published.created.did,
      verifiableCredential: [{ type: ['VerifiableCredential', 'OtlFutureCredential'] }],
    } as unknown as VerifiablePresentation;

    const result = await verifierFor(published, unsigned);
    assert.equal(result.presentationVerified, false);
    assert.equal(result.presentationIssue, 'Presentation carries no proof');
    assert.equal(result.credentials.length, 1);
    assert.equal(result.credentials[0]?.skipped, true);
    assert.equal(result.credentials[0].valid, false);
    assert.match(
      result.credentials[0].issues.join('; '),
      /Presentation proof did not verify: Presentation carries no proof \(spec 5\.3\)/,
    );
    assert.equal(result.valid.length, 0);
  });

  it('treats a presentation with no credential list as holding nothing', async () => {
    const published = await publishParticipant();
    const bare = {
      '@context': CONTEXT,
      type: ['VerifiablePresentation'],
      holder: published.created.did,
    } as unknown as VerifiablePresentation;

    const result = await verifierFor(published, bare);
    assert.deepEqual(result.credentials, []);
    assert.deepEqual(result.valid, []);
    assert.equal(result.presentationVerified, false);
  });
});

describe('fetching a status list (spec 5.2)', () => {
  it('returns a status list whose bitstring decodes', async () => {
    const published = await publishParticipant();
    const list = await buildStatusListCredential({
      issuer: published.created.did,
      statusListCredentialUrl: 'https://lou.example.org/.well-known/status-lists/1',
      bitstring: Bitstring.create(),
      provider: published.provider,
      keyLabel: 'issuance',
      verificationMethod: `${published.created.did}#credential-issuance-key`,
      validFrom: '2026-05-31T00:00:00Z',
      validUntil: '2026-07-01T00:00:00Z',
    });
    const fetched = await fetchStatusList({
      fetch: serveMap({ 'https://lou.example.org/s': JSON.stringify(list) }),
    })('https://lou.example.org/s');
    assert.equal(fetched.issuer, published.created.did);
  });

  it('refuses a status list whose subject is not a bitstring list', async () => {
    const other = {
      '@context': CONTEXT,
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: 'did:webvh:QmX:x',
      credentialSubject: { type: 'Other', statusPurpose: 'revocation', encodedList: 'zZ' },
    };
    await assert.rejects(
      () =>
        fetchStatusList({ fetch: serveMap({ 'https://lou.example.org/s': JSON.stringify(other) }) })(
          'https://lou.example.org/s',
        ),
      /credentialSubject\.type must be "BitstringStatusList", got "Other"/,
    );
  });

  it('reports a status list that cannot be fetched', async () => {
    await assert.rejects(
      () => fetchStatusList({ fetch: serveMap({}) })('https://lou.example.org/missing'),
      /HTTP 404 fetching "https:\/\/lou\.example\.org\/missing"/,
    );
  });
});
