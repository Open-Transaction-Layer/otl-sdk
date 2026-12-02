import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  appendEntry,
  deactivate,
  type DidDocument,
  type VerificationMethod,
} from '@open-transaction-layer/core';
import { DOCUMENT_URL, LOG_URL, publishParticipant, serveMap, type Published } from './fixtures.ts';
import {
  ResolutionError,
  resolveDid,
  resolveVerificationKey,
  serviceEndpointOf,
  validateDid,
} from '../src/index.ts';

/** A copy of the published document that a test may then damage. */
function copyOfState(published: Published): DidDocument {
  return structuredClone(published.withWhois.state) as DidDocument;
}

/** Edit one verification method of a document copy, leaving the rest untouched. */
function editMethod(
  state: DidDocument,
  fragment: string,
  edit: (method: Record<string, unknown>) => void,
): DidDocument {
  const methods = (state.verificationMethod ?? []).map((method) => {
    if (method.id !== `${state.id}#${fragment}`) return method;
    const copy: Record<string, unknown> = { ...method };
    edit(copy);
    return copy as unknown as VerificationMethod;
  });
  return { ...state, verificationMethod: methods };
}

/** Serve the published log with one more entry, signed by the chain's next key. */
async function extendedWith(published: Published, state: DidDocument): Promise<Record<string, string>> {
  const next = await appendEntry({
    previousEntry: published.withWhois,
    state,
    provider: published.provider,
    signingKeyLabel: 'k2',
    nextKeyLabel: 'k3',
    versionTime: '2026-03-01T00:00:00Z',
  });
  const log = [...published.entries, next].map((entry) => JSON.stringify(entry)).join('\n');
  return { ...published.routes, [LOG_URL]: log };
}

function resolutionErrorMatching(pattern: RegExp) {
  return (error: unknown): boolean => {
    assert.ok(error instanceof ResolutionError, `expected a ResolutionError, got ${String(error)}`);
    assert.match(error.message, pattern);
    return true;
  };
}

describe('DID log parsing (spec 2.3)', () => {
  it('refuses a log that is not JSON Lines', async () => {
    const published = await publishParticipant();
    const routes = { ...published.routes, [LOG_URL]: 'this is not a log' };
    await assert.rejects(
      () => validateDid(published.created.did, { fetch: serveMap(routes) }),
      resolutionErrorMatching(
        /^Could not parse the DID log at https:\/\/lou\.example\.org\/\.well-known\/did\.jsonl$/,
      ),
    );
  });

  it('applies the pre-rotation requirement when the caller asks for it', async () => {
    const published = await publishParticipant();
    const validated = await validateDid(published.created.did, {
      fetch: serveMap(published.routes),
      requirePreRotation: true,
    });
    assert.equal(validated.valid, true, validated.issues.map((i) => i.message).join('; '));
  });

  it('names the id a document declares when it is not the DID asked for', async () => {
    // A document that is not an object at all has no id, which is reported as such.
    const published = await publishParticipant();
    await assert.rejects(
      () => resolveDid(published.created.did, { fetch: serveMap({ [DOCUMENT_URL]: 'null' }) }),
      resolutionErrorMatching(/declares id "undefined", not "did:webvh/),
    );
  });
});

describe('resolving a verification key from a validated log (spec 3.2.1)', () => {
  it('resolves a key that the log publishes as a JWK', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = editMethod(copyOfState(published), 'credential-issuance-key', (method) => {
      delete method['publicKeyMultibase'];
      method['publicKeyJwk'] = {
        kty: 'OKP',
        crv: 'Ed25519',
        x: Buffer.from(published.issuance.publicKey.bytes).toString('base64url'),
      };
    });
    const routes = await extendedWith(published, state);

    const key = await resolveVerificationKey(did, '#credential-issuance-key', { fetch: serveMap(routes) });
    assert.equal(key.curve, 'Ed25519');
    assert.deepEqual(Buffer.from(key.bytes), Buffer.from(published.issuance.publicKey.bytes));
  });

  it('refuses a method that carries neither a multibase nor a JWK key', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = editMethod(copyOfState(published), 'credential-issuance-key', (method) => {
      delete method['publicKeyMultibase'];
    });
    const routes = await extendedWith(published, state);

    await assert.rejects(
      () => resolveVerificationKey(did, '#credential-issuance-key', { fetch: serveMap(routes) }),
      resolutionErrorMatching(/carries neither publicKeyMultibase nor publicKeyJwk/),
    );
  });

  it('treats an empty publicKeyMultibase as absent', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = editMethod(copyOfState(published), 'credential-issuance-key', (method) => {
      method['publicKeyMultibase'] = '';
    });
    const routes = await extendedWith(published, state);

    await assert.rejects(
      () => resolveVerificationKey(did, '#credential-issuance-key', { fetch: serveMap(routes) }),
      resolutionErrorMatching(/carries neither publicKeyMultibase nor publicKeyJwk/),
    );
  });

  it('refuses a method controlled by a different DID', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = editMethod(copyOfState(published), 'credential-issuance-key', (method) => {
      method['controller'] = 'did:webvh:QmOtherScid2222222222222222222222222222222222:elsewhere.example';
    });
    const routes = await extendedWith(published, state);

    await assert.rejects(
      () => resolveVerificationKey(did, '#credential-issuance-key', { fetch: serveMap(routes) }),
      resolutionErrorMatching(/is controlled by "did:webvh:QmOther.*:elsewhere\.example", not "did:webvh/),
    );
  });

  it('refuses a key from a DID whose latest entry deactivates it', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const closed = await deactivate({
      did,
      previousEntry: published.withWhois,
      provider: published.provider,
      signingKeyLabel: 'k2',
      nextKeyLabel: 'k3',
      versionTime: '2026-03-01T00:00:00Z',
    });
    const routes = {
      ...published.routes,
      [LOG_URL]: [...published.entries, closed].map((entry) => JSON.stringify(entry)).join('\n'),
    };

    const validated = await validateDid(did, { fetch: serveMap(routes) });
    assert.equal(validated.valid, true, validated.issues.map((i) => i.message).join('; '));
    assert.equal(validated.deactivated, true);

    await assert.rejects(
      () => resolveVerificationKey(did, '#credential-issuance-key', { fetch: serveMap(routes) }),
      resolutionErrorMatching(new RegExp(`"${did}" has been deactivated`)),
    );
  });

  it('accepts an embedded assertionMethod reference that names the key', async () => {
    // DID Core allows a verification method to be embedded in a relationship
    // rather than referenced by id. The reference is read from its id.
    const published = await publishParticipant();
    const did = published.created.did;
    const state = copyOfState(published);
    const embedded = (state.verificationMethod ?? []).find((m) => m.id === `${did}#credential-issuance-key`);
    const routes = await extendedWith(published, {
      ...state,
      assertionMethod: [embedded as unknown as string],
    });

    const key = await resolveVerificationKey(did, '#credential-issuance-key', {
      fetch: serveMap(routes),
      relationship: 'assertionMethod',
    });
    assert.deepEqual(Buffer.from(key.bytes), Buffer.from(published.issuance.publicKey.bytes));
  });

  it('refuses a relationship that is not a list of references', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = {
      ...copyOfState(published),
      assertionMethod: 'credential-issuance-key' as unknown as string[],
    };
    const routes = await extendedWith(published, state);

    await assert.rejects(
      () =>
        resolveVerificationKey(did, '#credential-issuance-key', {
          fetch: serveMap(routes),
          relationship: 'assertionMethod',
        }),
      resolutionErrorMatching(/does not reference .* under assertionMethod/),
    );
  });

  it('does not count an embedded method with no id as a reference to anything', async () => {
    const published = await publishParticipant();
    const did = published.created.did;
    const state = {
      ...copyOfState(published),
      assertionMethod: [{ type: 'Multikey' }] as unknown as string[],
    };
    const routes = await extendedWith(published, state);

    await assert.rejects(
      () =>
        resolveVerificationKey(did, '#credential-issuance-key', {
          fetch: serveMap(routes),
          relationship: 'assertionMethod',
        }),
      resolutionErrorMatching(/does not reference .* under assertionMethod/),
    );
  });
});

describe('serviceEndpointOf (spec 3, 4.4)', () => {
  const did = 'did:webvh:QmTestScid1111111111111111111111111111111111111:lou.example.org';
  const document: DidDocument = {
    '@context': [],
    id: did,
    service: [
      {
        id: `${did}#whois`,
        type: 'OtlWhois',
        serviceEndpoint: 'https://lou.example.org/.well-known/whois.vp',
      },
      { id: `${did}#structured`, type: 'Other', serviceEndpoint: { uri: 'https://x.example/' } },
    ],
  };

  it('finds an endpoint by fragment, with or without the leading #', () => {
    assert.equal(serviceEndpointOf(document, '#whois'), 'https://lou.example.org/.well-known/whois.vp');
    assert.equal(serviceEndpointOf(document, 'whois'), 'https://lou.example.org/.well-known/whois.vp');
  });

  it('returns undefined for an endpoint that is not a plain URL string', () => {
    assert.equal(serviceEndpointOf(document, '#structured'), undefined);
  });

  it('returns undefined for a fragment the document does not advertise', () => {
    assert.equal(serviceEndpointOf(document, '#absent'), undefined);
  });

  it('returns undefined when the document has no service at all', () => {
    assert.equal(serviceEndpointOf({ '@context': [], id: did }, '#whois'), undefined);
  });
});
