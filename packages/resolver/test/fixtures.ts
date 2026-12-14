/**
 * Shared test fixtures for the resolver edge-case suites.
 *
 * A participant is published as a real, validly signed did:webvh log and
 * served from an in-memory origin, so every test exercises the same code path
 * a live resolver would take.
 */

import { addService, createDid, keyFromKeyInfo, type DidLogEntry } from '@open-transaction-layer/core';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';

export const DOMAIN = 'lou.example.org';
export const LOG_URL = `https://${DOMAIN}/.well-known/did.jsonl`;
export const DOCUMENT_URL = `https://${DOMAIN}/.well-known/did.json`;
export const WHOIS_URL = `https://${DOMAIN}/whois.vp`;

/** A fetch that serves a fixed map of URLs, and answers 404 for the rest. */
export function serveMap(routes: Record<string, string>): typeof globalThis.fetch {
  return ((input: URL | string) => {
    const body = routes[String(input)];
    return Promise.resolve(new Response(body ?? null, { status: body === undefined ? 404 : 200 }));
  }) as unknown as typeof globalThis.fetch;
}

/**
 * Publish a participant with a genesis entry and a `#whois` service.
 *
 * Key labels follow the chain: `k0` manages, `k1` is committed in genesis, `k2`
 * signs the second entry and commits `k3`.
 */
export async function publishParticipant(whoisEndpoint = WHOIS_URL) {
  const provider = new InMemoryKeyProvider();
  for (const label of ['k0', 'k1', 'k2', 'k3']) await provider.generateKey(label, 'Ed25519');
  const issuance = await provider.generateKey('issuance', 'Ed25519');
  const assertion = await provider.generateKey('assertion', 'Ed25519');
  const authOnly = await provider.generateKey('auth-only', 'Ed25519');

  const created = await createDid({
    domain: DOMAIN,
    provider,
    managementKeyLabel: 'k0',
    preRotationKeyLabel: 'k1',
    versionTime: '2026-01-01T00:00:00Z',
    keys: [
      keyFromKeyInfo('credential-issuance-key', issuance, ['assertionMethod']),
      keyFromKeyInfo('assertion-key', assertion, ['assertionMethod', 'authentication']),
      keyFromKeyInfo('auth-only-key', authOnly, ['authentication']),
    ],
  });

  const withWhois = await addService({
    did: created.did,
    previousEntry: created.entry,
    provider,
    signingKeyLabel: 'k1',
    nextKeyLabel: 'k2',
    versionTime: '2026-02-01T00:00:00Z',
    service: { id: '#whois', type: 'LinkedVerifiablePresentation', serviceEndpoint: whoisEndpoint },
  });

  const entries: DidLogEntry[] = [created.entry, withWhois];
  const routes: Record<string, string> = {
    [LOG_URL]: entries.map((entry) => JSON.stringify(entry)).join('\n'),
    [DOCUMENT_URL]: JSON.stringify(withWhois.state),
  };

  return { provider, created, withWhois, entries, routes, issuance, assertion, authOnly };
}

export type Published = Awaited<ReturnType<typeof publishParticipant>>;
