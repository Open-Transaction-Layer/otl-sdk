import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { UnknownCredentialTypeError } from '../src/errors.ts';
import { OtlHostingCredentialType, OTL_HOSTING_CREDENTIAL } from '../src/hosting/type.ts';
import { OtlLeiCredentialType, OTL_LEI_CREDENTIAL } from '../src/lei/type.ts';
import { CredentialTypeRegistry, validSubject, type CredentialType } from '../src/registry.ts';
import { TrustPerimeter } from '../src/trust.ts';
import { InMemoryStatusListMemory } from '../src/verify.ts';
import { LOU_DID, OTHER_LOU_DID, STATUS_LIST_URL, VASP_DID } from './fixtures.ts';

function namedType(typeName: string, marker = 'first'): CredentialType {
  return {
    typeName,
    additionalContexts: [],
    requiresCredentialStatus: false,
    requiresValidUntil: false,
    allowsSelfIssuance: false,
    buildSubject: () => Promise.resolve({ marker }),
    validateSubject: () => validSubject,
  };
}

describe('credential type registry (spec 4.4)', () => {
  it('returns a registered type by name, and refuses an unknown one', () => {
    const registry = new CredentialTypeRegistry().register(new OtlLeiCredentialType());
    assert.equal(registry.get(OTL_LEI_CREDENTIAL).typeName, OTL_LEI_CREDENTIAL);
    assert.throws(() => registry.get('OtlUnknownCredential'), UnknownCredentialTypeError);
  });

  it('reports whether a type is registered, and lists the names in registration order', () => {
    const registry = new CredentialTypeRegistry()
      .register(new OtlLeiCredentialType())
      .register(new OtlHostingCredentialType());
    assert.equal(registry.has(OTL_LEI_CREDENTIAL), true);
    assert.equal(registry.has('OtlUnknownCredential'), false);
    assert.deepEqual(registry.typeNames(), [OTL_LEI_CREDENTIAL, OTL_HOSTING_CREDENTIAL]);
  });

  it('replaces the type of a name that is registered again', async () => {
    const registry = new CredentialTypeRegistry()
      .register(namedType('OtlDuplicate', 'first'))
      .register(namedType('OtlDuplicate', 'second'));
    assert.deepEqual(registry.typeNames(), ['OtlDuplicate']);
    assert.equal(registry.get('OtlDuplicate').typeName, 'OtlDuplicate');
    assert.deepEqual(await registry.get('OtlDuplicate').buildSubject({}), { marker: 'second' });
  });

  it('identifies a credential by the first type in its own type array that it recognises', () => {
    const registry = new CredentialTypeRegistry()
      .register(new OtlLeiCredentialType())
      .register(new OtlHostingCredentialType());
    const credential = {
      type: ['VerifiableCredential', 'OtlFuture', OTL_HOSTING_CREDENTIAL, OTL_LEI_CREDENTIAL],
    };
    assert.equal(registry.identify(credential)?.typeName, OTL_HOSTING_CREDENTIAL);
  });

  it('identifies nothing when the type is not a list, or no entry is recognised', () => {
    const registry = new CredentialTypeRegistry().register(new OtlLeiCredentialType());
    assert.equal(
      registry.identify({ type: OTL_LEI_CREDENTIAL }),
      undefined,
      'a bare string is not a type array',
    );
    assert.equal(registry.identify({}), undefined);
    assert.equal(registry.identify(null), undefined);
    assert.equal(registry.identify('OtlLeiCredential'), undefined);
    assert.equal(registry.identify({ type: ['VerifiableCredential', 'OtlFuture'] }), undefined);
  });

  it('skips entries in a type array that are not text', () => {
    const registry = new CredentialTypeRegistry().register(new OtlLeiCredentialType());
    const credential = { type: [42, null, OTL_LEI_CREDENTIAL] };
    assert.equal(registry.identify(credential)?.typeName, OTL_LEI_CREDENTIAL);
  });
});

describe('trust perimeter (spec 6.1)', () => {
  it('trusts an issuer only for the credential types it was given', () => {
    const trust = new TrustPerimeter().addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL]);
    assert.equal(trust.trusts(LOU_DID, OTL_LEI_CREDENTIAL), true);
    assert.equal(trust.trusts(LOU_DID, OTL_HOSTING_CREDENTIAL), false);
    assert.equal(trust.trusts(OTHER_LOU_DID, OTL_LEI_CREDENTIAL), false);
  });

  it('extends an existing issuer with further types, and keeps a note given at any point', () => {
    const trust = new TrustPerimeter()
      .addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL], 'first note')
      .addIssuer(LOU_DID, [OTL_HOSTING_CREDENTIAL]);
    assert.equal(trust.trusts(LOU_DID, OTL_HOSTING_CREDENTIAL), true);
    assert.deepEqual(trust.issuers(), [
      { did: LOU_DID, credentialTypes: [OTL_HOSTING_CREDENTIAL, OTL_LEI_CREDENTIAL], note: 'first note' },
    ]);
  });

  it('removes an issuer entirely, along with its note', () => {
    const trust = new TrustPerimeter().addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL], 'compromised later');
    trust.removeIssuer(LOU_DID);
    assert.equal(trust.trusts(LOU_DID, OTL_LEI_CREDENTIAL), false);
    assert.deepEqual(trust.issuers(), []);
  });

  it('removes only the named types, and drops the issuer once none remain', () => {
    const trust = new TrustPerimeter()
      .addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL, OTL_HOSTING_CREDENTIAL], 'note')
      .removeIssuer(LOU_DID, [OTL_HOSTING_CREDENTIAL]);
    assert.equal(trust.trusts(LOU_DID, OTL_LEI_CREDENTIAL), true);
    assert.equal(trust.trusts(LOU_DID, OTL_HOSTING_CREDENTIAL), false);
    assert.equal(trust.issuers()[0]?.note, 'note');

    trust.removeIssuer(LOU_DID, [OTL_LEI_CREDENTIAL]);
    assert.deepEqual(trust.issuers(), []);
  });

  it('treats removing types from an issuer it never trusted as a no-op', () => {
    const trust = new TrustPerimeter().addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL]);
    trust.removeIssuer(OTHER_LOU_DID, [OTL_LEI_CREDENTIAL]);
    assert.equal(trust.trusts(LOU_DID, OTL_LEI_CREDENTIAL), true);
    assert.equal(trust.issuers().length, 1);
  });

  it('switches counterparties between allowed and denied, so one state wins', () => {
    const trust = new TrustPerimeter();
    trust.denyCounterparty(VASP_DID);
    assert.equal(trust.isDenied(VASP_DID), true);
    trust.allowCounterparty(VASP_DID);
    assert.equal(trust.isDenied(VASP_DID), false);
    assert.equal(trust.isExplicitlyAllowed(VASP_DID), true);
    trust.denyCounterparty(VASP_DID);
    assert.equal(trust.isExplicitlyAllowed(VASP_DID), false);
    assert.equal(trust.isDenied(VASP_DID), true);
  });

  it('starts with no counterparties of either kind when none are given', () => {
    const trust = new TrustPerimeter({ issuers: [] });
    assert.equal(trust.isDenied(VASP_DID), false);
    assert.equal(trust.isExplicitlyAllowed(VASP_DID), false);
    assert.deepEqual(trust.toJSON(), { issuers: [], allowedCounterparties: [], deniedCounterparties: [] });
  });

  it('loads counterparties and notes from its data, and round-trips through JSON', () => {
    const data = {
      issuers: [{ did: LOU_DID, credentialTypes: [OTL_LEI_CREDENTIAL], note: 'LOU of record' }],
      allowedCounterparties: [VASP_DID],
      deniedCounterparties: [OTHER_LOU_DID],
    };
    const trust = TrustPerimeter.fromJSON(data);
    assert.equal(trust.isExplicitlyAllowed(VASP_DID), true);
    assert.equal(trust.isDenied(OTHER_LOU_DID), true);
    assert.deepEqual(trust.toJSON(), data);
    assert.deepEqual(JSON.parse(JSON.stringify(trust)) as unknown, data);
  });
});

describe('status list memory (spec 5.2)', () => {
  it('remembers the newest version recorded for each list', () => {
    const memory = new InMemoryStatusListMemory();
    assert.equal(memory.lastAccepted(STATUS_LIST_URL), undefined);
    memory.record(STATUS_LIST_URL, '2026-05-31T00:00:00Z');
    memory.record(STATUS_LIST_URL, '2026-06-01T00:00:00Z');
    assert.equal(memory.lastAccepted(STATUS_LIST_URL), '2026-06-01T00:00:00Z');
  });

  it('keeps the newer version when an older one is recorded afterwards', () => {
    const memory = new InMemoryStatusListMemory();
    memory.record(STATUS_LIST_URL, '2026-06-01T00:00:00Z');
    memory.record(STATUS_LIST_URL, '2026-05-01T00:00:00Z');
    assert.equal(memory.lastAccepted(STATUS_LIST_URL), '2026-06-01T00:00:00Z');
  });

  it('compares versions as instants, not as text, across time zones', () => {
    // 01:00 at +01:00 is 00:00 UTC, which is earlier than 00:30 UTC even though
    // the text "01:00..." sorts after "00:30...".
    const memory = new InMemoryStatusListMemory();
    memory.record(STATUS_LIST_URL, '2026-05-31T00:30:00Z');
    memory.record(STATUS_LIST_URL, '2026-05-31T01:00:00+01:00');
    assert.equal(memory.lastAccepted(STATUS_LIST_URL), '2026-05-31T00:30:00Z');
  });

  it('keeps each list separate from the others', () => {
    const memory = new InMemoryStatusListMemory();
    memory.record(STATUS_LIST_URL, '2026-05-31T00:00:00Z');
    assert.equal(memory.lastAccepted('https://other.example/list'), undefined);
  });
});
