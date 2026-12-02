import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Bitstring, createProof, type StatusListCredential } from '@open-transaction-layer/core';
import { issueCredential } from '../src/credential.ts';
import { defaultRegistry } from '../src/index.ts';
import { OTL_LEI_CREDENTIAL, OtlLeiCredentialType } from '../src/lei/type.ts';
import { TrustPerimeter } from '../src/trust.ts';
import {
  InMemoryStatusListMemory,
  verifyCredential,
  type FetchStatusList,
  type ResolveAssertionKey,
  type VerifyCredentialOptions,
} from '../src/verify.ts';
import {
  gleifResponse,
  issuerSetup,
  LOU_DID,
  LOU_VC_KEY,
  OTHER_LOU_DID,
  STATUS_LIST_URL,
  stubFetch,
  TEST_LEI,
  VASP_DID,
} from './fixtures.ts';

/** The fixed clock every case uses, so validity never depends on the wall clock. */
const NOW = new Date('2026-06-01T00:00:00Z');
/** A status list window that contains NOW. */
const LIST_WINDOW = { validFrom: '2026-05-31T00:00:00Z', validUntil: '2026-07-01T00:00:00Z' };

type Setup = Awaited<ReturnType<typeof issuerSetup>>;

const setupIssuer = (revoked: readonly number[] = []): Promise<Setup> => issuerSetup(revoked, LIST_WINDOW);

async function issueLei(setup: Setup, statusIndex = 7): Promise<Record<string, unknown>> {
  const credential = await issueCredential({
    type: new OtlLeiCredentialType(),
    input: { lei: TEST_LEI, gleif: { fetch: stubFetch(gleifResponse()) } },
    issuer: LOU_DID,
    subject: VASP_DID,
    provider: setup.provider,
    keyLabel: 'issuance',
    verificationMethod: LOU_VC_KEY,
    credentialStatus: setup.statusEntry(statusIndex),
    validFrom: '2026-01-01T00:00:00Z',
  });
  return credential as unknown as Record<string, unknown>;
}

const louTrust = (): TrustPerimeter => new TrustPerimeter().addIssuer(LOU_DID, [OTL_LEI_CREDENTIAL]);

function verify(setup: Setup, credential: unknown, overrides: Partial<VerifyCredentialOptions> = {}) {
  return verifyCredential({
    credential,
    registry: defaultRegistry(),
    trustPerimeter: louTrust(),
    resolveAssertionKey: setup.resolveAssertionKey,
    fetchStatusList: setup.fetchStatusList,
    now: NOW,
    ...overrides,
  });
}

/** A deep copy the test may damage without touching the original. */
function copyOf(value: unknown): Record<string, unknown> {
  return structuredClone(value) as Record<string, unknown>;
}

function statusEntryOf(credential: Record<string, unknown>): Record<string, unknown> {
  const [entry] = credential['credentialStatus'] as Record<string, unknown>[];
  if (entry === undefined) throw new Error('the test credential has no status entry');
  return entry;
}

/** A status list fetcher that serves exactly the given value. */
const serving =
  (list: unknown): FetchStatusList =>
  () =>
    Promise.resolve(list as StatusListCredential);

function issuesOf(result: { issues: readonly string[] }): string {
  return result.issues.join('\n');
}

describe('verifying a credential: the baseline (spec 5.3)', () => {
  it('accepts a well-formed credential under the local trust perimeter at a fixed clock', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup));
    assert.equal(result.valid, true, issuesOf(result));
    assert.equal(result.typeName, OTL_LEI_CREDENTIAL);
    assert.deepEqual(result.issues, []);
  });
});

describe('verifying a credential: trust perimeter and structure (spec 5.3, 6.1)', () => {
  it('checks the trust perimeter before any network request', async () => {
    const setup = await setupIssuer();
    let statusFetches = 0;
    let keyResolutions = 0;
    const result = await verifyCredential({
      credential: await issueLei(setup),
      registry: defaultRegistry(),
      trustPerimeter: new TrustPerimeter(),
      resolveAssertionKey: (did, method) => {
        keyResolutions += 1;
        return setup.resolveAssertionKey(did, method);
      },
      fetchStatusList: (url) => {
        statusFetches += 1;
        return setup.fetchStatusList(url);
      },
      now: NOW,
    });

    assert.equal(result.valid, false);
    assert.equal(result.typeName, OTL_LEI_CREDENTIAL);
    assert.match(issuesOf(result), /is not in the local trust perimeter for OtlLeiCredential \(spec 6\.1\)/);
    assert.equal(statusFetches, 0, 'no status list may be fetched for an untrusted issuer');
    assert.equal(keyResolutions, 0, 'no issuer key may be resolved for an untrusted issuer');
  });

  it('refuses a credential about a counterparty on the local deny list', async () => {
    const setup = await setupIssuer();
    const trust = louTrust().denyCounterparty(VASP_DID);
    const result = await verify(setup, await issueLei(setup), { trustPerimeter: trust });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      new RegExp(`Subject "${VASP_DID}" is on the local deny list \\(spec 6\\.1\\)`),
    );
  });

  it('refuses a type array that does not begin with VerifiableCredential (spec 4.3)', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['type'] = ['Impostor', OTL_LEI_CREDENTIAL];
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /type array must begin with "VerifiableCredential" \(spec 4\.3\)/);
  });

  it('refuses a self-issued LEI credential (spec 4.8)', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['credentialSubject'] = { ...(credential['credentialSubject'] as object), id: LOU_DID };
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /OtlLeiCredential may not be self-issued \(spec 4\.3\)/);
  });

  it('refuses a credential about someone other than the presenter (spec 5.3)', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup), {
      expectedSubject: 'did:webvh:QmOther:x.example',
    });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      new RegExp(`Credential is about "${VASP_DID}", not "did:webvh:QmOther:x\\.example" \\(spec 5\\.3\\)`),
    );
  });

  it('refuses a credential with no subject at all', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    delete credential['credentialSubject'];
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /credentialSubject must be an object/);
  });

  it('reports a credential whose subject does not meet the LEI schema', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    (credential['credentialSubject'] as Record<string, unknown>)['lei'] = 'NOT-A-LEI';
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /lei must be a valid ISO 17442 20-character code/);
  });

  it('refuses an issuer whose name does not match the key that signed it', async () => {
    // The credential names OTHER_LOU, which is trusted, but the proof was made
    // with LOU's key, so no key of OTHER_LOU may be used to check it.
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['issuer'] = OTHER_LOU_DID;
    const trust = new TrustPerimeter().addIssuer(OTHER_LOU_DID, [OTL_LEI_CREDENTIAL]);
    const result = await verify(setup, credential, { trustPerimeter: trust });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      /Could not resolve issuer "did:webvh:QmTestScidOther:other-lou\.example\.org": unknown issuer/,
    );
  });

  it('refuses a verification method that belongs to a different DID', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['issuer'] = OTHER_LOU_DID;
    setup.registerIssuer(OTHER_LOU_DID, setup.key.publicKey);
    const trust = new TrustPerimeter().addIssuer(OTHER_LOU_DID, [OTL_LEI_CREDENTIAL]);
    const result = await verify(setup, credential, { trustPerimeter: trust });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /is not a key of "did:webvh:QmTestScidOther:other-lou\.example\.org"/);
  });

  it('refuses a key the issuer has not designated for assertionMethod (spec 3.2.1)', async () => {
    const setup = await setupIssuer();
    const notAuthorised: ResolveAssertionKey = () =>
      Promise.reject(new Error('the key is not referenced under assertionMethod'));
    const result = await verify(setup, await issueLei(setup), { resolveAssertionKey: notAuthorised });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      new RegExp(`Could not resolve issuer "${LOU_DID}": the key is not referenced under assertionMethod`),
    );
  });

  it('refuses a credential that names no verification method in its proof (spec 6.3)', async () => {
    const setup = await setupIssuer();
    const missing = copyOf(await issueLei(setup));
    delete missing['proof'];
    const blank = copyOf(await issueLei(setup));
    (blank['proof'] as Record<string, unknown>)['verificationMethod'] = '';

    for (const credential of [missing, blank]) {
      const result = await verify(setup, credential);
      assert.equal(result.valid, false);
      assert.match(issuesOf(result), /Credential proof names no verificationMethod \(spec 6\.3\)/);
    }
  });

  it('accepts a proof carried as a one-element array', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['proof'] = [credential['proof']];
    const result = await verify(setup, credential);
    assert.equal(result.valid, true, issuesOf(result));
  });

  it('reports a credential whose signature does not verify', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    (credential['credentialSubject'] as Record<string, unknown>)['entity'] = {
      ...((credential['credentialSubject'] as Record<string, unknown>)['entity'] as object),
      legalName: 'Someone Else GmbH',
    };
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Credential proof did not verify: Signature does not verify/);
  });

  it('refuses a credential with no credentialStatus, for a type that requires one (spec 4.8)', async () => {
    const setup = await setupIssuer();
    for (const status of [undefined, []] as const) {
      const credential = copyOf(await issueLei(setup));
      if (status === undefined) delete credential['credentialStatus'];
      else credential['credentialStatus'] = status;
      const result = await verify(setup, credential);
      assert.equal(result.valid, false);
      assert.match(issuesOf(result), /OtlLeiCredential MUST carry a credentialStatus entry \(spec 4\.8\)/);
    }
  });
});

describe('verifying a credential: validity window and LEI expiry (spec 4.8, 5.3)', () => {
  it('refuses an expired credential', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup), { now: new Date('2028-01-01T00:00:00Z') });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Credential expired at 2027-01-01T00:00:00Z \(spec 5\.3\)/);
  });

  it('refuses a credential that is not yet valid', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup), { now: new Date('2025-06-01T00:00:00Z') });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Credential is not yet valid \(validFrom 2026-01-01T00:00:00Z\)/);
  });

  it('refuses a validFrom that is not a timestamp', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['validFrom'] = 'soon';
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /validFrom "soon" is not a valid timestamp/);
  });

  it('refuses a validUntil that is not a timestamp', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['validUntil'] = 'later';
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /validUntil "later" is not a valid timestamp/);
  });

  it('requires validUntil on an LEI credential (spec 4.8)', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    delete credential['validUntil'];
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /OtlLeiCredential MUST carry validUntil \(spec 4\.8\)/);
  });

  it('refuses a validUntil later than the registration renewal date (spec 4.8)', async () => {
    const setup = await setupIssuer();
    const credential = copyOf(await issueLei(setup));
    credential['validUntil'] = '2028-01-01T00:00:00Z';
    const result = await verify(setup, credential);
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      /validUntil \(2028-01-01T00:00:00Z\) must not be later than registration\.nextRenewalDate \(2027-01-01T00:00:00Z\) \(spec 4\.8\)/,
    );
  });
});

describe('verifying a credential: revocation (spec 5.1, 5.3)', () => {
  it('reports a revoked credential by its status index', async () => {
    const setup = await setupIssuer([7]);
    const result = await verify(setup, await issueLei(setup, 7));
    assert.equal(result.valid, false);
    assert.deepEqual(result.issues, ['Credential is revoked (status list index 7)']);
  });

  it('reports an index beyond the end of the status list', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup, 999_999_999));
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list index 999999999 is out of range/);
  });

  it('refuses each malformed status entry, naming what is wrong with it', async () => {
    const setup = await setupIssuer();
    const cases: [string, (entry: Record<string, unknown>) => void, RegExp][] = [
      ['type', (e) => (e['type'] = 'SomeOtherStatus'), /Unsupported credentialStatus type "SomeOtherStatus"/],
      ['purpose', (e) => (e['statusPurpose'] = 'suspension'), /Unsupported statusPurpose "suspension"/],
      [
        'size',
        (e) => (e['statusSize'] = 2),
        /Unsupported statusSize 2; revocation entries are 1 bit \(spec 5\.1\)/,
      ],
      [
        'self-id',
        (e) => (e['id'] = e['statusListCredential']),
        /credentialStatus\.id MUST NOT equal the statusListCredential URL \(spec 5\.1\)/,
      ],
      [
        'text index',
        (e) => (e['statusListIndex'] = 'abc'),
        /statusListIndex "abc" is not a non-negative integer/,
      ],
      [
        'negative index',
        (e) => (e['statusListIndex'] = '-1'),
        /statusListIndex "-1" is not a non-negative integer/,
      ],
    ];
    for (const [name, damage, pattern] of cases) {
      const credential = copyOf(await issueLei(setup));
      damage(statusEntryOf(credential));
      const result = await verify(setup, credential);
      assert.equal(result.valid, false, name);
      assert.match(issuesOf(result), pattern, name);
    }
  });

  it('skips revocation when the caller asks for an offline inspection only', async () => {
    const setup = await setupIssuer([7]);
    let fetches = 0;
    const result = await verify(setup, await issueLei(setup, 7), {
      skipRevocationCheck: true,
      fetchStatusList: (url) => {
        fetches += 1;
        return setup.fetchStatusList(url);
      },
    });
    assert.equal(result.valid, true, issuesOf(result));
    assert.equal(fetches, 0);
  });

  it('treats a status list that cannot be fetched as an invalid credential (spec 5.3)', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup), {
      fetchStatusList: () => Promise.reject(new Error('connection refused')),
    });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      new RegExp(
        `Could not fetch status list ${STATUS_LIST_URL}: connection refused\\. ` +
          `An unreachable status list invalidates the credential \\(spec 5\\.3\\)\\.`,
      ),
    );
  });
});

describe('verifying a status list (spec 5.2)', () => {
  /** The status list the issuer published, copied so one field can be damaged. */
  const listOf = (setup: Setup) => copyOf(setup.statusList);

  it('refuses a list issued by someone other than the credential issuer', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    list['issuer'] = OTHER_LOU_DID;
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      /is issued by "did:webvh:QmTestScidOther:other-lou\.example\.org", not by the credential's issuer/,
    );
  });

  it('refuses a list that declares a different id from the URL it was fetched from', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    list['id'] = 'https://lou.example.org/.well-known/status-lists/2';
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      /declares id "https:\/\/lou\.example\.org\/\.well-known\/status-lists\/2" but was fetched from/,
    );
  });

  it('refuses a list with no validUntil', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    delete list['validUntil'];
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /carries no validUntil \(spec 5\.2\)/);
  });

  it('refuses a list whose validUntil is not a timestamp', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    list['validUntil'] = 'eventually';
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list validUntil "eventually" is not a valid timestamp/);
  });

  it('refuses an expired list (spec 5.2)', async () => {
    const setup = await issueWithWindow({
      validFrom: '2026-05-01T00:00:00Z',
      validUntil: '2026-05-02T00:00:00Z',
    });
    const result = await verify(setup, await issueLei(setup));
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list at .* expired at 2026-05-02T00:00:00Z \(spec 5\.2\)/);
  });

  it('refuses a list with no validFrom', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    delete list['validFrom'];
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /carries no validFrom \(spec 5\.2\)/);
  });

  it('refuses a list whose validFrom is not a timestamp', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    list['validFrom'] = 'sometime';
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list validFrom "sometime" is not a valid timestamp/);
  });

  it('refuses a list older than the verifier maximum', async () => {
    const setup = await setupIssuer();
    const result = await verify(setup, await issueLei(setup), { maxStatusListAgeMs: 1000 });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /is 86400s old, over the 1s maximum this verifier accepts \(spec 5\.2\)/);
  });

  it('refuses a rolled-back list when the memory has seen a newer version (spec 5.2)', async () => {
    const setup = await setupIssuer();
    const memory = new InMemoryStatusListMemory();
    memory.record(STATUS_LIST_URL, '2026-05-31T12:00:00Z');
    const result = await verify(setup, await issueLei(setup), { statusListMemory: memory });
    assert.equal(result.valid, false);
    assert.match(
      issuesOf(result),
      /is dated 2026-05-31T00:00:00Z, behind the 2026-05-31T12:00:00Z version already accepted/,
    );
  });

  it('accepts a status list whose proof is carried as a one-element array', async () => {
    const setup = await setupIssuer([7]);
    const list = listOf(setup);
    list['proof'] = [list['proof']];
    const result = await verify(setup, await issueLei(setup, 7), { fetchStatusList: serving(list) });
    // The list verifies, so its bit is read, and the revocation is reported.
    assert.deepEqual(result.issues, ['Credential is revoked (status list index 7)']);
  });

  it('refuses a list with no proof verificationMethod (spec 5.2)', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    delete list['proof'];
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /has no proof verificationMethod \(spec 5\.2\)/);
  });

  it('refuses a list whose proof key cannot be resolved to the issuer', async () => {
    const setup = await setupIssuer();
    const list = listOf(setup);
    (list['proof'] as Record<string, unknown>)['verificationMethod'] = 'https://evil.example/key';
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Could not verify the status list's issuer: .* is not a key of/);
  });

  it('refuses a list whose signature does not verify, even when clearing a revocation bit', async () => {
    // Clearing the revocation bit is the attack a forged list would attempt. The
    // forged list must be refused for its signature, not accepted as clean.
    const setup = await setupIssuer([7]);
    const list = listOf(setup);
    const cleared = Bitstring.create();
    cleared.set(7, false);
    (list['credentialSubject'] as Record<string, unknown>)['encodedList'] = cleared.encode();
    const result = await verify(setup, await issueLei(setup, 7), { fetchStatusList: serving(list) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list proof did not verify: Signature does not verify/);
    assert.equal(
      result.issues.some((issue) => issue.includes('revoked')),
      false,
      'the forged list is refused before its bit is read, so it yields no revocation verdict',
    );
  });

  it('refuses a validly signed list whose bitstring cannot be decoded', async () => {
    const setup = await setupIssuer();
    const signed = await createProof({
      document: {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        id: STATUS_LIST_URL,
        type: ['VerifiableCredential', 'BitstringStatusListCredential'],
        issuer: LOU_DID,
        validFrom: LIST_WINDOW.validFrom,
        validUntil: LIST_WINDOW.validUntil,
        // "O" is not in the base58 alphabet, so this bitstring cannot decode.
        credentialSubject: {
          id: `${STATUS_LIST_URL}#list`,
          type: 'BitstringStatusList',
          statusPurpose: 'revocation',
          encodedList: 'zOOOO',
        },
      },
      provider: setup.provider,
      keyLabel: 'issuance',
      verificationMethod: LOU_VC_KEY,
      proofPurpose: 'assertionMethod',
    });
    const result = await verify(setup, await issueLei(setup), { fetchStatusList: serving(signed) });
    assert.equal(result.valid, false);
    assert.match(issuesOf(result), /Status list is malformed: /);
  });
});

describe('verifying with a shared status list memory (spec 5.2)', () => {
  it('records the version it accepted, so an older copy of the same list is refused next time', async () => {
    const setup = await setupIssuer();
    const memory = new InMemoryStatusListMemory();
    const first = await verify(setup, await issueLei(setup), { statusListMemory: memory });
    assert.equal(first.valid, true, issuesOf(first));
    assert.equal(memory.lastAccepted(STATUS_LIST_URL), LIST_WINDOW.validFrom);
  });
});

/** An issuer whose status list carries a caller-chosen validity window. */
function issueWithWindow(window: { validFrom: string; validUntil: string }): Promise<Setup> {
  return issuerSetup([], window);
}
