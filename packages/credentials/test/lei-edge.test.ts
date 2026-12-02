import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { RegistryLookupError } from '../src/errors.ts';
import { explainInvalidLei, isValidLei, leiCheckDigits } from '../src/lei/lei-code.ts';
import { fetchLeiRecord, GLEIF_API_BASE, mapGleifRecord } from '../src/lei/gleif.ts';
import { OtlLeiCredentialType } from '../src/lei/type.ts';
import { gleifResponse, leiSubject, stubFetch, syntheticLei, TEST_LEI, VASP_DID } from './fixtures.ts';

type JsonRecord = Record<string, unknown>;

/** The GLEIF attributes object, cloned so a test can damage one member. */
function attributesOf(overrides: JsonRecord = {}): JsonRecord {
  const body = gleifResponse() as { data: { attributes: JsonRecord } };
  return { ...structuredClone(body.data.attributes), ...overrides };
}

function entityOf(attributes: JsonRecord): JsonRecord {
  return attributes['entity'] as JsonRecord;
}

/** Replace the global fetch for one test, restoring it afterwards. */
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe('LEI check digits and explanations (ISO 17442)', () => {
  it('computes check digits for a prefix that contains letters', () => {
    const prefix = 'ABCDEFGHIJKLMNOPQR';
    const code = prefix + leiCheckDigits(prefix);
    assert.equal(isValidLei(code), true, code);
    assert.equal(explainInvalidLei(code), undefined);
  });

  it('refuses to compute check digits for a prefix of the wrong shape', () => {
    assert.throws(() => leiCheckDigits('abc'), /LEI prefix must be 18 uppercase alphanumeric characters/);
    assert.throws(() => leiCheckDigits('abcdefghijklmnopqr'), /LEI prefix must be 18 uppercase/);
  });

  it('names the check digits a code should have when they are wrong', () => {
    const prefix = TEST_LEI.slice(0, 18);
    const wrong = `${prefix}00`;
    const message = explainInvalidLei(wrong) ?? '';
    assert.match(message, /LEI check digits are invalid/);
    assert.match(message, new RegExp(`expected "${leiCheckDigits(prefix)}"`));
  });

  it('explains a code of the wrong length by its length', () => {
    assert.equal(explainInvalidLei(`${TEST_LEI}0`), 'LEI must be exactly 20 characters, got 21');
  });

  it('explains a code that is the right length but not the right shape', () => {
    assert.match(explainInvalidLei('0'.repeat(18) + 'AB') ?? '', /followed by 2 check digits/);
  });
});

describe('GLEIF record mapping (spec 4.9)', () => {
  it('refuses a response with no attributes to map', () => {
    for (const body of [{}, null, { data: 'text' }, { data: { attributes: 'text' } }]) {
      assert.throws(() => mapGleifRecord(body, TEST_LEI), /GLEIF response has no data\.attributes/);
    }
  });

  it('names the entity or registration that a record is missing', () => {
    const noEntity = attributesOf();
    delete noEntity['entity'];
    assert.throws(
      () => mapGleifRecord({ data: { attributes: noEntity } }, TEST_LEI),
      /GLEIF record is missing "entity"/,
    );

    const entityAsList = attributesOf({ entity: [] });
    assert.throws(() => mapGleifRecord({ data: { attributes: entityAsList } }, TEST_LEI), /missing "entity"/);

    const noRegistration = attributesOf();
    delete noRegistration['registration'];
    assert.throws(
      () => mapGleifRecord({ data: { attributes: noRegistration } }, TEST_LEI),
      /GLEIF record is missing "registration"/,
    );
  });

  it('refuses a record for a different LEI from the one requested', () => {
    const requested = syntheticLei(5);
    assert.throws(
      () => mapGleifRecord(gleifResponse(), requested),
      new RegExp(`GLEIF returned LEI "${TEST_LEI}" but "${requested}" was requested`),
    );
  });

  it('names the legal name, address and registration field that is missing', () => {
    const body = (attributes: JsonRecord) => ({ data: { attributes } });

    const noLegalName = attributesOf();
    entityOf(noLegalName)['legalName'] = 'Plain text, not an object';
    assert.throws(() => mapGleifRecord(body(noLegalName), TEST_LEI), /missing "entity\.legalName"/);

    const noCity = attributesOf();
    delete (entityOf(noCity)['legalAddress'] as JsonRecord)['city'];
    assert.throws(
      () => mapGleifRecord(body(noCity), TEST_LEI),
      /missing or has a non-string "entity\.legalAddress\.city"/,
    );

    const noRenewal = attributesOf();
    delete (noRenewal['registration'] as JsonRecord)['nextRenewalDate'];
    assert.throws(
      () => mapGleifRecord(body(noRenewal), TEST_LEI),
      /missing or has a non-string "registration\.nextRenewalDate"/,
    );
  });

  it('maps address lines that are not a list to an empty list', () => {
    const attributes = attributesOf();
    (entityOf(attributes)['legalAddress'] as JsonRecord)['addressLines'] = 'Beispielstrasse 1';
    const subject = mapGleifRecord({ data: { attributes } }, TEST_LEI);
    assert.deepEqual(subject.entity.legalAddress.addressLines, []);
  });

  it('drops address lines that are empty or not text', () => {
    const attributes = attributesOf();
    (entityOf(attributes)['legalAddress'] as JsonRecord)['addressLines'] = ['', 'Beispielstrasse 1', 3, null];
    const subject = mapGleifRecord({ data: { attributes } }, TEST_LEI);
    assert.deepEqual(subject.entity.legalAddress.addressLines, ['Beispielstrasse 1']);
  });

  it('omits optional members that GLEIF sends empty or not at all', () => {
    const attributes = attributesOf();
    const entity = entityOf(attributes);
    delete entity['otherNames'];
    delete entity['legalForm'];
    delete entity['category'];
    entity['registeredAt'] = { id: '' };
    entity['registeredAs'] = '';
    const address = entity['legalAddress'] as JsonRecord;
    delete address['region'];
    delete address['postalCode'];

    const subject = mapGleifRecord({ data: { attributes } }, TEST_LEI);
    assert.equal('otherNames' in subject.entity, false);
    assert.equal('legalForm' in subject.entity, false);
    assert.equal('category' in subject.entity, false);
    assert.equal('registeredAt' in subject.entity, false);
    assert.equal('registeredAs' in subject.entity, false);
    assert.equal('region' in subject.entity.legalAddress, false);
    assert.equal('postalCode' in subject.entity.legalAddress, false);
  });

  it('maps other names to their text, skipping entries without a usable name', () => {
    const attributes = attributesOf();
    entityOf(attributes)['otherNames'] = [{ name: 'Trading Name' }, { name: '' }, null, 'bare', {}];
    const subject = mapGleifRecord({ data: { attributes } }, TEST_LEI);
    assert.deepEqual(subject.entity.otherNames, ['Trading Name']);
  });

  it('treats other names that are not a list as absent', () => {
    const attributes = attributesOf();
    entityOf(attributes)['otherNames'] = { name: 'Not a list' };
    const subject = mapGleifRecord({ data: { attributes } }, TEST_LEI);
    assert.equal('otherNames' in subject.entity, false);
  });
});

describe('fetching a GLEIF record (spec 4.9)', () => {
  it('refuses an invalid LEI before making any request', async () => {
    let requests = 0;
    const counting = () => {
      requests += 1;
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
    };
    await assert.rejects(
      () => fetchLeiRecord('BADLEI', { fetch: counting }),
      (error: unknown) => {
        assert.ok(error instanceof RegistryLookupError);
        assert.match(
          error.message,
          /Refusing to look up an invalid LEI: LEI must be exactly 20 characters, got 6/,
        );
        return true;
      },
    );
    assert.equal(requests, 0);
  });

  it('reports a LEI that GLEIF has no record for', async () => {
    await assert.rejects(
      () => fetchLeiRecord(TEST_LEI, { fetch: stubFetch({}, 404) }),
      (error: unknown) => {
        assert.ok(error instanceof RegistryLookupError);
        assert.equal(error.message, `GLEIF has no record for LEI ${TEST_LEI}`);
        return true;
      },
    );
  });

  it('reports a GLEIF server error by its status', async () => {
    await assert.rejects(
      () => fetchLeiRecord(TEST_LEI, { fetch: stubFetch({}, 503) }),
      new RegExp(`GLEIF returned HTTP 503 for LEI ${TEST_LEI}`),
    );
  });

  it('reports a response body that is not JSON', async () => {
    const unreadable = () =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: (): Promise<unknown> => Promise.reject(new SyntaxError('Unexpected token')),
      });
    await assert.rejects(
      () => fetchLeiRecord(TEST_LEI, { fetch: unreadable }),
      (error: unknown) => {
        assert.ok(error instanceof RegistryLookupError);
        assert.equal(error.message, 'GLEIF response was not valid JSON');
        assert.ok(error.cause instanceof SyntaxError);
        return true;
      },
    );
  });

  it('reports an unreachable GLEIF with the transport error as the cause', async () => {
    const network = new Error('getaddrinfo ENOTFOUND api.gleif.org');
    await assert.rejects(
      () => fetchLeiRecord(TEST_LEI, { fetch: () => Promise.reject(network) }),
      (error: unknown) => {
        assert.ok(error instanceof RegistryLookupError);
        assert.match(error.message, /^Could not reach GLEIF at /);
        assert.equal(error.cause, network);
        return true;
      },
    );
  });

  it('requests the record at the configured base URL, with the LEI encoded in the path', async () => {
    const requested: { url: string; accept?: string }[] = [];
    const recording = (url: string, init?: { headers?: Record<string, string> }) => {
      requested.push({
        url,
        ...(init?.headers?.['Accept'] !== undefined ? { accept: init.headers['Accept'] } : {}),
      });
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(gleifResponse()) });
    };
    await fetchLeiRecord(TEST_LEI, { fetch: recording, baseUrl: 'https://gleif.test.example/api/v1' });
    assert.deepEqual(requested, [
      {
        url: `https://gleif.test.example/api/v1/lei-records/${TEST_LEI}`,
        accept: 'application/vnd.api+json',
      },
    ]);
  });

  it('uses the public GLEIF endpoint and global fetch when no client is injected', async () => {
    const requested: string[] = [];
    globalThis.fetch = ((input: string | URL) => {
      requested.push(String(input));
      return Promise.resolve(new Response(JSON.stringify(gleifResponse()), { status: 200 }));
    }) as unknown as typeof globalThis.fetch;

    const subject = await fetchLeiRecord(TEST_LEI);
    assert.deepEqual(requested, [`${GLEIF_API_BASE}/lei-records/${TEST_LEI}`]);
    assert.equal(subject.lei, TEST_LEI);
  });

  it('builds a subject through the type without an explicit GLEIF client', async () => {
    const requested: string[] = [];
    globalThis.fetch = ((input: string | URL) => {
      requested.push(String(input));
      return Promise.resolve(new Response(JSON.stringify(gleifResponse()), { status: 200 }));
    }) as unknown as typeof globalThis.fetch;

    const subject = await new OtlLeiCredentialType().buildSubject({ lei: TEST_LEI });
    assert.equal(subject['lei'], TEST_LEI);
    assert.deepEqual(requested, [`${GLEIF_API_BASE}/lei-records/${TEST_LEI}`]);
  });
});

describe('LEI credentialSubject validation (spec 4.9)', () => {
  const type = new OtlLeiCredentialType();

  it('refuses a subject that is not an object', () => {
    for (const subject of [null, 'text', 42]) {
      const result = type.validateSubject(subject);
      assert.equal(result.valid, false);
      assert.deepEqual(result.issues, ['credentialSubject must be an object']);
    }
  });

  it('accepts a well-formed subject', () => {
    assert.deepEqual(type.validateSubject(leiSubject()), { valid: true, issues: [] });
  });

  it('requires a did:webvh subject identifier', () => {
    const result = type.validateSubject(leiSubject({ id: 'did:web:vasp.example.com' }));
    assert.deepEqual(result.issues, ['credentialSubject.id must be a did:webvh DID']);
  });

  it('requires a legal name that is present and not empty', () => {
    const missing = leiSubject();
    delete (missing['entity'] as JsonRecord)['legalName'];
    assert.deepEqual(type.validateSubject(missing).issues, ['entity.legalName is required']);

    const empty = leiSubject();
    (empty['entity'] as JsonRecord)['legalName'] = '';
    assert.deepEqual(type.validateSubject(empty).issues, ['entity.legalName is required']);
  });

  it('accepts an ISO 3166-2 jurisdiction and refuses anything else', () => {
    assert.equal(
      type.validateSubject(
        leiSubject({ entity: { ...(leiSubject()['entity'] as JsonRecord), jurisdiction: 'DE-HE' } }),
      ).valid,
      true,
    );
    const bad = leiSubject();
    (bad['entity'] as JsonRecord)['jurisdiction'] = 'Germany';
    assert.match(
      type.validateSubject(bad).issues.join(),
      /entity\.jurisdiction must be an ISO 3166-1 alpha-2 or ISO 3166-2 code/,
    );
  });

  it('requires an entity, and both addresses within it', () => {
    assert.deepEqual(type.validateSubject(leiSubject({ entity: null })).issues, ['entity is required']);

    const noLegal = leiSubject();
    delete (noLegal['entity'] as JsonRecord)['legalAddress'];
    assert.deepEqual(type.validateSubject(noLegal).issues, ['entity.legalAddress is required']);

    const headquartersText = leiSubject();
    (headquartersText['entity'] as JsonRecord)['headquartersAddress'] = 'Frankfurt';
    assert.deepEqual(type.validateSubject(headquartersText).issues, [
      'entity.headquartersAddress is required',
    ]);
  });

  it('checks each part of an address', () => {
    const cases: [string, (address: JsonRecord) => void, string][] = [
      ['lines', (a) => (a['addressLines'] = 'Street 1'), 'entity.legalAddress.addressLines must be an array'],
      ['city', (a) => (a['city'] = ''), 'entity.legalAddress.city is required'],
      [
        'country',
        (a) => (a['country'] = 'de'),
        'entity.legalAddress.country must be an ISO 3166-1 alpha-2 code',
      ],
      [
        'region',
        (a) => (a['region'] = 'Hesse'),
        'entity.legalAddress.region must be an ISO 3166-2 code such as DE-HE',
      ],
    ];
    for (const [name, damage, message] of cases) {
      const subject = leiSubject();
      damage((subject['entity'] as JsonRecord)['legalAddress'] as JsonRecord);
      assert.ok(type.validateSubject(subject).issues.includes(message), name);
    }
  });

  it('refuses a category outside the list in spec 4.9', () => {
    const subject = leiSubject();
    (subject['entity'] as JsonRecord)['category'] = 'PRIVATE';
    assert.match(
      type.validateSubject(subject).issues.join(),
      /entity\.category "PRIVATE" is not one of GENERAL/,
    );
  });

  it('requires registration, and its dates and LOU', () => {
    const missing = leiSubject();
    delete missing['registration'];
    assert.deepEqual(type.validateSubject(missing).issues, ['registration is required']);

    const blankRenewal = leiSubject();
    (blankRenewal['registration'] as JsonRecord)['nextRenewalDate'] = '';
    assert.deepEqual(type.validateSubject(blankRenewal).issues, ['registration.nextRenewalDate is required']);

    const noRegistrationDate = leiSubject();
    delete (noRegistrationDate['registration'] as JsonRecord)['initialRegistrationDate'];
    assert.deepEqual(type.validateSubject(noRegistrationDate).issues, [
      'registration.initialRegistrationDate is required',
    ]);

    const noLou = leiSubject();
    delete (noLou['registration'] as JsonRecord)['managingLou'];
    assert.deepEqual(type.validateSubject(noLou).issues, ['registration.managingLou is required']);

    const badLou = leiSubject();
    (badLou['registration'] as JsonRecord)['managingLou'] = 'NOT-A-LEI';
    assert.deepEqual(type.validateSubject(badLou).issues, ['registration.managingLou must be a valid LEI']);
  });

  it('refuses a corroboration level outside the list in spec 4.9', () => {
    const subject = leiSubject();
    (subject['registration'] as JsonRecord)['corroborationLevel'] = 'MAYBE';
    assert.match(
      type.validateSubject(subject).issues.join(),
      /registration\.corroborationLevel "MAYBE" is not one of FULLY_CORROBORATED, PARTIALLY_CORROBORATED, PENDING/,
    );
  });
});

describe('LEI expiry and renewal (spec 4.8)', () => {
  const type = new OtlLeiCredentialType();
  const subjectWithRenewal = (renewal: string) => ({ registration: { nextRenewalDate: renewal } });

  it('defaults validUntil to the registration renewal date', () => {
    assert.equal(type.defaultValidUntil(subjectWithRenewal('2027-01-01T00:00:00Z')), '2027-01-01T00:00:00Z');
  });

  it('has no default when the subject carries no usable registration date', () => {
    assert.equal(type.defaultValidUntil({}), undefined);
    assert.equal(type.defaultValidUntil({ registration: null }), undefined);
    assert.equal(type.defaultValidUntil({ registration: 'text' }), undefined);
    assert.equal(type.defaultValidUntil({ registration: {} }), undefined);
  });

  it('does not judge a credential that has no textual validUntil', () => {
    assert.deepEqual(type.validateCredential({}), { valid: true, issues: [] });
    assert.deepEqual(type.validateCredential({ validUntil: 5 }), { valid: true, issues: [] });
  });

  it('does not judge a credential whose subject or registration cannot supply a renewal date', () => {
    const validUntil = '2026-12-01T00:00:00Z';
    assert.equal(type.validateCredential({ validUntil, credentialSubject: null }).valid, true);
    assert.equal(
      type.validateCredential({ validUntil, credentialSubject: { registration: null } }).valid,
      true,
    );
    assert.equal(
      type.validateCredential({ validUntil, credentialSubject: { registration: {} } }).valid,
      true,
    );
  });

  it('refuses a validUntil or renewal date that is not an ISO timestamp', () => {
    const notIso = /validUntil and registration\.nextRenewalDate must be ISO 8601 timestamps/;
    assert.match(
      type
        .validateCredential({
          validUntil: 'soon',
          credentialSubject: subjectWithRenewal('2027-01-01T00:00:00Z'),
        })
        .issues.join(),
      notIso,
    );
    assert.match(
      type
        .validateCredential({
          validUntil: '2026-12-01T00:00:00Z',
          credentialSubject: subjectWithRenewal('later'),
        })
        .issues.join(),
      notIso,
    );
  });

  it('accepts a validUntil equal to the renewal date, and refuses one later', () => {
    const renewal = '2027-01-01T00:00:00Z';
    const subject = { credentialSubject: subjectWithRenewal(renewal) };
    assert.equal(type.validateCredential({ validUntil: renewal, ...subject }).valid, true);
    assert.equal(type.validateCredential({ validUntil: '2027-01-02T00:00:00Z', ...subject }).valid, false);
  });
});

describe('the LEI fixtures are themselves well formed', () => {
  it('maps the standard fixture response to a subject the type accepts', () => {
    const subject = mapGleifRecord(gleifResponse(), TEST_LEI);
    const validation = new OtlLeiCredentialType().validateSubject({ ...subject, id: VASP_DID });
    assert.deepEqual(validation, { valid: true, issues: [] });
  });
});
