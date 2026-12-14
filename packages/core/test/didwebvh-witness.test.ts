/**
 * did:webvh witnesses (did:webvh 1.0 §Witnesses).
 *
 * The conformance vectors cover the witnessed logs other implementations
 * produce and four attacks on witness counting. These tests pin each rule on
 * its own: the strict parameter parser, which list governs which entry, and
 * which proofs count.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { toPublicKeyMultibase } from '@open-transaction-layer/keys';
import { InMemoryKeyProvider } from '@open-transaction-layer/keys-dev';
import { createProof, type DataIntegrityProof } from '../src/proof.ts';
import { parseDidLog, validateDidLog } from '../src/didwebvh/validate.ts';
import type { DidLogEntry } from '../src/didwebvh/types.ts';
import {
  checkWitnesses,
  declaresWitnesses,
  governingWitness,
  MAX_REPORTED_REJECTIONS,
  parseWitnessParameter,
  parseWitnessProofs,
  quoteUntrusted,
  witnessAfter,
  type WitnessConfig,
} from '../src/didwebvh/witness.ts';

const provider = new InMemoryKeyProvider();
const witness = async (label: string) => {
  const key = provider.getKey(label).catch(() => provider.generateKey(label, 'Ed25519'));
  return toPublicKeyMultibase((await key).publicKey);
};

/** A proof by witness `label` over `{ versionId }`, as did:webvh specifies. */
async function witnessProof(label: string, versionId: string): Promise<DataIntegrityProof> {
  const multikey = await witness(label);
  const signed = await createProof({
    document: { versionId },
    provider,
    keyLabel: label,
    verificationMethod: `did:key:${multikey}#${multikey}`,
    proofPurpose: 'assertionMethod',
  });
  return signed['proof'] as DataIntegrityProof;
}

/** A did-witness.json element with one proof from each named witness. */
const proofSet = async (versionId: string, ...labels: string[]) => ({
  versionId,
  proof: await Promise.all(labels.map((label) => witnessProof(label, versionId))),
});

/** Entries only need a versionId for proof matching. */
const entriesFor = (...versionIds: string[]) => versionIds.map((versionId) => ({ versionId }) as DidLogEntry);

const parameterWith = (value: unknown) => parseWitnessParameter({ witness: value });

describe('witness parameter (did:webvh §The witness Parameter)', () => {
  it('reads an absent parameter as unchanged, and {} or null as off', () => {
    assert.deepEqual(parseWitnessParameter({}), { change: { kind: 'unchanged' } });
    assert.deepEqual(parameterWith({}), { change: { kind: 'off' } });
    // Deprecated; read as {} like the reference implementation.
    assert.deepEqual(parameterWith(null), { change: { kind: 'off' } });
  });

  it('accepts a threshold of Ed25519 did:key witnesses', async () => {
    const a = await witness('a');
    const b = await witness('b');
    assert.deepEqual(
      parameterWith({ threshold: 2, witnesses: [{ id: `did:key:${a}` }, { id: `did:key:${b}` }] }),
      { change: { kind: 'on', config: { threshold: 2, witnesses: [a, b] } } },
    );
  });

  it('refuses a malformed threshold instead of reading it as "no witnesses"', async () => {
    const witnesses = [{ id: `did:key:${await witness('a')}` }];
    for (const threshold of [0, -1, 1.5, '1', null, undefined, 2]) {
      const parsed = parameterWith({ threshold, witnesses });
      assert.ok('error' in parsed, `threshold ${JSON.stringify(threshold)} was accepted`);
    }
  });

  it('refuses duplicate witnesses, so one proof cannot count twice', async () => {
    const id = `did:key:${await witness('a')}`;
    const parsed = parameterWith({ threshold: 2, witnesses: [{ id }, { id }] });
    assert.ok('error' in parsed && /more than once/.test(parsed.error));
  });

  it('refuses witnesses that are not Ed25519 did:keys', async () => {
    const p256 = toPublicKeyMultibase((await provider.generateKey('p256-witness', 'P-256')).publicKey);
    const ed25519 = await witness('a');
    for (const id of [`did:key:${p256}`, 'did:web:witness.example', `did:key:${ed25519}#frag`, 42]) {
      const parsed = parameterWith({ threshold: 1, witnesses: [{ id }] });
      assert.ok('error' in parsed, `${String(id)} was accepted`);
    }
  });

  it('refuses an empty witness list and unknown members', async () => {
    assert.ok('error' in parameterWith({ threshold: 1, witnesses: [] }));
    assert.ok('error' in parameterWith('2-of-3'));
    const witnesses = [{ id: `did:key:${await witness('a')}` }];
    assert.ok('error' in parameterWith({ threshold: 1, witnesses, weight: 1 }));
  });
});

describe('which witness list governs an entry', () => {
  const before: WitnessConfig = { threshold: 2, witnesses: ['zOld1', 'zOld2'] };
  const next: WitnessConfig = { threshold: 1, witnesses: ['zNew'] };

  it('keeps the previous list for an entry that replaces or removes it', () => {
    assert.equal(governingWitness(before, { kind: 'on', config: next }), before);
    assert.equal(governingWitness(before, { kind: 'off' }), before);
    assert.equal(governingWitness(before, { kind: 'unchanged' }), before);
  });

  it('applies a list at once when witnessing was off before it', () => {
    assert.equal(governingWitness(undefined, { kind: 'on', config: next }), next);
    assert.equal(governingWitness(undefined, { kind: 'off' }), undefined);
    assert.equal(governingWitness(undefined, { kind: 'unchanged' }), undefined);
  });

  it('carries the new list forward after the entry', () => {
    assert.equal(witnessAfter(before, { kind: 'on', config: next }), next);
    assert.equal(witnessAfter(before, { kind: 'off' }), undefined);
    assert.equal(witnessAfter(before, { kind: 'unchanged' }), before);
  });
});

describe('witness proofs (did:webvh §Verifying Witness Proofs)', () => {
  async function setup() {
    const a = await witness('a');
    const b = await witness('b');
    const config: WitnessConfig = { threshold: 2, witnesses: [a, b] };
    const entries = entriesFor('1-QmFirst', '2-QmSecond');
    return { a, b, config, entries };
  }

  it('counts distinct governing witnesses with a valid proof for the entry', async () => {
    const { config, entries } = await setup();
    const sets = [await proofSet('1-QmFirst', 'a', 'b')];
    const { checks } = await checkWitnesses(entries.slice(0, 1), [config], sets);
    assert.equal(checks[0]!.satisfied, true);
    assert.equal(checks[0]!.approvedBy.length, 2);
  });

  it('lets a proof for a later entry approve the earlier ones', async () => {
    const { config, entries } = await setup();
    const sets = [await proofSet('2-QmSecond', 'a', 'b')];
    const { checks } = await checkWitnesses(entries, [config, config], sets);
    assert.deepEqual(
      checks.map((c) => c.satisfied),
      [true, true],
    );
  });

  it('never lets a proof for an earlier entry approve a later one', async () => {
    const { config, entries } = await setup();
    const sets = [await proofSet('1-QmFirst', 'a', 'b')];
    const { checks } = await checkWitnesses(entries, [config, config], sets);
    assert.deepEqual(
      checks.map((c) => c.satisfied),
      [true, false],
    );
  });

  it('ignores proofs for a versionId that is not in this log (cross-DID replay)', async () => {
    // Genuine signatures, but for another DID's entry: the payload carries no
    // DID, so only matching against this log keeps them from counting.
    const { config, entries } = await setup();
    const sets = [await proofSet('2-QmOtherDid', 'a', 'b')];
    const { checks } = await checkWitnesses(entries, [config, config], sets);
    assert.deepEqual(
      checks.map((c) => c.approvedBy.length),
      [0, 0],
    );
  });

  it('refuses a proof whose signature covers a different versionId', async () => {
    const { config, entries } = await setup();
    const forged = { ...(await witnessProof('a', '2-QmOtherDid')) };
    const { checks, rejected } = await checkWitnesses(
      entries.slice(0, 1),
      [config],
      [{ versionId: '1-QmFirst', proof: [forged] }],
    );
    assert.equal(checks[0]?.approvedBy.length, 0);
    assert.match(rejected.join('; '), /did:key/);
  });

  it('counts a witness once however many proofs it published', async () => {
    const { config, entries } = await setup();
    const proof = await witnessProof('a', '1-QmFirst');
    const { checks } = await checkWitnesses(
      entries.slice(0, 1),
      [config],
      [
        { versionId: '1-QmFirst', proof: [proof, proof] },
        { versionId: '1-QmFirst', proof: [proof] },
      ],
    );
    assert.equal(checks[0]!.approvedBy.length, 1);
    assert.equal(checks[0]!.satisfied, false);
  });

  it('does not count a valid proof from a witness that does not govern the entry', async () => {
    const { config, entries } = await setup();
    const { checks } = await checkWitnesses(
      entries.slice(0, 1),
      [config],
      [await proofSet('1-QmFirst', 'a', 'outsider')],
    );
    assert.equal(checks[0]?.approvedBy.length, 1);
  });

  it('refuses a did:key URL whose fragment differs from its key', async () => {
    const { a, b, config, entries } = await setup();
    const proof = { ...(await witnessProof('a', '1-QmFirst')), verificationMethod: `did:key:${a}#${b}` };
    const { checks, rejected } = await checkWitnesses(
      entries.slice(0, 1),
      [config],
      [{ versionId: '1-QmFirst', proof: [proof] }],
    );
    assert.equal(checks[0]?.approvedBy.length, 0);
    assert.match(rejected.join('; '), /fragment equals its key/);
  });

  it('refuses a witness proof with the wrong purpose or cryptosuite', async () => {
    const { config, entries } = await setup();
    // Hostile proofs: the file comes from the network, so its members need not
    // fit the declared type.
    const purpose = {
      ...(await witnessProof('a', '1-QmFirst')),
      proofPurpose: 'authentication',
    } as unknown as DataIntegrityProof;
    const suite = {
      ...(await witnessProof('b', '1-QmFirst')),
      cryptosuite: 'ecdsa-jcs-2019',
    } as unknown as DataIntegrityProof;
    const { checks } = await checkWitnesses(
      entries.slice(0, 1),
      [config],
      [{ versionId: '1-QmFirst', proof: [purpose, suite] }],
    );
    assert.equal(checks[0]?.approvedBy.length, 0);
  });
});

describe('did-witness.json parsing', () => {
  it('refuses a file that is not an array', () => {
    for (const value of [{}, 'proofs', null, 42]) {
      assert.ok('error' in parseWitnessProofs(value), `${JSON.stringify(value)} was accepted`);
    }
  });

  it('drops malformed elements rather than failing the whole file', () => {
    const parsed = parseWitnessProofs([
      null,
      { proof: [] },
      { versionId: 7 },
      { versionId: '1-Qm', proof: [] },
    ]);
    assert.equal('sets' in parsed ? parsed.sets.length : parsed.error, 1);
  });

  it('refuses an oversized file', () => {
    assert.ok('error' in parseWitnessProofs(Array.from({ length: 10_001 }, () => ({}))));
    const tooMany = Array.from({ length: 101 }, () => ({}));
    assert.ok('error' in parseWitnessProofs([{ versionId: '1-Qm', proof: tooMany }]));
  });
});

describe('validateDidLog with witnesses', () => {
  // A 2-of-2 log whose second entry reduces it to 1-of-1, signed by the
  // reference implementation (the suite's witness-update vector).
  const dir = join(import.meta.dirname, 'vectors', 'didwebvh-test-suite', 'witness-update', 'ts');
  const entries = parseDidLog(readFileSync(join(dir, 'did.jsonl'), 'utf8'));
  const proofs = JSON.parse(readFileSync(join(dir, 'did-witness.json'), 'utf8')) as {
    versionId: string;
    proof: unknown[];
  }[];
  const validate = (witnessProofs: unknown) =>
    validateDidLog(entries, { requirePreRotation: false, witnessProofs });

  it('accepts the log with its published witness file and reports who approved what', async () => {
    const result = await validate(proofs);
    assert.equal(result.valid, true, result.issues.map((i) => i.message).join('; '));
    assert.deepEqual(
      result.witness?.map((c) => [c.entry, c.threshold, c.approvedBy.length]),
      [
        [1, 2, 2],
        [2, 2, 2],
      ],
    );
  });

  it('refuses the log when no witness file was supplied', async () => {
    const result = await validateDidLog(entries, { requirePreRotation: false });
    assert.equal(result.valid, false);
    assert.ok(!result.unverifiable);
    assert.match(result.issues.map((i) => i.message).join('; '), /no witness proofs/);
  });

  it('refuses the log when the witness file is empty, as after a 404', async () => {
    const result = await validate([]);
    assert.equal(result.valid, false);
    assert.equal(result.issues.filter((i) => /threshold not met/.test(i.message)).length, 2);
  });

  it('refuses a newest entry that the previous witness list has not fully approved', async () => {
    // The second entry is governed by the 2-of-2 list it replaces, so one
    // proof is not enough, even though the new list asks for only one.
    const latest = proofs.find((set) => set.versionId === entries[1]?.versionId);
    const onlyOne = proofs.map((set) => (set === latest ? { ...set, proof: set.proof.slice(0, 1) } : set));
    const result = await validate(onlyOne);
    assert.equal(result.valid, false);
    assert.deepEqual(
      result.issues.map((i) => i.entry),
      [2],
    );
  });

  it('reports a log line that is not an object instead of throwing', async () => {
    // `null` is valid JSON, so a log can carry it as an entry.
    const withNull = [...entries, null as unknown as DidLogEntry];
    const result = await validateDidLog(withNull, { requirePreRotation: false, witnessProofs: proofs });
    assert.equal(result.valid, false);
    assert.ok(result.issues.some((i) => i.entry === 3 && /not an object/.test(i.message)));
  });

  it('refuses a witness file that would need more verifications than the budget', async () => {
    const real = proofs[0]!.proof[0] as DataIntegrityProof;
    const broken = {
      ...real,
      proofValue: `${real.proofValue.slice(0, -1)}${real.proofValue.endsWith('2') ? '3' : '2'}`,
    };
    const hostile = proofs.map((set) => ({
      versionId: set.versionId,
      proof: Array.from({ length: 100 }, () => broken),
    }));
    const repeated = Array.from({ length: 20 }, () => hostile).flat();
    const result = await validate(repeated);
    assert.equal(result.valid, false);
    assert.match(result.issues.map((i) => i.message).join('; '), /more than \d+ signature verifications/);
    assert.ok((result.rejectedWitnessProofs?.length ?? 0) <= MAX_REPORTED_REJECTIONS + 1);
  });
});

describe('hostile did-witness.json and witness parameters', () => {
  async function setup() {
    const a = await witness('a');
    const b = await witness('b');
    const config: WitnessConfig = { threshold: 2, witnesses: [a, b] };
    return { a, b, config };
  }

  /** Genuine key, valid shape, but signed over another versionId, so it never verifies. */
  const failingProof = () => witnessProof('a', '9-QmElsewhere');

  it('stops after a fixed number of verifications however many failing proofs repeat', async () => {
    const { config } = await setup();
    const bad = await failingProof();
    // The same versionId in every element: the size limits alone allow a million
    // of these, which took about a minute of blocked event loop to refuse.
    const sets = Array.from({ length: 50 }, () => ({
      versionId: '1-QmFirst',
      proof: Array.from({ length: 100 }, () => bad),
    }));
    const outcome = await checkWitnesses(entriesFor('1-QmFirst'), [config], sets);
    assert.equal(outcome.budgetExceeded, true);
    assert.equal(outcome.checks[0]?.satisfied, false);
    assert.equal(outcome.rejected.length, MAX_REPORTED_REJECTIONS + 1);
  });

  it('describes only the first few ignored proofs and counts the rest', async () => {
    const { config } = await setup();
    const bad = await failingProof();
    const outcome = await checkWitnesses(
      entriesFor('1-QmFirst'),
      [config],
      [{ versionId: '1-QmFirst', proof: Array.from({ length: 60 }, () => bad) }],
    );
    assert.equal(outcome.budgetExceeded, false);
    assert.equal(outcome.rejected.length, MAX_REPORTED_REJECTIONS + 1);
    assert.match(outcome.rejected.at(-1) ?? '', /^40 further witness proofs were ignored$/);
  });

  it('skips older proofs once the witness has a verified newer one', async () => {
    const { config } = await setup();
    const bad = await failingProof();
    const outcome = await checkWitnesses(
      entriesFor('1-QmFirst', '2-QmSecond', '3-QmThird'),
      [config, config, config],
      [{ versionId: '1-QmFirst', proof: [bad] }, await proofSet('3-QmThird', 'a', 'b')],
    );
    // The newer proof already approves every earlier entry, so the stale one is
    // never looked at.
    assert.deepEqual(
      outcome.checks.map((c) => c.satisfied),
      [true, true, true],
    );
    assert.deepEqual(outcome.rejected, []);
  });

  it('still counts a witness whose newest proof is bad but an older one is good', async () => {
    const { config } = await setup();
    const outcome = await checkWitnesses(
      entriesFor('1-QmFirst', '2-QmSecond'),
      [config, config],
      [await proofSet('1-QmFirst', 'a', 'b'), { versionId: '2-QmSecond', proof: [await failingProof()] }],
    );
    assert.deepEqual(
      outcome.checks.map((c) => c.satisfied),
      [true, false],
    );
    assert.equal(outcome.rejected.length, 1);
  });

  it('shares one witness list between the entries it governs', async () => {
    const { config } = await setup();
    const { checks } = await checkWitnesses(
      entriesFor('1-QmFirst', '2-QmSecond'),
      [config, config],
      [await proofSet('2-QmSecond', 'a', 'b')],
    );
    assert.equal(checks[0]?.witnesses, checks[1]?.witnesses);
  });

  it('refuses a very long witness id without decoding it', () => {
    // base58 decoding is quadratic: an id of this size took about 12 seconds.
    const started = performance.now();
    const parsed = parameterWith({
      threshold: 1,
      witnesses: [{ id: `did:key:z${'2'.repeat(200_000)}` }],
    });
    assert.ok('error' in parsed);
    assert.ok(performance.now() - started < 1_000);
  });

  it('refuses an Ed25519 multikey of the wrong length', async () => {
    const key = await witness('a');
    for (const id of [`did:key:${key.slice(0, -1)}`, `did:key:${key}2`]) {
      assert.ok('error' in parameterWith({ threshold: 1, witnesses: [{ id }] }), id);
    }
  });

  it('shows untrusted text quoted, short and with control characters escaped', () => {
    assert.equal(quoteUntrusted('plain'), '"plain"');
    assert.equal(quoteUntrusted('\u001b[2Jx\n'), '"\\u001b[2Jx\\u000a"');
    assert.equal(quoteUntrusted('\u202Egro'), '"\\u202egro"');
    assert.ok(quoteUntrusted('x'.repeat(10_000)).length < 100);
    assert.equal(quoteUntrusted(undefined), '"undefined"');
    assert.equal(quoteUntrusted({ a: 1 }), '"{\\"a\\":1}"');
  });

  it('never echoes raw control characters from the log or the witness file', async () => {
    const hostile = '\u001b]0;pwned\u0007\n'.repeat(100);
    const raw = /\p{Cc}/u;

    const tooMany = Array.from({ length: 101 }, () => ({}));
    const file = parseWitnessProofs([{ versionId: hostile, proof: tooMany }]);
    assert.ok('error' in file && !raw.test(file.error) && file.error.length < 300);

    const witnesses = [{ id: `did:key:${await witness('a')}` }];
    const member = parameterWith({ threshold: 1, witnesses, [hostile]: 1 });
    assert.ok('error' in member && !raw.test(member.error) && member.error.length < 300);

    const threshold = parameterWith({ threshold: hostile, witnesses });
    assert.ok('error' in threshold && !raw.test(threshold.error) && threshold.error.length < 300);

    const id = parameterWith({ threshold: 1, witnesses: [{ id: hostile }] });
    assert.ok('error' in id && !raw.test(id.error) && id.error.length < 300);

    const { config } = await setup();
    const base = await witnessProof('a', '1-QmFirst');
    const evilSuite = { ...base, cryptosuite: hostile } as unknown as DataIntegrityProof;
    const evilMethod = { ...base, verificationMethod: hostile };
    const evilPurpose = { ...base, proofPurpose: hostile };
    const outcome = await checkWitnesses(
      entriesFor('1-QmFirst'),
      [config],
      [{ versionId: '1-QmFirst', proof: [evilSuite, evilMethod, evilPurpose] }],
    );
    assert.equal(outcome.rejected.length, 3);
    for (const message of outcome.rejected) {
      assert.ok(!raw.test(message) && message.length < 400, message);
    }
  });

  it('checks proof expiry against the supplied clock', async () => {
    const { config } = await setup();
    const multikey = await witness('a');
    const signed = await createProof({
      document: { versionId: '1-QmFirst' },
      provider,
      keyLabel: 'a',
      verificationMethod: `did:key:${multikey}#${multikey}`,
      proofPurpose: 'assertionMethod',
      additionalProperties: { expires: '2026-06-01T00:00:00Z' },
    });
    const sets = [{ versionId: '1-QmFirst', proof: [signed['proof'] as DataIntegrityProof] }];
    const entries = entriesFor('1-QmFirst');
    const check = async (now: string) =>
      (
        await checkWitnesses(entries, [{ threshold: 1, witnesses: config.witnesses.slice(0, 1) }], sets, {
          now: new Date(now),
        })
      ).checks[0]?.satisfied;
    assert.equal(await check('2026-01-01T00:00:00Z'), true);
    assert.equal(await check('2027-01-01T00:00:00Z'), false);
  });
});

describe('declaresWitnesses', () => {
  const entry = (value?: unknown) => ({ parameters: value === undefined ? {} : { witness: value } });
  const on = async () => ({ threshold: 1, witnesses: [{ id: `did:key:${await witness('a')}` }] });

  it('is false for logs that never turn witnessing on', () => {
    assert.equal(declaresWitnesses([]), false);
    assert.equal(declaresWitnesses([entry(), entry({}), entry(null)]), false);
    assert.equal(declaresWitnesses([null, 'x', { parameters: 'x' }, { parameters: [] }]), false);
    // Malformed: the entry is invalid by itself, and nothing needs proofs.
    assert.equal(declaresWitnesses([entry({ threshold: 0, witnesses: [] }), entry([])]), false);
  });

  it('is true when any entry turns witnessing on, whatever follows it', async () => {
    assert.equal(declaresWitnesses([entry(await on())]), true);
    assert.equal(declaresWitnesses([entry(), entry(await on()), entry({})]), true);
  });
});
