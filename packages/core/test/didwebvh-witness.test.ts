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
  governingWitness,
  parseWitnessParameter,
  parseWitnessProofs,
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
});
