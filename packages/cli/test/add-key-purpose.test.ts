import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, it } from 'node:test';
import { run } from '../src/index.ts';
import type { StoreOptions } from '../src/store.ts';

interface Result {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

interface DidDocument {
  readonly verificationMethod?: readonly { readonly id: string }[];
  readonly authentication?: readonly string[];
  readonly assertionMethod?: readonly string[];
  readonly keyAgreement?: readonly string[];
}

/** Call `run()` in-process, capturing what it writes to the standard streams. */
async function otl(root: string, ...args: string[]): Promise<Result> {
  const options: StoreOptions = {
    root,
    passphrase: 'test-keystore-passphrase',
    preRotationPassphrase: 'a-different-prerotation-passphrase',
  };
  let stdout = '';
  let stderr = '';
  const realOut = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  };
  process.stderr.write = (chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  };
  try {
    const code = await run(args, options);
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = realOut;
    process.stderr.write = realErr;
  }
}

describe('did add-key --purpose', () => {
  let root: string;

  beforeEach(async () => {
    root = mkdtempSync(join(tmpdir(), 'otl-add-key-purpose-'));
    const created = await otl(root, 'did', 'create', '--domain', 'x.example.com');
    assert.equal(created.code, 0, created.stderr);
  });

  const logLength = (): number => {
    const [scid] = readdirSync(join(root, 'dids'));
    assert.ok(scid !== undefined);
    return readFileSync(join(root, 'dids', scid, 'log.jsonl'), 'utf8')
      .split('\n')
      .filter(Boolean).length;
  };

  const keyFiles = (): string[] => {
    const [scid] = readdirSync(join(root, 'dids'));
    assert.ok(scid !== undefined);
    return readdirSync(join(root, 'dids', scid, 'keys')).sort();
  };

  const currentDocument = async (): Promise<DidDocument> => {
    const shown = await otl(root, 'did', 'show');
    assert.equal(shown.code, 0, shown.stderr);
    return JSON.parse(shown.stdout) as DidDocument;
  };

  const rejected: [string, string, RegExp][] = [
    ['an unknown purpose', 'bogus', /Unknown --purpose "bogus"/],
    ['an unknown purpose among valid ones', 'authentication,nope', /Unknown --purpose "nope"/],
    ['an empty value', '', /Empty --purpose value/],
    ['an empty entry in the list', 'authentication,,keyAgreement', /Empty --purpose value/],
    ['a purpose with the wrong case', 'Authentication', /Unknown --purpose "Authentication"/],
  ];

  for (const [name, purpose, message] of rejected) {
    it(`rejects ${name} before any key or log entry is created`, async () => {
      const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', purpose);

      assert.equal(result.code, 1);
      assert.match(result.stderr, message);
      assert.match(result.stderr, /authentication, assertionMethod, keyAgreement/);

      assert.equal(logLength(), 1, 'the log must keep its original version count');
      assert.deepEqual(keyFiles(), ['assertion-key.json', 'did-management-0.json']);
      const doc = await currentDocument();
      assert.ok(!(doc.verificationMethod ?? []).some((m) => m.id.endsWith('#k1')));
    });
  }

  it('lets the same label be added once a bad purpose has been corrected', async () => {
    const bad = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', 'bogus');
    assert.equal(bad.code, 1);

    const good = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', 'authentication');
    assert.equal(good.code, 0, good.stderr);
    assert.equal(logLength(), 2);
  });

  it('adds a key under a single valid purpose', async () => {
    const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', 'authentication');
    assert.equal(result.code, 0, result.stderr);

    const doc = await currentDocument();
    const id = (doc.verificationMethod ?? []).find((m) => m.id.endsWith('#k1'))?.id;
    assert.ok(id !== undefined);
    assert.ok((doc.authentication ?? []).includes(id));
    assert.ok(!(doc.assertionMethod ?? []).includes(id));
    assert.ok(!(doc.keyAgreement ?? []).includes(id));
  });

  it('adds a key under comma-separated purposes, ignoring spaces around them', async () => {
    const result = await otl(
      root,
      'did',
      'add-key',
      '--label',
      'k1',
      '--purpose',
      'authentication, assertionMethod',
    );
    assert.equal(result.code, 0, result.stderr);

    const doc = await currentDocument();
    const id = (doc.verificationMethod ?? []).find((m) => m.id.endsWith('#k1'))?.id;
    assert.ok(id !== undefined);
    assert.ok((doc.authentication ?? []).includes(id));
    assert.ok((doc.assertionMethod ?? []).includes(id));
    assert.ok(!(doc.keyAgreement ?? []).includes(id));
  });

  it('still defaults to keyAgreement for an X25519 key', async () => {
    const result = await otl(root, 'did', 'add-key', '--label', 'agree', '--curve', 'x25519');
    assert.equal(result.code, 0, result.stderr);

    const doc = await currentDocument();
    const id = (doc.verificationMethod ?? []).find((m) => m.id.endsWith('#agree'))?.id;
    assert.ok(id !== undefined);
    assert.ok((doc.keyAgreement ?? []).includes(id));
  });
});
