import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeEach, describe, it } from 'node:test';
import { run } from '../src/index.ts';

interface DidDocument {
  readonly verificationMethod: readonly { readonly id: string }[];
  readonly authentication?: readonly string[];
  readonly assertionMethod?: readonly string[];
  readonly keyAgreement?: readonly string[];
}

const RELATIONSHIPS = ['authentication', 'assertionMethod', 'keyAgreement'] as const;

/** Call `run()` in-process and capture what it writes to the standard streams. */
async function otl(root: string, ...args: string[]) {
  let stdout = '';
  let stderr = '';
  const realOut = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = (chunk: string | Uint8Array) => ((stdout += String(chunk)), true);
  process.stderr.write = (chunk: string | Uint8Array) => ((stderr += String(chunk)), true);
  try {
    const code = await run(args, {
      root,
      passphrase: 'test-keystore-passphrase',
      preRotationPassphrase: 'a-different-prerotation-passphrase',
    });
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

  const didDir = () => join(root, 'dids', readdirSync(join(root, 'dids'))[0] ?? '');
  const versionCount = () => readFileSync(join(didDir(), 'log.jsonl'), 'utf8').trim().split('\n').length;

  /** The relationships a verification method is listed under, or undefined if the document lacks it. */
  async function relationshipsOf(fragment: string) {
    const shown = await otl(root, 'did', 'show');
    const doc = JSON.parse(shown.stdout) as DidDocument;
    const id = doc.verificationMethod.find((m) => m.id.endsWith(`#${fragment}`))?.id;
    if (id === undefined) return undefined;
    return RELATIONSHIPS.filter((r) => doc[r]?.includes(id));
  }

  const rejected: [string, string][] = [
    ['bogus', 'Unknown --purpose "bogus"'],
    ['authentication,nope', 'Unknown --purpose "nope"'],
    ['', 'Unknown --purpose ""'],
    ['authentication,,keyAgreement', 'Unknown --purpose ""'],
  ];

  for (const [purpose, message] of rejected) {
    it(`rejects --purpose "${purpose}" before a key or log entry is created`, async () => {
      const keysDir = join(didDir(), 'keys');
      const keysBefore = readdirSync(keysDir).sort();
      const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', purpose);

      assert.equal(result.code, 1);
      assert.ok(result.stderr.includes(message), result.stderr);
      assert.ok(result.stderr.includes('authentication, assertionMethod, keyAgreement'), result.stderr);
      assert.equal(versionCount(), 1);
      assert.deepEqual(readdirSync(keysDir).sort(), keysBefore);
      assert.equal(await relationshipsOf('k1'), undefined);
    });
  }

  it('adds a key under a single purpose', async () => {
    const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--purpose', 'authentication');
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(await relationshipsOf('k1'), ['authentication']);
  });

  it('adds a key under comma-separated purposes', async () => {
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
    assert.deepEqual(await relationshipsOf('k1'), ['authentication', 'assertionMethod']);
  });

  it('defaults an X25519 key to keyAgreement', async () => {
    const result = await otl(root, 'did', 'add-key', '--label', 'k1', '--curve', 'x25519');
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(await relationshipsOf('k1'), ['keyAgreement']);
  });
});
