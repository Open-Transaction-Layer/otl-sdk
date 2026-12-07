import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { run } from '../src/index.ts';

const storeOptions = (root: string) => ({
  root,
  passphrase: 'test-keystore-passphrase',
  preRotationPassphrase: 'a-different-prerotation-passphrase',
});

/** Run the CLI in-process, collecting what it writes to stderr. */
async function otl(root: string, ...argv: string[]) {
  let stderr = '';
  const original = process.stderr.write.bind(process.stderr);
  process.stderr.write = (chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  };
  try {
    const code = await run(argv, storeOptions(root));
    return { code, stderr };
  } finally {
    process.stderr.write = original;
  }
}

describe('CLI - --file that cannot be read', () => {
  const commands: Record<string, string[]> = {
    sign: ['sign', '--key', 'assertion-key'],
    verify: ['verify', '--did', 'did:webvh:x:example.test', '--key', 'assertion-key', '--signature', 'abc'],
    encrypt: ['encrypt', '--did', 'did:webvh:x:example.test', '--key', 'key-agreement-key'],
    decrypt: ['decrypt', '--key', 'key-agreement-key'],
  };

  for (const [name, argv] of Object.entries(commands)) {
    it(`${name} names the option and path without a stack trace`, async () => {
      const root = mkdtempSync(join(tmpdir(), 'otl-file-'));
      await otl(root, 'did', 'create', '--domain', 'vasp.example.com', '--json');
      const missing = join(root, 'missing.txt');

      const result = await otl(root, ...argv, '--file', missing);

      assert.equal(result.code, 1);
      assert.match(result.stderr, /--file/);
      assert.ok(result.stderr.includes(missing));
      assert.match(result.stderr, /not found/);
      assert.doesNotMatch(result.stderr, /\n\s+at /);
    });
  }
});
