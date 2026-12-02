import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { before, describe, it } from 'node:test';
import { run } from '../src/index.ts';

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Call `run()` in-process, capturing what it writes to stdout and stderr. */
async function otl(home: string, ...args: string[]): Promise<RunResult> {
  const realOut = process.stdout.write.bind(process.stdout);
  const realErr = process.stderr.write.bind(process.stderr);
  let stdout = '';
  let stderr = '';
  process.stdout.write = (chunk: string | Uint8Array) => {
    stdout += String(chunk);
    return true;
  };
  process.stderr.write = (chunk: string | Uint8Array) => {
    stderr += String(chunk);
    return true;
  };
  try {
    const code = await run(args, {
      root: home,
      passphrase: 'test-keystore-passphrase',
      preRotationPassphrase: 'a-different-prerotation-passphrase',
    });
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = realOut;
    process.stderr.write = realErr;
  }
}

describe('CLI - input files that cannot be read', () => {
  const home = mkdtempSync(join(tmpdir(), 'otl-cli-'));
  const dir = mkdtempSync(join(tmpdir(), 'otl-input-'));
  const missing = join(dir, 'no-such-file.json');

  before(async () => {
    const created = await otl(home, 'did', 'create', '--domain', 'x.example.com');
    assert.equal(created.code, 0, created.stderr);
  });

  it('did add-service names a missing file and does not blame its contents', async () => {
    const result = await otl(home, 'did', 'add-service', '--file', missing);
    assert.equal(result.code, 1);
    assert.ok(result.stderr.includes(missing), result.stderr);
    assert.match(result.stderr, /no such file or directory/);
    assert.doesNotMatch(result.stderr, /not valid JSON/);
  });

  it('did add-service still reports a file that holds invalid JSON', async () => {
    const bad = join(dir, 'bad-service.json');
    writeFileSync(bad, '{ not json');
    const result = await otl(home, 'did', 'add-service', '--file', bad);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /not valid JSON/);
    assert.ok(result.stderr.includes(bad), result.stderr);
  });

  it('did add-service still reports an invalid --service string', async () => {
    const result = await otl(home, 'did', 'add-service', '--service', '{ not json');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Service entry is not valid JSON/);
  });

  it('did add-service still adds a service from a valid file', async () => {
    const good = join(dir, 'service.json');
    writeFileSync(
      good,
      JSON.stringify({ id: '#files', type: 'Files', serviceEndpoint: 'https://x.example.com/files' }),
    );
    const result = await otl(home, 'did', 'add-service', '--file', good);
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /Added service #files/);
  });

  it('credential add names a missing file and does not blame its contents', async () => {
    const result = await otl(home, 'credential', 'add', '--file', missing);
    assert.equal(result.code, 1);
    assert.ok(result.stderr.includes(missing), result.stderr);
    assert.match(result.stderr, /no such file or directory/);
    assert.doesNotMatch(result.stderr, /not valid JSON/);
  });

  it('credential add still reports a file that holds invalid JSON', async () => {
    const bad = join(dir, 'bad-credential.json');
    writeFileSync(bad, 'nope');
    const result = await otl(home, 'credential', 'add', '--file', bad);
    assert.equal(result.code, 1);
    assert.match(result.stderr, /not valid JSON/);
    assert.ok(result.stderr.includes(bad), result.stderr);
  });
});
