import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const BIN = join(import.meta.dirname, '..', 'src', 'bin.ts');
const ISSUER = 'did:webvh:QmScid1111111111111111111111111111111111111111:lou.example.org';

// Drives the binary in a child process, as cli.test.ts does.
async function otl(home: string, ...args: string[]) {
  const flags = [
    '--experimental-strip-types',
    '--disable-warning=ExperimentalWarning',
    '--conditions=otl-source',
  ];
  const env = {
    ...process.env,
    OTL_HOME: home,
    OTL_KEYSTORE_PASSPHRASE: 'test-keystore-passphrase',
    OTL_PREROTATION_PASSPHRASE: 'a-different-prerotation-passphrase',
  };
  try {
    const { stdout, stderr } = await exec(process.execPath, [...flags, BIN, ...args], { env });
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

describe('CLI - options that take a value', () => {
  it('rejects a bare --type on trust remove and leaves the issuer trusted', async () => {
    const home = mkdtempSync(join(tmpdir(), 'otl-cli-bare-'));
    const added = await otl(home, 'trust', 'add', '--did', ISSUER);
    assert.equal(added.code, 0, added.stderr);

    const removed = await otl(home, 'trust', 'remove', '--did', ISSUER, '--type');
    assert.equal(removed.code, 1);
    assert.match(removed.stderr, /Invalid --type/);

    const listed = await otl(home, 'trust', 'list');
    assert.ok(listed.stdout.includes(ISSUER), listed.stdout);
  });

  it('rejects a bare --timeout instead of using the default', async () => {
    const home = mkdtempSync(join(tmpdir(), 'otl-cli-bare-'));
    const result = await otl(home, 'validate', ISSUER, '--timeout', '--allow-private-addresses');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --timeout/);
  });

  it('rejects a bare --did instead of falling back to the default identity', async () => {
    const home = mkdtempSync(join(tmpdir(), 'otl-cli-bare-'));
    const result = await otl(home, 'did', 'show', '--did');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --did/);
  });
});
