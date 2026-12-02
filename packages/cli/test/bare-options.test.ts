import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { promisify } from 'node:util';
import { optionalOption, parseArgs } from '../src/args.ts';

const exec = promisify(execFile);
const BIN = join(import.meta.dirname, '..', 'src', 'bin.ts');

interface RunResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/**
 * Drive the real binary in a child process, as `cli.test.ts` does. Calling
 * `run()` in-process would need `process.stdout` replaced to capture output,
 * which also swallows the test runner's own reporting.
 */
async function otl(home: string, ...args: string[]): Promise<RunResult> {
  try {
    const { stdout, stderr } = await exec(
      process.execPath,
      [
        '--experimental-strip-types',
        '--disable-warning=ExperimentalWarning',
        '--conditions=otl-source',
        BIN,
        ...args,
      ],
      {
        env: {
          ...process.env,
          OTL_HOME: home,
          OTL_KEYSTORE_PASSPHRASE: 'test-keystore-passphrase',
          OTL_PREROTATION_PASSPHRASE: 'a-different-prerotation-passphrase',
        },
      },
    );
    return { code: 0, stdout, stderr };
  } catch (error) {
    const e = error as { code?: number; stdout?: string; stderr?: string };
    return { code: e.code ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

const freshHome = () => mkdtempSync(join(tmpdir(), 'otl-cli-bare-'));
const ISSUER = 'did:webvh:QmScid1111111111111111111111111111111111111111:lou.example.org';

describe('CLI - options that take a value', () => {
  it('rejects a bare --type on trust remove and leaves the issuer trusted', async () => {
    const home = freshHome();
    const added = await otl(home, 'trust', 'add', '--did', ISSUER);
    assert.equal(added.code, 0, added.stderr);

    const removed = await otl(home, 'trust', 'remove', '--did', ISSUER, '--type');
    assert.equal(removed.code, 1);
    assert.match(removed.stderr, /Invalid --type/);

    const listed = await otl(home, 'trust', 'list');
    assert.ok(listed.stdout.includes(ISSUER), listed.stdout);
  });

  it('rejects a bare --timeout instead of using the default', async () => {
    const result = await otl(freshHome(), 'validate', ISSUER, '--timeout', '--allow-private-addresses');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --timeout/);
  });

  it('rejects a bare --did instead of falling back to the default identity', async () => {
    const result = await otl(freshHome(), 'did', 'show', '--did');
    assert.equal(result.code, 1);
    assert.match(result.stderr, /Invalid --did/);
  });

  it('still returns the value when one is given, and undefined when the option is absent', () => {
    const args = parseArgs(['trust', 'remove', '--did', ISSUER, '--type=OtlLeiCredential']);
    assert.equal(optionalOption(args, 'type'), 'OtlLeiCredential');
    assert.equal(optionalOption(args, 'note'), undefined);
  });
});
